#!/usr/bin/env python3
"""Run independent Mac VZ sharing, control interruption, and density checks."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

from accept_vz import GB, Evidence, PrivateLab, ROOT, Terminal, require, until


@contextmanager
def frozen(lab, node):
    require(lab.alive(node), "cannot pause an unowned agent")
    pid = lab.data["processes"][node]["pid"]
    os.kill(pid, signal.SIGSTOP)
    try:
        time.sleep(1.2)
        yield
    finally:
        os.kill(pid, signal.SIGCONT)


def node_identity(lab, node):
    return next(n["id"] for n in lab.ready_nodes() if n["name"] == node)


def pause_then_get_status(lab, node, operation):
    v = lab.api("nodes/self/commands", subject=node)
    entries = [command for command in v["commands"] if command["operation"]["id"] == operation]
    require(len(entries) == 1, "expected exactly one issuance of the operation per desired snapshot")
    return entries[0], v["policy_revision"]


def connection_denied(lab, ident, subject, status):
    term = Terminal(lab.path / (subject + ".json"), ident)
    try:
        _, message = term.frames.get(timeout=15)
        require(message is not None and message["type"] == "exit" and message.get("state") == "unknown",
                "unauthorized actor opened an interactive terminal")
    finally:
        term.close()
    if status == 404:
        require(all(item["id"] != ident for item in lab.cli("list", subject=subject)), "revoked sandbox remains visible")


def initial_terminal(lab, ident, subject):
    term = Terminal(lab.path / (subject + ".json"), ident)
    try:
        term.send(f"printf '%s:%s\\n' Z91_{subject} \"$$\"")
        _, result = term.expect(rb"Z91_" + subject.encode() + rb":([0-9]+)\r?\n", 25)
        return term, int(result[1])
    except BaseException:
        term.close()
        raise


def verify_guest_denies_host(lab, ident):
    import socket
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(1)
        port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            conn, _ = listener.accept()
            conn.close()
        command = (
            "import socket,sys\n"
            "try: socket.create_connection(('192.168.5.2', int(sys.argv[1])), 2).close()\n"
            "except OSError: print('denied')\n"
            "else: raise SystemExit('unexpected direct host connection')"
        )
        require(lab.guest(ident, "python3", "-c", command, str(port)) == "denied", "guest host bypass was not blocked")
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            return
        conn.close()
        raise RuntimeError("guest reached an independently verified host loopback listener")


def shared(lab, ev):
    op, start = lab.submit("shared", "node-a")
    box, waited = lab.ready(op, start, "node-a")
    ident = box["id"]
    initial = box["boot_id"]
    path = "sandboxes/" + ident
    ev.add("shared-vm-ready", sandbox=ident, boot=initial, startup_seconds=waited)
    verify_guest_denies_host(lab, ident)
    ev.add("guest-host-direct-denied", host_loopback_baseline=True)

    def share(level):
        lab.cli("share", "set", ident, "--member", "bob", "--permission", level)

    def revoke():
        lab.cli("share", "revoke", ident, "--member", "bob")

    def action(actor, key, revision, verb="stop"):
        return lab.api(path + "/actions", {"action": verb, "expected_revision": revision},
                       key=key, subject=actor, expected=202)

    def operation(ident):
        return lab.api("operations/" + ident)

    require(lab.api("identity")["subject"] == "alice" and lab.api("identity", subject="bob")["subject"] == "bob",
            "test users did not authenticate independently")
    share("manage")
    require(lab.guest(ident, "cat", "/proc/sys/kernel/random/boot_id", subject="bob") == initial, "different VM")
    alice, alice_pid = initial_terminal(lab, ident, "alice")
    bob, bob_pid = initial_terminal(lab, ident, "bob")
    try:
        ev.add("two-real-user-terminals", sandbox=ident, boot=initial, alice_shell=alice_pid, bob_shell=bob_pid)
        expected_revision = box["revision"]
        same_key = "vz-same-key-stop"
        with frozen(lab, "node-a"):
            scheduled = action("bob", same_key, expected_revision)
            require(scheduled["state"] == "pending" and lab.box(ident)["desired"] == "running",
                    "undispatched delegated stop changed desired state")
            share("view")
            deny = lab.api(path + "/actions", {"action": "stop", "expected_revision": expected_revision},
                           key="vz-deny-downgraded", subject="bob", expected=403)
            require(deny["code"] == "forbidden", "downgraded stop reason")
        until(lambda: operation(scheduled["id"])["state"] == "cancelled")
        after = lab.box(ident)
        require((after["boot_id"], after["revision"], after["desired"]) == (initial, expected_revision, "running"),
                "cancelled queued action changed guest")
        while True:
            _, msg = bob.frames.get(timeout=15)
            if msg is None:
                break
            if msg["type"] == "exit":
                require(msg["state"] == "unknown", "recipient terminal did not disconnect on downgrade")
        require(bob.process.wait(timeout=5) != 0, "recipient shell stayed successful")
        connection_denied(lab, ident, "bob", 403)
        alice.send("printf '%s:%s\\n' Z91_OWNER_OK \"$$\"")
        alice.expect(rb"Z91_OWNER_OK:" + str(alice_pid).encode() + rb"\r?\n")
        ev.add("queued-stop-downgrade-cancelled", operation=scheduled["id"], revision=expected_revision,
               owner_terminal_survives=True, recipient_terminal_closed=True)

        share("manage")
        require(action("bob", same_key, expected_revision)["id"] == scheduled["id"], "actor replay revived cancelled op")
        with frozen(lab, "node-a"):
            revoked = action("bob", "vz-queued-revoke", expected_revision)
            revoke()
        until(lambda: operation(revoked["id"])["state"] == "cancelled")
        connection_denied(lab, ident, "bob", 404)
        require(lab.guest(ident, "cat", "/proc/sys/kernel/random/boot_id") == initial, "owner lost access")
        ev.add("queued-stop-revocation-cancelled", operation=revoked["id"], owner_exec_survives=True,
               recipient_inventory_denied=True, recipient_terminal_denied=True)

        lab.guest(ident, "sh", "-c", "printf persistent-test-marker > /workspace/vz-marker")
        owner = action("alice", same_key, expected_revision)
        require(owner["id"] != scheduled["id"] and owner["actor"] != scheduled["actor"], "cross-actor key collision")
        lab.cli("operations", owner["id"], "--wait")
        require(lab.box(ident)["observed"] == "stopped", "real owner stop not observed")
        require(action("alice", same_key, expected_revision)["id"] == owner["id"], "owner replay changed operation")
        current_revision = lab.box(ident)["revision"]
        restart = action("alice", "vz-start-after-stop", current_revision, "start")
        lab.cli("operations", restart["id"], "--wait")
        next_boot = lab.guest(ident, "cat", "/proc/sys/kernel/random/boot_id")
        require(next_boot != initial and lab.guest(ident, "cat", "/workspace/vz-marker") == "persistent-test-marker",
                "real guest restart or disk persistence failed")
        ev.add("same-key-distinct-actors-stop-restart", shared_key=same_key, bob=scheduled["id"], alice=owner["id"],
               boot_before=initial, boot_after=next_boot, retained_marker=True)
    finally:
        alice.close()
        bob.close()

    share("manage")
    before = lab.box(ident)
    with frozen(lab, "node-a"):
        issued = action("bob", "vz-held-dispatch", before["revision"])
        first, policy = pause_then_get_status(lab, "node-a", issued["id"])
        second, again = pause_then_get_status(lab, "node-a", issued["id"])
        require(first == second and policy == again and first["sandbox"]["revision"] == before["revision"] + 1
                and first["sandbox"]["desired"] == "stopped", "claimed action replay changed effect")
    lab.cli("operations", issued["id"], "--wait")
    latest = lab.box(ident)
    require(latest["observed"] == "stopped" and latest["revision"] == before["revision"] + 1,
            "dispatch executed additional lifecycle changes")
    require(operation(issued["id"])["state"] == "succeeded", "dispatch did not complete")
    require(all(command["operation"]["id"] != issued["id"]
                for command in lab.api("nodes/self/commands", subject="node-a")["commands"]),
            "completed operation was reissued")
    ev.add("claimed-command-stable-and-completes-once", operation=issued["id"], revision_before=before["revision"],
           revision_after=latest["revision"], stable_policy=policy, successive_pre_ack_claims=2, post_ack_claims=0)

    control = lab.data["processes"]["control"]["argv"]
    config = lab.path / "alice.json"
    from dev import load
    url = load(config)["url"]
    t0 = time.monotonic()
    lab.stop("control")
    denied_during = False
    try:
        lab.api("identity")
    except OSError:
        denied_during = True
    require(denied_during, "control link did not interrupt")
    lab.start("control", control)
    lab.wait_url(url + "/healthz", lab.path / "control/ca.pem")
    after_control = lab.box(ident)
    require(after_control["id"] == ident and after_control["revision"] == latest["revision"]
            and after_control["observed"] == "stopped", "restart lost sandbox state")
    require(action("alice", same_key, expected_revision)["id"] == owner["id"], "restart lost idempotency mapping")
    require(operation(issued["id"])["state"] == "succeeded", "restart lost claimed action result")
    ev.add("private-control-outage-restart-idempotency", duration_seconds=round(time.monotonic() - t0, 3),
           sandbox=ident, revision=latest["revision"], database_reopened=True)
    restart = action("alice", "vz-start-after-recovery", latest["revision"], "start")
    lab.cli("operations", restart["id"], "--wait")
    require(lab.guest(ident, "cat", "/workspace/vz-marker") == "persistent-test-marker", "recovery lost marker")

    link, pid = initial_terminal(lab, ident, "alice")
    try:
        args = lab.data["processes"]["node-a"]["argv"]
        t0 = time.monotonic()
        lab.stop("node-a")
        frame_type = None
        while frame_type != "exit":
            _, msg = link.frames.get(timeout=15)
            require(msg is not None, "missing disconnect outcome after node link shutdown")
            frame_type = msg["type"]
        require(msg.get("state") == "unknown", "interrupted link did not fail explicitly")
        lab.start("node-a", args)
        recovered = lab.guest(ident, "cat", "/proc/sys/kernel/random/boot_id")
        require(recovered != next_boot and recovered == lab.box(ident)["boot_id"], "link recovery changed boot")
        ev.add("node-link-interruption-recovers-running-guest", shell=pid, boot=recovered,
               duration_seconds=round(time.monotonic() - t0, 3), client_outcome="unknown")
    finally:
        link.close()
    lab.cli("delete", ident, "--yes", "--wait")
    ev.add("real-compute-deleted", sandbox=ident, observed=lab.box(ident)["observed"])


def host_sample(scope):
    vm = subprocess.check_output(["vm_stat"], text=True)
    page = int(re.search(r"page size of (\d+)", vm)[1])
    vals = {name: int(value) for name, value in re.findall(r"^([^:\n]+):\s+(\d+)\.", vm, re.M)}
    pressure = subprocess.check_output(["/usr/bin/memory_pressure", "-Q"], text=True)
    free = int(re.search(r"free percentage: (\d+)%", pressure)[1])
    pressure_level = int(subprocess.check_output(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"], text=True))
    swap = subprocess.check_output(["sysctl", "-n", "vm.swapusage"], text=True)
    swap_used = float(re.search(r"used = ([\d.]+)M", swap)[1])
    kilobytes = int(subprocess.check_output(["du", "-sk", str(scope)], text=True).split()[0])
    return dict(host_free_memory_percent=free, host_memory_pressure_level=pressure_level,
                host_load_one_minute=round(os.getloadavg()[0], 2), host_swap_used_mib=swap_used,
                host_disk_free=shutil.disk_usage(scope).free,
                lab_disk_allocated=kilobytes * 1024, host_wired_bytes=vals["Pages wired down"] * page,
                host_compressor_bytes=vals["Pages occupied by compressor"] * page)


def fleet(lab, ev, count):
    require(count in (2, 4, 8), "unsupported density tier")
    started_sample = host_sample(lab.path)
    if (started_sample["host_memory_pressure_level"] != 1 or
            started_sample["host_free_memory_percent"] < (20 if count == 8 else 14) or
            started_sample["host_load_one_minute"] > (24 if count == 8 else 32)):
        ev.add("density-pressure-gate", count=count, **started_sample)
        return "skipped-pressure"
    if started_sample["host_disk_free"] < (20 + count * 6) * GB:
        ev.add("density-disk-gate", count=count, **started_sample)
        return "skipped-space"
    ev.add("density-baseline", count=count, **started_sample)
    samples = [started_sample]
    stop = threading.Event()

    def sample():
        while not stop.wait(4):
            samples.append(host_sample(lab.path))

    worker = threading.Thread(target=sample, daemon=True)
    worker.start()
    try:
        agents = 4 if count == 8 else 2
        nodes = [f"node-{chr(97 + i % agents)}" for i in range(count)]
        pending = [(lab.submit(f"density-{i+1}", node), node) for i, node in enumerate(nodes)]

        def wait(entry):
            (op, since), node = entry
            box, elapsed = lab.ready(op, since, node)
            boot = lab.guest(box["id"], "cat", "/proc/sys/kernel/random/boot_id")
            require(boot == box["boot_id"], "density guest boot ID mismatch")
            return dict(sandbox=box["id"], node=node, boot=boot, startup_seconds=elapsed)

        with ThreadPoolExecutor(max_workers=count) as parallel:
            instances = list(parallel.map(wait, pending))
        require(len({v["boot"] for v in instances}) == count, "duplicate guest boot ID in density tier")
        inventory = lab.cli("list")
        require(len(inventory) == count and all(b["observed"] == "running" and b["readiness"] == "ready"
                                                and b["runtime"] == "mac-vz" for b in inventory),
                "catalog did not observe all requested VMs ready simultaneously")
        for node in sorted(set(nodes)):
            env = dict(os.environ, LIMA_HOME=str(lab.path / (node + "-vz/mac/lima")))
            raw = subprocess.check_output(["limactl", "--tty=false", "list", "--json"], env=env, text=True)
            observed = [json.loads(line) for line in raw.splitlines() if line]
            live = {entry["name"] for entry in observed if entry["status"] == "Running"}
            expected = {lab.inventory[item["sandbox"]]["lima"] for item in instances if item["node"] == node}
            require(expected == live, "Lima did not corroborate control plane's running instances")
        ev.add("density-simultaneously-running", count=count, instances=instances, corroboration="Lima Running and distinct guest boot IDs")
        time.sleep(12)
        with ThreadPoolExecutor(max_workers=count) as parallel:
            check = list(parallel.map(lambda i: lab.guest(i["sandbox"], "cat", "/proc/sys/kernel/random/boot_id"), instances))
        require(check == [i["boot"] for i in instances], "guest boots changed during simultaneous online window")
        ev.add("density-simultaneous-window", count=count, minimum_seconds=12)
    finally:
        stop.set()
        worker.join(timeout=10)
        samples.append(host_sample(lab.path))
        ev.add("density-host-peak", count=count, samples=len(samples),
               min_free_memory_percent=min(s["host_free_memory_percent"] for s in samples),
               max_host_wired_bytes=max(s["host_wired_bytes"] for s in samples),
               max_host_compressor_bytes=max(s["host_compressor_bytes"] for s in samples),
               max_host_swap_used_mib=max(s["host_swap_used_mib"] for s in samples),
               max_host_memory_pressure_level=max(s["host_memory_pressure_level"] for s in samples),
               max_host_load_one_minute=max(s["host_load_one_minute"] for s in samples),
               max_lab_disk_allocated=max(s["lab_disk_allocated"] for s in samples),
               min_host_disk_free=min(s["host_disk_free"] for s in samples))


class FleetLab(PrivateLab):
    def __init__(self, state, count):
        super().__init__(state)
        self.extra = ("node-c", "node-d") if count == 8 else ()

    def up(self, environment=None, juicefs=None):
        super().up(environment, juicefs)
        for name in self.extra:
            state = self.path / name
            token = self.cli("node", "enrollment", "create", "--project", "poc")["token"]
            self.cli("node", "join", "--name", name, "--state", str(state), "--token-stdin", stdin=token)
            args = list(self.data["processes"]["node-a"]["argv"])
            base = str(self.path / "node-a")
            self.start(name, [value.replace(base, str(state)) for value in args])
        until(lambda: len(self.ready_nodes()) == 2 + len(self.extra), 45)

    def down(self):
        try:
            return super().down()
        finally:
            for name in self.extra:
                self.stop(name)


def run(lab, scenario, environment, evidence, *args):
    ev = Evidence(evidence, scenario.__name__)
    error = None
    status = None

    def interrupted(_signum, _frame):
        raise InterruptedError("acceptance interrupted")

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        lab.up(environment)
        ev.add("isolated-lab-up", node_ids=[node["id"] for node in lab.ready_nodes()])
        status = scenario(lab, ev, *args)
    except BaseException as failure:
        error = failure
        ev.add("scenario-failed", kind=type(failure).__name__, error=str(failure))
    finally:
        try:
            lab.release(ev)
        except BaseException as failure:
            error = error or failure
            ev.add("cleanup-failed", kind=type(failure).__name__, error=str(failure))
        ev.end("failed" if error else status or "passed", error)
    if error:
        raise error


if __name__ == "__main__":
    mode, state, environment, evidence, *extra = sys.argv[1:]
    state, environment, evidence = map(Path, (state, environment, evidence))
    require(not state.exists() and not evidence.exists(), "fresh dedicated state and evidence paths required")
    os.umask(0o077)
    for key in tuple(os.environ):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(key, None)
    os.environ["no_proxy"] = "127.0.0.1,localhost"
    if mode == "shared":
        run(PrivateLab(state), shared, environment, evidence)
    else:
        count = int(extra[0])
        run(FleetLab(state, count), fleet, environment, evidence, count)
