#!/usr/bin/env python3
"""Isolated Mac VZ acceptance for Hybridbox."""
import argparse
import base64
import contextlib
import datetime as dt
import http.client
import http.server
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(os.environ.get("SBX_SOURCE", Path.cwd())).resolve()
sys.path.insert(0, str(ROOT / "scripts"))
from dev import Lab, load, save, stamp  # noqa: E402

UTC = dt.timezone.utc
GB = 1024**3


def now():
    return dt.datetime.now(UTC)


def when(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def until(probe, timeout=25, interval=.3):
    deadline = time.monotonic() + timeout
    while True:
        result = probe()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise TimeoutError(f"readiness deadline {timeout}s")
        time.sleep(interval)


def owned_processes(path):
    raw = subprocess.check_output(["ps", "-axo", "pid=,ppid=,command="], text=True)
    rows = {int(pid): (int(parent), cmd) for pid, parent, cmd in
            (line.split(None, 2) for line in raw.splitlines() if line.strip())}
    ancestors = set()
    pid = os.getpid()
    while pid in rows and pid not in ancestors:
        ancestors.add(pid)
        pid = rows[pid][0]
    start = str(path)
    return [pid for pid, (_, cmd) in rows.items() if pid not in ancestors
            and re.search(re.escape(start) + r"(?:/|\s|$)", cmd)]


class Evidence:
    def __init__(self, path, scenario):
        self.path = path
        self.lock = threading.Lock()
        self.data = {"scenario": scenario, "started": now().isoformat(), "status": "running", "events": []}

    def add(self, name, **details):
        with self.lock:
            self.data["events"].append(dict(name=name, at=now().isoformat(), **details))
            save(self.path, self.data)
        if name != "terminal-probe":
            print(name, json.dumps(details, ensure_ascii=False), flush=True)

    def end(self, status, error=None):
        self.data.update(status=status, ended=now().isoformat())
        if error is not None:
            self.data["error"] = str(error)
        save(self.path, self.data)


class PrivateLab(Lab):
    def __init__(self, path):
        super().__init__(path)
        self.inventory = {}

    def api(self, path, body=None, *, subject="alice", key=None, expected=200):
        cfg = load(self.path / (subject + ".json") if subject in ("alice", "bob") else self.path / subject / "node.json")
        headers = {}
        context = ssl.create_default_context(cafile=cfg["ca_file"])
        if "token" in cfg:
            headers["Authorization"] = "Bearer " + cfg["token"]
        else:
            context.load_cert_chain(cfg["cert_file"], cfg["key_file"])
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        if key:
            headers["Idempotency-Key"] = key
        req = urllib.request.Request(cfg["url"] + "/v1/" + path, data, headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        try:
            response = opener.open(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            result = json.loads(raw) if raw else None
            require(response.code == expected, f"{req.get_method()} {path}: expected {expected}, got {response.code} ({str(result)[:350]})")
            return result

    def up(self, environment=None, juicefs=None):
        super().up(environment, juicefs)
        until(lambda: len(self.ready_nodes()) == 2, 45)

    def ready_nodes(self):
        return [item for item in self.cli("nodes") if not item.get("revoked") and any(
            c.get("runtime") == "mac-vz" and c.get("network_isolation") and c.get("available")
            for c in (item.get("capabilities") or []))]

    def box(self, ident):
        return next(b for b in self.cli("list") if b["id"] == ident)

    def submit(self, name, node):
        opts = ("create", name, "--no-wait", "--node", node, "--runtime", "mac-vz",
                "--environment", str(self.path / "environment.json"), "--cpu", "2", "--memory", "2048",
                "--disk", "1", "--idempotency-key", name + "-create")
        self.data.setdefault("create_intents", []).append(dict(name=name, node=node, idempotency_key=name + "-create"))
        self.persist()
        started = time.monotonic()
        op = self.cli(*opts)
        self.data["sandboxes"].append(op["sandbox_id"])
        self.persist()
        require(self.cli(*opts)["id"] == op["id"], "same actor/create key changed operation")
        return op, started

    def ready(self, op, started, node):
        self.cli("operations", op["id"], "--wait")
        item = self.box(op["sandbox_id"])
        require(item["observed"] == "running" and item.get("readiness") == "ready"
                and not item.get("trusted_lab") and item.get("boot_id"), f"unexpected VZ state {item['observed']}")
        self.inspect(item["id"], node)
        return item, round(time.monotonic() - started, 3)

    def inspect(self, ident, node):
        path = self.path / (node + "-vz/mac")
        record = load(path / "instances" / ident / "record.json")
        require(record["Sandbox"]["id"] == ident, "wrong runtime ownership")
        require(record["Sandbox"]["runtime"] == "mac-vz", "wrong runtime")
        home = path / "lima"
        disk = home / "_disks" / record["Disk"] / "datadisk"
        self.inventory[ident] = dict(node=node, lima=record["Name"], disk=record["Disk"], port=record["Port"])
        require(disk.is_file() and disk.stat().st_size == GB, "owned work disk missing")
        return self.inventory[ident]

    def guest(self, ident, *argv, subject="alice"):
        result = self.cli("exec", ident, "--", *argv, subject=subject, timeout=35)
        require(result["state"] == "completed" and result.get("exit_code", 0) == 0, f"guest command failed: {argv[0]}")
        return base64.b64decode(result.get("stdout") or "").decode().strip()

    def release(self, ev):
        if not self.data:
            return
        self.data = load(self.manifest)
        names = {v["name"]: v["node"] for v in self.data.get("create_intents", [])}
        boxes = {b["id"]: b for b in self.cli("list")} if names or self.data["sandboxes"] else {}
        for ident, box in boxes.items():
            if ident not in self.data["sandboxes"] and box["name"] not in names:
                continue
            if ident not in self.inventory and box["name"] in names:
                with contextlib.suppress(FileNotFoundError):
                    self.inspect(ident, names[box["name"]])
            if box["observed"] != "deleted":
                if box["observed"] != "stopped":
                    self.cli("stop", ident, "--wait")
                self.cli("delete", ident, "--yes", "--wait")
            require(self.box(ident)["observed"] == "deleted", f"deletion not observed for {ident}")
        pids = {key: value["pid"] for key, value in self.data["processes"].items()}
        ports = {self.data["issuer_port"], self.data["control_port"]}
        region_file = self.path / "relay.json"
        if region_file.exists():
            for node in load(region_file).get("Nodes", []):
                ports.update(port for port in (node.get("DERPPort"), node.get("STUNPort")) if port and port > 0)
        ports.update(item["port"] for item in self.inventory.values())
        for ident, item in self.inventory.items():
            home = self.path / (item["node"] + "-vz/mac/lima")
            env = dict(os.environ, LIMA_HOME=str(home))
            listing = subprocess.check_output(["limactl", "--tty=false", "list", "--json"], env=env, text=True)
            require(not any(json.loads(line)["name"] == item["lima"] for line in listing.splitlines() if line),
                    f"owned Lima instance remains: {ident}")
            disk = home / "_disks" / item["disk"] / "datadisk"
            if disk.exists():
                require(disk.stat().st_size == GB, "retained work disk size changed")
                subprocess.run(["limactl", "--tty=false", "disk", "delete", item["disk"]], env=env, check=True,
                               capture_output=True, text=True)
            require(not disk.exists() and not (home / item["lima"]).exists(), f"owned compute/disk remains: {ident}")
            ev.add("owned-instance-and-disk-released", sandbox=ident, **item)
        self.down()
        require(not owned_processes(self.path), "owned command line still running")
        require(all(not self.alive(name) for name in pids), "owned service still running")
        mounts = subprocess.check_output(["mount"], text=True)
        require(str(self.path) not in mounts, "owned host mount remains")
        for port in sorted(ports):
            for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, typ) as sock:
                    if typ == socket.SOCK_STREAM:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("127.0.0.1", port))
        shutil.rmtree(self.path)
        ev.add("lab-released", services=list(pids), port_count=len(ports), mounts=0, state_removed=not self.path.exists())


class RenewalGate:
    def __init__(self, lab, evidence):
        self.lock = threading.Lock()
        self.grants = []
        self.denied = 0
        self.disabled = False
        gate = self
        upstream = ssl.create_default_context(cafile=str(lab.path / "control/ca.pem"))

        class Proxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.transfer()

            def do_POST(self):
                self.transfer()

            def transfer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                is_renew = self.path.startswith("/v1/connections/") and self.path.endswith("/renew")
                with gate.lock:
                    disabled = is_renew and gate.disabled
                    if disabled:
                        gate.denied += 1
                if disabled:
                    self.send_error(503, "controlled renewal interruption")
                    return
                conn = http.client.HTTPSConnection("127.0.0.1", lab.data["control_port"], context=upstream, timeout=10)
                headers = {k: self.headers[k] for k in ("Authorization", "Content-Type") if k in self.headers}
                try:
                    conn.request(self.command, self.path, body if body else None, headers)
                    response = conn.getresponse()
                    raw = response.read()
                    if (is_renew and response.status == 200) or (
                        self.path == "/v1/connections" and self.command == "POST" and response.status == 201
                    ):
                        value = json.loads(raw)
                        signed = value if is_renew else value["grant"]
                        token = signed["payload"]
                        grant = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
                        summary = {k: grant[k] for k in ("id", "actor", "target_sandbox_id", "issued_at", "expires_at")}
                        with gate.lock:
                            gate.grants.append(grant)
                        evidence.add("renewal-authorized" if is_renew else "initial-terminal-grant", **summary)
                    self.send_response(response.status)
                    self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                finally:
                    conn.close()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        cert = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert.minimum_version = ssl.TLSVersion.TLSv1_3
        cert.load_cert_chain(lab.path / "control/server.pem", lab.path / "control/server-key.pem")
        self.server.socket = cert.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        cfg = load(lab.path / "alice.json")
        cfg["url"] = f"https://127.0.0.1:{self.server.server_port}"
        self.client = lab.path / "terminal.json"
        save(self.client, cfg)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class Terminal:
    def __init__(self, config, ident):
        self.process = subprocess.Popen([str(ROOT / "bin/hbx"), "--config", str(config), "terminal", ident],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        start_new_session=True)
        self.frames = queue.Queue()
        self.pending = b""

        def read():
            try:
                for line in self.process.stdout:
                    self.frames.put((now(), json.loads(line)))
            finally:
                self.frames.put((now(), None))

        self.thread = threading.Thread(target=read, daemon=True)
        self.thread.start()

    def send(self, line):
        data = base64.b64encode((line + "\n").encode()).decode()
        self.process.stdin.write(json.dumps({"type": "input", "data": data}).encode() + b"\n")
        self.process.stdin.flush()

    def expect(self, regex, timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            received, msg = self.frames.get(timeout=max(.1, deadline - time.monotonic()))
            require(msg is not None and msg["type"] != "exit", "terminal closed before expected marker")
            if msg["type"] == "output":
                self.pending = (self.pending + base64.b64decode(msg["data"]))[-8192:]
                found = re.search(regex, self.pending)
                if found:
                    self.pending = self.pending[found.end():]
                    return received, found
        raise TimeoutError("terminal marker not observed")

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=10)
        self.thread.join(timeout=5)
        self.process.stdin.close()
        self.process.stdout.close()


def terminal_soak(lab, ev):
    op, start = lab.submit("soak", "node-a")
    box, waited = lab.ready(op, start, "node-a")
    ident = box["id"]
    guest_boot = lab.guest(ident, "cat", "/proc/sys/kernel/random/boot_id")
    require(guest_boot == box["boot_id"], "control and guest boot IDs differ")
    ev.add("real-vz-ready", sandbox=ident, boot=guest_boot, startup_seconds=waited)
    gate = RenewalGate(lab, ev)
    term = Terminal(gate.client, ident)
    try:
        nonce = secrets.token_hex(7)
        term.send(f"SBX_SOAK={nonce}; printf 'SOAK_%s:%s:0\\n' \"$SBX_SOAK\" \"$$\"")
        _, match = term.expect(rb"SOAK_" + nonce.encode() + rb":([0-9]+):0\r?\n", 45)
        pid = int(match[1])
        active_from = time.monotonic()
        ev.add("terminal-active", shell_pid=pid)
        number = 0
        while True:
            number += 1
            term.send("printf 'SOAK_%s:%s:%s\\n' \"$SBX_SOAK\" \"$$\" " + str(number))
            _, reply = term.expect(rb"SOAK_" + nonce.encode() + rb":" + str(pid).encode() + rb":" +
                                   str(number).encode() + rb"\r?\n")
            elapsed = time.monotonic() - active_from
            ev.add("terminal-probe", sequence=number, shell_pid=pid, elapsed_seconds=round(elapsed, 3))
            if elapsed >= 1800:
                break
            time.sleep(15)
        with gate.lock:
            primary = gate.grants[0]
            leases = list(gate.grants)
            gate.disabled = True
        require(len(leases) >= 7, "insufficient successful renewals over actual 30-minute window")
        fixed = ("id", "actor", "source_peer_key", "target_sandbox_id", "target_generation", "target_node_id")
        require(all(all(item[k] == primary[k] for k in fixed) for item in leases), "renewal changed terminal grant scope")
        require(all(when(a["expires_at"]) < when(b["expires_at"]) for a, b in zip(leases, leases[1:])),
                "expiry did not advance monotonically")
        expiry = when(leases[-1]["expires_at"])
        ev.add("terminal-thirty-minutes-complete", elapsed_seconds=round(elapsed, 3), successful_renewals=len(leases)-1,
               shell_pid=pid, frames=number + 1, expiry=expiry.isoformat())
        while (remaining := (expiry - now()).total_seconds()) > 9:
            term.send("printf 'SOAK_%s:%s:alive\\n' \"$SBX_SOAK\" \"$$\"")
            term.expect(rb"SOAK_" + nonce.encode() + rb":" + str(pid).encode() + rb":alive\r?\n", 4)
            time.sleep(min(12, max(.3, remaining - 8)))
        term.send("sleep 15; printf 'LATE_%s:%s\\n' \"$SBX_SOAK\" \"$$\"")
        late = f"LATE_{nonce}:{pid}".encode()
        timeline = []
        while True:
            received, msg = term.frames.get(timeout=max(2, (expiry - now()).total_seconds() + 20))
            if msg is None:
                eof = received
                break
            timeline.append((received, msg))
        after_expiry = [m for at, m in timeline if at >= expiry and m["type"] == "output"]
        require(not after_expiry, "guest output frame arrived after grant expiry")
        output = b"".join(base64.b64decode(m.get("data", "")) for _, m in timeline if m["type"] == "output")
        require(late not in output, "late guest output escaped")
        outcome = [msg for _, msg in timeline if msg["type"] == "exit"]
        require(len(outcome) == 1 and outcome[0].get("state") == "unknown", "expected a single terminal disconnect outcome")
        require(-1 <= (eof - expiry).total_seconds() <= 10, "stream EOF did not coincide with expiry")
        require(gate.denied > 0 and len(gate.grants) == len(leases), "renewal gate did not stop requests")
        require(term.process.wait(timeout=5) != 0, "expired terminal exited successfully")
        verify_shell = 'if kill -0 "$1" 2>/dev/null; then echo alive; else echo released; fi'
        until(lambda: lab.guest(ident, "sh", "-c", verify_shell, "check", str(pid)) == "released", 20)
        ev.add("expiry-eof-and-shell-released", renewal_requests_denied=gate.denied, late_output_frames=len(after_expiry),
               eof_offset_seconds=round((eof - expiry).total_seconds(), 3), shell_pid=pid)
    finally:
        term.close()
        proxy_port = gate.server.server_port
        gate.close()
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", proxy_port))
        ev.add("renewal-proxy-port-released", port=proxy_port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=["terminal"])
    parser.add_argument("state", type=Path)
    parser.add_argument("environment", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    require(not args.state.exists() and not args.evidence.exists(), "fresh dedicated state and evidence paths required")
    for key in tuple(os.environ):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(key, None)
    os.environ["no_proxy"] = "127.0.0.1,localhost"
    os.umask(0o077)
    lab = PrivateLab(args.state)
    evidence = Evidence(args.evidence, args.scenario)

    def terminal_signal(_signum, _frame):
        raise InterruptedError("acceptance interrupted")

    signal.signal(signal.SIGTERM, terminal_signal)
    signal.signal(signal.SIGINT, terminal_signal)
    error = None
    try:
        lab.up(args.environment)
        evidence.add("isolated-lab-up", node_ids=[node["id"] for node in lab.ready_nodes()])
        terminal_soak(lab, evidence)
    except BaseException as failure:
        evidence.add("scenario-failed", error=str(failure), kind=type(failure).__name__)
        error = failure
    finally:
        try:
            lab.release(evidence)
        except BaseException as failure:
            evidence.add("cleanup-failed", error=str(failure), kind=type(failure).__name__)
            error = error or failure
        evidence.end("failed" if error else "passed", error)
    if error:
        raise error


if __name__ == "__main__":
    main()
