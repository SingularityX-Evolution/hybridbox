#!/usr/bin/env python3
"""Verify and remove an already-stopped, owned private lab directory."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess

from accept_vz import ROOT, load, owned_processes, require, save, stamp


def check(path, output):
    marker = load(path / "lab.json")
    require(marker["repository"] == str(ROOT) and not path.is_symlink(), "laboratory scope mismatch")
    ports = {(socket.SOCK_STREAM, marker["issuer_port"]), (socket.SOCK_STREAM, marker["control_port"])}
    relay = path / "relay.json"
    if relay.exists():
        for row in load(relay).get("Nodes", []):
            if row.get("DERPPort", 0) > 0:
                ports.add((socket.SOCK_STREAM, row["DERPPort"]))
            if row.get("STUNPort", 0) > 0:
                ports.add((socket.SOCK_DGRAM, row["STUNPort"]))
    services = marker.get("processes", {})
    require(not any(stamp(row["pid"]) == row["start"] for row in services.values()), "private service still live")
    require(not owned_processes(path), "private process still live")
    require(str(path) not in subprocess.check_output(["mount"], text=True), "private lab mount still attached")
    nodes = {}
    for runtime in path.glob("node-*-vz/mac"):
        listing = []
        home = runtime / "lima"
        if home.exists():
            env = dict(os.environ, LIMA_HOME=str(home))
            raw = subprocess.check_output(["limactl", "--tty=false", "list", "--json"], env=env, text=True)
            listing = [json.loads(line)["name"] for line in raw.splitlines() if line]
        disks = list((home / "_disks").glob("*/datadisk"))
        require(not listing and not disks, "compute or disk still registered")
        retired = []
        for owner in runtime.glob("instances/*/record.json"):
            record = load(owner)
            require(record["Deleted"] and record["Sandbox"]["id"] == owner.parent.name
                    and Path(record["Dir"]) == owner.parent and not (home / record["Name"]).exists(),
                    "runtime record does not establish owned deletion")
            ports.add((socket.SOCK_STREAM, record["Port"]))
            retired.append({"sandbox": owner.parent.name, "name": record["Name"], "disk": record["Disk"]})
        nodes[runtime.parent.name] = retired
    for typ, port in ports:
        with socket.socket(socket.AF_INET, typ) as probe:
            if typ == socket.SOCK_STREAM:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
    shutil.rmtree(path)
    save(output, {"state_removed": not path.exists(), "owned_compute_and_disks": nodes, "owned_lima_remaining": 0,
                  "owned_ports_rebindable": len(ports), "owned_mounts": 0, "owned_processes": 0,
                  "services_released": sorted(services)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    check(args.lab.resolve(), args.evidence)
