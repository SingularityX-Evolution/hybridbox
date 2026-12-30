"""Run the same four client dependency checks as the CLI regression suite."""

import json
import os
from pathlib import Path
import subprocess
import sys


def check_client_deps(go):
    tool = Path(go).resolve() if os.sep in go else Path(go)
    env = dict(os.environ)
    if tool.is_absolute():
        env["PATH"] = str(tool.parent) + os.pathsep + env["PATH"]
    result = subprocess.run(
        [str(tool), "test", "-json", "-mod=readonly", "-p", "2", "-parallel", "2",
         "-count=1", "-tags", "hbx_client_only", "-run", "^TestDependencyPurity$", "./cmd/hbx"],
        cwd=Path(__file__).resolve().parent.parent, env=env, text=True,
        stdout=subprocess.PIPE, check=False,
    )
    passed = set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        name = event.get("Test", "")
        if event["Action"] == "pass" and name.startswith("TestDependencyPurity/"):
            passed.add(name.split("/", 1)[1])
        if result.returncode and "Output" in event:
            print(event["Output"], file=sys.stderr, end="")
    if result.returncode or passed != {"darwin_arm64", "windows_amd64", "linux_amd64", "linux_arm64"}:
        raise SystemExit("Client dependency gate failed or incomplete")
    for target in sorted(passed):
        print("Client dependency gate ok", target.replace("_", "/"))


if __name__ == "__main__":
    check_client_deps(sys.argv[1] if len(sys.argv) > 1 else "go")
