"""Keep the block engine and all its tests independently extractable."""

import os
import subprocess
import sys


MODULE = "github.com/SingularityX-Evolution/hybridbox"
ROOT = MODULE + "/internal/bds"
IMPORTS = ('{{.ImportPath}}{{if .CgoFiles}} C{{end}} {{join .Imports " "}} '
           '{{join .TestImports " "}} {{join .XTestImports " "}}')


def check_bds_deps(go, os_name, arch, cgo):
    target = f"{os_name}/{arch}"
    env = dict(os.environ, GOOS=os_name, GOARCH=arch, CGO_ENABLED=cgo)

    def listing(*args):
        return subprocess.check_output(
            [go, "list", "-mod=readonly", *args], env=env, text=True
        ).splitlines()

    # Include both kinds of test imports without granting exceptions for
    # synthetic test mains or packages with a similar name.
    packages = listing("-f", IMPORTS, "./internal/bds/...")
    roots = {name for line in packages for name in line.split()}
    if not any(line.split()[0] == ROOT for line in packages) or "C" in roots:
        raise SystemExit(f"BDS dependency gate: missing engine or cgo import for {target}")

    seen = set()
    forbidden = set()
    fields = "{{.Standard}} {{.ImportPath}} {{if .Module}}{{.Module.Path}}{{else}}-{{end}}"
    for line in listing("-deps", "-f", fields, *sorted(roots)):
        standard, path, module = line.split()
        local = module == MODULE and (path == ROOT or path.startswith(ROOT + "/"))
        if standard != "true" and not local:
            forbidden.add(path)
        seen.add(path)
    if forbidden:
        for path in sorted(forbidden):
            print(f"BDS dependency gate: forbidden package for {target}: {path}", file=sys.stderr)
        raise SystemExit(1)
    if roots - seen:
        raise SystemExit(f"BDS dependency gate: incomplete listing for {target}: {sorted(roots - seen)}")
    print(f"BDS dependency gate ok {target} (CGO_ENABLED={cgo})")


if __name__ == "__main__":
    tool = sys.argv[1] if len(sys.argv) > 1 else "go"
    host, machine = subprocess.check_output(
        [tool, "env", "GOHOSTOS", "GOHOSTARCH"], text=True
    ).splitlines()
    check_bds_deps(tool, host, machine, "1")
    check_bds_deps(tool, "darwin", "arm64", "0")
    check_bds_deps(tool, "windows", "amd64", "0")
    for cpu in ("amd64", "arm64"):
        check_bds_deps(tool, "linux", cpu, "0")
