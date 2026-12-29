#!/usr/bin/env python3
"""Build optional Linux guest adapters and stage the node's driver names."""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MACHINES = {"amd64": 62, "arm64": 183}
DRIVERS = ("layerfs", "juicefs", "sshfs", "ossfs")


def install(arch, directory, replace=False):
    machine = MACHINES[arch]
    directory = Path(directory).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
        raise ValueError("Use a private, non-symlink plugin directory")
    names = [prefix + driver for driver in DRIVERS for prefix in ("hbx-fuse-", "")]
    for name in names:
        destination = directory / name
        if os.path.lexists(destination):
            if not replace or not stat.S_ISREG(destination.lstat().st_mode):
                raise ValueError(f"Refusing to replace {name} without a regular file and --replace")
    with tempfile.TemporaryDirectory(dir=directory, prefix=".fuse-") as work:
        image = Path(work).resolve() / "adapter"
        env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOFLAGS="")
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-o", str(image),
                        "./cmd/hbx-fuse-adapter"], cwd=ROOT, env=env, check=True)
        with image.open("rb") as stream:
            header = stream.read(64)
        if (len(header) != 64 or header[:6] != b"\x7fELF\x02\x01"
                or int.from_bytes(header[18:20], "little") != machine):
            raise ValueError("Unexpected Linux ELF64 architecture")
        image.chmod(0o755)
        for name in names:
            # Link instead of following or truncating an existing executable.
            if replace:
                temporary = image.parent / name
                os.link(image, temporary)
                os.replace(temporary, directory / name)
            else:
                os.link(image, directory / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=MACHINES, required=True, help="Linux guest architecture")
    parser.add_argument("--output-dir", type=Path, default=Path.home() / ".hbx-node/plugins/bin")
    parser.add_argument("--replace", action="store_true", help="Replace existing regular files")
    args = parser.parse_args()
    install(args.arch, args.output_dir, args.replace)
    print(f"Installed four Linux {args.arch} adapters and their node aliases in {args.output_dir}")


if __name__ == "__main__":
    main()
