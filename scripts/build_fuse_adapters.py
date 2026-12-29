#!/usr/bin/env python3
"""Build optional Linux guest adapters and stage the node's driver names."""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MACHINES = {"amd64": 62, "arm64": 183}
DRIVERS = ("layerfs", "juicefs", "sshfs", "ossfs")


def plugin_directory(directory):
    directory = Path(directory).expanduser().absolute()
    if ".." in directory.parts:
        raise ValueError("Use a plugin directory without parent traversal")
    # Expand only macOS system aliases, never a user-controlled link below them.
    if sys.platform == "darwin" and len(directory.parts) > 2 and directory.parts[1] in ("tmp", "var"):
        alias = Path("/") / directory.parts[1]
        canonical = Path("/private") / alias.name
        if alias.is_symlink() and alias.parent / os.readlink(alias) == canonical:
            directory = canonical.joinpath(*directory.parts[2:])

    # Validate each existing ancestor before creating anything beneath it.
    for part in (*reversed(directory.parents), directory):
        try:
            info = part.lstat()
        except FileNotFoundError:
            part.mkdir(mode=0o700)
            info = part.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Plugin directory components must be real directories")
    if info.st_mode & 0o022:
        raise ValueError("Use a private, non-symlink plugin directory")
    return directory


def check_destinations(directory, names, replace):
    for name in names:
        try:
            info = (directory / name).lstat()
        except FileNotFoundError:
            continue
        if not replace or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Refusing to replace {name} without a regular file and --replace")


def install(arch, directory, replace=False):
    machine = MACHINES[arch]
    directory = plugin_directory(directory)
    names = [prefix + driver for driver in DRIVERS for prefix in ("hbx-fuse-", "")]
    check_destinations(directory, names, replace)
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
        # A destination may have changed while the compiler was running.
        check_destinations(directory, names, replace)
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
