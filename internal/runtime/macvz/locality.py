"""Run in the Linux guest with the image builder's prepare_locale function."""
import base64
import json
import os
from pathlib import Path
import tempfile


def require(condition):
    if not condition:
        raise RuntimeError("guest locality mismatch")


def install_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data.encode())
        os.fchmod(f.fileno(), 0o644)
    os.replace(f.name, path)


def locality(root, plan):
    files = plan["files"]
    etc = root / "etc"
    marker = etc / "hybridbox/locality.json"
    zone = plan["zone"]
    require((root / zone.lstrip("/")).is_file())
    if plan["initialize"] and not os.path.lexists(marker):
        # Only a fresh private boot disk may acquire a new identity.
        require(not os.path.lexists(etc / "hybridbox/sandbox-id"))
        prepare_locale(root)
        for name, data in files.items():
            if name != "/etc/hybridbox/locality.json":
                install_file(root / name.lstrip("/"), data)
        (etc / "localtime").unlink(missing_ok=True)
        (etc / "localtime").symlink_to(zone)
        install_file(marker, files["/etc/hybridbox/locality.json"])

    for name, data in files.items():
        path = root / name.lstrip("/")
        require(not path.is_symlink() and path.is_file())
        info = path.stat()
        require(info.st_uid == root.stat().st_uid and info.st_mode & 0o022 == 0)
        require(info.st_size == len(data.encode()) and path.read_bytes() == data.encode())
    require(os.readlink(etc / "localtime") == zone)
    require(os.readlink(etc / "locale.conf") == "default/locale")
    rules = etc / "tmpfiles.d/debian.conf"
    if not os.path.lexists(rules):
        rules = root / "usr/lib/tmpfiles.d/debian.conf"
    if os.path.lexists(rules):
        require(not rules.is_symlink() and rules.is_file())
        for line in rules.read_bytes().splitlines():
            require(keep_existing_locale(line) == line)

    sys = root / "proc/sys"
    hostname = sys / "kernel/hostname"
    if "/etc/hostname" in files:
        if plan["boot"]:
            hostname.write_text(files["/etc/hostname"])
        require(hostname.read_text().strip() == files["/etc/hostname"].strip())
    conf = sys / "net/ipv6/conf"
    # Disable new interfaces first, then existing interfaces including lo.
    for name in ("default", "all"):
        switch = conf / name / "disable_ipv6"
        if plan["boot"]:
            switch.write_text("1\n")
        require(switch.read_text().strip() == "1")
    for interface in conf.iterdir():
        require((interface / "disable_ipv6").read_text().strip() == "1")
