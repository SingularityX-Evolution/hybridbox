"""Run inside the Ubuntu image chroot after package installation."""
from pathlib import Path


def keep_existing_locale(line):
    fields = line.split()
    if (len(fields) == 7 and fields[0] in (b"L+", b"L+!", b"L!+")
            and fields[1] == b"/etc/default/locale" and fields[-1] == b"../locale.conf"):
        return line.replace(b"+", b"", 1)
    return line


def prepare_locale(root):
    # An override shadows the entire vendor file. Keep every unrelated rule
    # and any boot-only modifier, removing only the forced replacement flag.
    override = root / "etc/tmpfiles.d/debian.conf"
    vendor = root / "usr/lib/tmpfiles.d/debian.conf"
    source = override if override.exists() else vendor
    if source.is_file():
        data = source.read_bytes()
        updated = b"".join(keep_existing_locale(line) for line in data.splitlines(keepends=True))
        if updated != data:
            override.parent.mkdir(parents=True, exist_ok=True)
            override.unlink(missing_ok=True)
            override.write_bytes(updated)

    # The runtime writes the capsule into this regular file before first boot.
    locale = root / "etc/default/locale"
    conf = root / "etc/locale.conf"
    if locale.is_symlink():
        locale.unlink()
    if not locale.exists():
        locale.write_bytes(conf.read_bytes() if conf.is_file() else b"")
    conf.unlink(missing_ok=True)
    conf.symlink_to("default/locale")


if __name__ == "__main__":
    prepare_locale(Path.cwd())
