#!/usr/bin/env python3
"""Install the approved Go archive inside this checkout; never change system Go."""
import hashlib
import pathlib
import platform
import shutil
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = "1.27.2"
SHA = "76812b213b1b2302c978d28fa52fa92d541704b9e7d9d5db8002c50e4018c4c5"
NAME = f"go{VERSION}.darwin-arm64.tar.gz"

def main():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise SystemExit("This bootstrap targets macOS ARM64; distribute the cross-built Linux binaries")
    if shutil.disk_usage(ROOT).free < 20 * 1024**3:
        raise SystemExit("Insufficient disk: 20 GiB free required")
    target = ROOT / ".tools" / f"go{VERSION}"
    if (target / "go/bin/go").exists():
        print(f"Toolchain already present: {target}")
        return
    archive = ROOT / ".tools/downloads" / NAME
    archive.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(f"https://go.dev/dl/{NAME}", timeout=60) as src, archive.open("wb") as out:
        shutil.copyfileobj(src, out)
    digest = hashlib.file_digest(archive.open("rb"), "sha256").hexdigest()
    if digest != SHA:
        raise SystemExit(f"Go archive checksum mismatch: {digest}")
    target.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        tar.extractall(target, filter="data")
    (ROOT / "scripts/go").chmod(0o755)
    print(f"Installed verified Go {VERSION}; sha256={digest}")

if __name__ == "__main__":
    main()
