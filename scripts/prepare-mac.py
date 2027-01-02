#!/usr/bin/env python3
"""Verify a local Debian Slim disk and emit node/CLI recipes; never starts a VM."""
import argparse
import hashlib
from pathlib import Path
import platform
import subprocess
import sys
from dev import ROOT, DEFAULT, disk_guard, save

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--image', type=Path, default=ROOT / '.cache/images/debian-slim-arm64.img')
parser.add_argument('--image-sha256', required=True, help='approved SHA-256 of the raw Debian Slim disk')
parser.add_argument('--with-juicefs', action='store_true', help='also fetch the optional pinned JuiceFS archive')
args = parser.parse_args()
if platform.system() != 'Darwin' or platform.machine() != 'arm64':
    raise SystemExit('This recipe targets macOS ARM64; see images/README.md for Linux')
disk_guard(DEFAULT)
image = args.image.absolute()
if image.is_symlink() or not image.is_file() or image.stat().st_size == 0:
    raise SystemExit('A regular Debian Slim disk image is required')
with image.open('rb') as disk:
    digest = hashlib.file_digest(disk, 'sha256').hexdigest()
if digest != args.image_sha256:
    raise SystemExit('Debian Slim disk SHA-256 mismatch')
if args.with_juicefs:
    subprocess.run([sys.executable, str(ROOT / 'images/fetch.py'), 'juicefs-arm64',
                    str(ROOT / '.cache/images/juicefs-1.3.1-linux-arm64.tar.gz')], check=True)
environment = {'id': 'debian-slim-arm64', 'arch': 'arm64',
               'image': str(image), 'image_sha256': digest,
               'helper_path': str((ROOT / 'bin/sbx-guest-helper-linux-arm64').resolve())}
directory = ROOT / 'artifacts/implementation'
save(directory / 'environment-mac-arm64.json', environment)
save(directory / 'environments-mac-arm64.json', [environment])
print('Verified requested inputs and generated environment-mac-arm64.json; no VM started')
