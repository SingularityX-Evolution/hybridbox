#!/usr/bin/env python3
"""Fetch pinned Mac guest inputs and emit node/CLI recipes; never starts a VM."""
import json
import platform
import subprocess
import sys
from dev import ROOT, DEFAULT, disk_guard, save

if platform.system() != 'Darwin' or platform.machine() != 'arm64':
    raise SystemExit('This recipe targets macOS ARM64; see images/README.md for Linux')
disk_guard(DEFAULT)
for component, filename in [('arm64', 'ubuntu-24.04-arm64.img'),
                            ('juicefs-arm64', 'juicefs-1.3.1-linux-arm64.tar.gz')]:
    subprocess.run([sys.executable, str(ROOT / 'images/fetch.py'), component,
                    str(ROOT / '.cache/images' / filename)], check=True)
manifest = json.loads((ROOT / 'images/manifest.json').read_text())
environment = {'id': 'ubuntu-24-04-arm64', 'arch': 'arm64',
               'image': str(ROOT / '.cache/images/ubuntu-24.04-arm64.img'),
               'image_sha256': manifest['images']['arm64']['sha256'],
               'helper_path': str((ROOT / 'bin/sbx-guest-helper-linux-arm64').resolve())}
directory = ROOT / 'artifacts/implementation'
save(directory / 'environment-mac-arm64.json', environment)
save(directory / 'environments-mac-arm64.json', [environment])
print('Verified image/archive and generated environment-mac-arm64.json; no VM started')
