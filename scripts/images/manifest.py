"""Combine native image checksums without trusting filenames from the network."""
import hashlib
import json
from pathlib import Path
import sys


def finalize(source, output):
    artifacts = {}
    output.mkdir()
    for arch in ('amd64', 'arm64'):
        for row in (source / f'verified-{arch}.tsv').read_text().splitlines():
            name, sha, size, raw_sha = row.split('\t')
            if '/' in name or not name.endswith('.zst') or name in artifacts:
                raise ValueError('Unexpected image name')
            path = source / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('Expected a regular file')
            artifacts[name] = dict(format='zst', size=path.stat().st_size, sha256=sha,
                                   unpacked_size=int(size), unpacked_sha256=raw_sha)
            path.rename(output / name)
    manifest = output / 'node-images-manifest.json'
    manifest.write_text(json.dumps({'artifacts': artifacts}, indent=2, sort_keys=True) + '\n')
    sums = {name: item['sha256'] for name, item in artifacts.items()}
    sums[manifest.name] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    (output / 'SHA256SUMS').write_text(''.join(f'{sha}  {name}\n' for name, sha in sorted(sums.items())))


if __name__ == '__main__':
    finalize(Path(sys.argv[1]), Path(sys.argv[2]))
