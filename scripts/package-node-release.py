#!/usr/bin/env python3
"""Build a signed Mac node release without copying VM data or introducing deps.

The supplied sbx must already contain node connect. All component paths are
explicit. Publishing uses verified regular-file hardlinks; signing material
stays in a separate 0700 directory and is never copied to the download tree.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import ssl
import stat
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
LIMA_NAME = 'lima-2.2.1-Darwin-arm64.tar.gz'
LIMA_SHA = '9e9eacce88f37e185c346bad73aa6136f738d8cdf8c3bb23cd42b071824bc66e'
LIMA_SUMS_SHA = '4805ceeb791229ecaddcde32bf04b14742f4d036b343ad5d8c478ba5d220fff2'
ID = re.compile(r'^[a-z][a-z0-9-]{0,62}$')


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def regular(path, private=False):
    path = Path(path).absolute()
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or private and info.st_mode & 0o077:
        raise ValueError('Expected a regular' + (' private' if private else '') + ' file: ' + str(path))
    return path


def origin(value):
    u = urlsplit(value)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('', '/'):
        raise ValueError('An HTTPS origin without credentials, path or query is required')
    if any(c in value for c in "'\"\n\r`$\\"):
        raise ValueError('Origin contains unsupported characters')
    return value.rstrip('/')


def private_dir(path):
    path = Path(path).absolute()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise ValueError('Private release state directory must be 0700 and not a symlink')
    return path


def write_private(path, data):
    fd, name = tempfile.mkstemp(prefix='.release-', dir=Path(path).parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def canonical(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def lima_size(archive, sums):
    if digest(archive) != LIMA_SHA or digest(sums) != LIMA_SUMS_SHA:
        raise ValueError('Lima package or upstream checksum file failed its pinned digest')
    if LIMA_SHA + '  ' + LIMA_NAME not in sums.read_text():
        raise ValueError('Pinned Lima file is absent from upstream SHA256SUMS')
    total = 0
    found_binary = False
    found_guest = False
    with tarfile.open(archive, 'r:gz') as stream:
        for entry in stream:
            name = PurePosixPath(entry.name)
            if name.is_absolute() or '..' in name.parts or '\\' in entry.name:
                raise ValueError('Unsafe Lima archive path')
            if entry.isfile():
                total += entry.size
                found_binary |= str(name) == 'bin/limactl'
                found_guest |= str(name) == 'share/lima/lima-guestagent.Linux-aarch64.gz'
            elif not entry.isdir() and not entry.issym():
                raise ValueError('Unsupported Lima archive entry')
    if not found_binary or not found_guest or total <= 0 or total > 512 * 2**20:
        raise ValueError('Lima package lacks the ARM64 runtime or exceeds the extraction budget')
    return total


def public_relay(path):
    region = json.loads(regular(path).read_text())
    if not isinstance(region, dict) or type(region.get('RegionID')) is not int or not region.get('Nodes'):
        raise ValueError('A configured public DERP region is required')
    if set(region) - {'RegionID', 'RegionCode', 'RegionName', 'Avoid', 'Nodes', 'Latitude', 'Longitude'}:
        raise ValueError('Unexpected DERP region fields')
    for node in region['Nodes']:
        allowed = {'Name', 'RegionID', 'HostName', 'IPv4', 'IPv6', 'STUNPort', 'DERPPort', 'STUNOnly', 'InsecureForTests', 'ForceHTTP', 'CertName', 'CanPort80'}
        if not isinstance(node, dict) or set(node) - allowed:
            raise ValueError('Unexpected DERP node fields')
        host = node.get('HostName', '')
        if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host) or host == 'localhost' or host.endswith('.localhost') or node.get('InsecureForTests') or node.get('ForceHTTP'):
            raise ValueError('Relay must use a verified external HTTPS endpoint')
        for value in (host, node.get('IPv4', ''), node.get('IPv6', '')):
            if not value or value == 'none':
                continue
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if not address.is_global:
                raise ValueError('Loopback/private relay addresses cannot be published to remote nodes')
    return region


def signed(payload, private, openssl):
    key = private / 'release-ed25519.pem'
    if not key.exists():
        generated = subprocess.run([openssl, 'genpkey', '-algorithm', 'ED25519'], check=True, capture_output=True).stdout
        write_private(key, generated)
    regular(key, private=True)
    pub = subprocess.run([openssl, 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], check=True, capture_output=True).stdout
    prefix = bytes.fromhex('302a300506032b6570032100')
    if not pub.startswith(prefix) or len(pub) != len(prefix) + 32:
        raise ValueError('Release signer must be an Ed25519 key')
    with tempfile.TemporaryDirectory(prefix='.sign-', dir=private) as temp:
        source = Path(temp) / 'payload.json'
        source.write_bytes(payload)
        signature = subprocess.run([openssl, 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(source)], check=True, capture_output=True).stdout
    if len(signature) != 64:
        raise ValueError('Invalid release signature size')
    return {'payload': base64.b64encode(payload).decode(), 'signature': base64.b64encode(signature).decode(), 'public_key': base64.b64encode(pub[-32:]).decode()}


def render_installer(template, version, checksum, size, public_origin):
    values = {'__SBX_VERSION__': version, '__SBX_SHA256__': checksum, '__SBX_SIZE__': str(size), '__PUBLIC_ORIGIN__': public_origin}
    content = template.read_text()
    for key, value in values.items():
        content = content.replace(key, value)
    if any(key in content for key in values):
        raise ValueError('Installer placeholders were not fully replaced')
    return content.encode()


def package(args):
    public_origin, control_origin = origin(args.origin), origin(args.control_url)
    if not ID.fullmatch(args.version) or not ID.fullmatch(args.environment_id):
        raise ValueError('Version and environment ID must use the protocol ID format')
    output = Path(args.output).absolute()
    bootstrap_file = Path(args.bootstrap_output).absolute()
    private = private_dir(args.private_dir)
    if output == private or output in private.parents or private in output.parents:
        raise ValueError('Signing keys must remain separate from the public release directory')
    if bootstrap_file == private or private in bootstrap_file.parents or bootstrap_file.suffix != '.json':
        raise ValueError('Public bootstrap must be a JSON file outside the signing key directory')
    if bootstrap_file == output or output in bootstrap_file.parents:
        raise ValueError('Bootstrap metadata must be separate from the download directory')
    if output.is_symlink():
        raise ValueError('Public release directory may not be a symlink')
    if output.exists():
        if not args.replace:
            raise ValueError('Output exists; choose a new release directory or explicitly use --replace')
        previous_manifest = json.loads(regular(output / 'release.json').read_text())
        if set(previous_manifest) != {'payload', 'signature', 'public_key'}:
            raise ValueError('Refusing to replace a directory without an owned release manifest')
    sources = {
        'sbx': regular(args.cli),
        'lima': regular(args.lima),
        'guest-helper': regular(args.helper),
        'juicefs': regular(args.juicefs),
        'image': regular(args.image),
    }
    # Validate the new command exists before publishing a binary from an older build.
    check = subprocess.run([str(sources['sbx']), 'node', 'connect', '--help'], capture_output=True, text=True)
    if check.returncode or '-pair' not in check.stdout + check.stderr or '-server' not in check.stdout + check.stderr:
        raise ValueError('Supplied CLI does not implement node connect; build the new CLI first')
    sizes = {name: source.stat().st_size for name, source in sources.items()}
    if any(size <= 0 for size in sizes.values()):
        raise ValueError('Empty release component')
    unpacked = lima_size(sources['lima'], regular(args.lima_checksums))
    if sum(sizes.values()) + unpacked > 8 * 2**30:
        raise ValueError('Release exceeds the installer component budget')
    relay = public_relay(args.relay_json)
    ca_file = regular(args.ca)
    ca_text = ca_file.read_text()
    certificates = re.findall(r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----', ca_text)
    remaining = ca_text
    for certificate in certificates:
        remaining = remaining.replace(certificate, '', 1)
    if not certificates or remaining.strip():
        raise ValueError('Bootstrap CA input must contain only public certificates')
    ssl.create_default_context(cafile=str(ca_file))
    grant_key = regular(args.grant_public_key).read_text().strip()
    if len(base64.b64decode(grant_key, validate=True)) != 32:
        raise ValueError('Grant public key is not Ed25519')
    names = {'sbx': 'sbx-darwin-arm64', 'lima': LIMA_NAME, 'guest-helper': 'sbx-guest-helper-linux-arm64', 'juicefs': 'juicefs-1.3.1-linux-arm64.tar.gz', 'image': 'ubuntu-24.04-arm64.img'}
    checksums = {name: digest(source) for name, source in sources.items()}
    image_manifest = json.loads((ROOT / 'images/manifest.json').read_text())
    if checksums['image'] != image_manifest['images']['arm64']['sha256'] or checksums['juicefs'] != image_manifest['juicefs']['arm64']['sha256']:
        raise ValueError('Guest image or JuiceFS archive does not match the project-pinned source')
    with sources['sbx'].open('rb') as file:
        header = file.read(8)
    if header[:4] != bytes.fromhex('cffaedfe') or int.from_bytes(header[4:8], 'little') != 0x0100000c:
        raise ValueError('CLI must be a Darwin ARM64 executable')
    with sources['guest-helper'].open('rb') as file:
        header = file.read(20)
    if header[:6] != b'\x7fELF\x02\x01' or int.from_bytes(header[18:20], 'little') != 183:
        raise ValueError('Guest helper must be a Linux ARM64 ELF executable')
    artifacts = []
    for name in ('sbx', 'lima', 'guest-helper', 'juicefs', 'image'):
        artifact = {'name': name, 'url': public_origin + '/downloads/' + names[name], 'sha256': checksums[name], 'size': sizes[name], 'format': 'tar.gz' if name == 'lima' else 'file'}
        if name == 'lima':
            artifact['unpacked_size'] = unpacked
        artifacts.append(artifact)
    manifest = {'version': args.version, 'os': 'darwin', 'arch': 'arm64', 'artifacts': artifacts,
                'environment': {'id': args.environment_id, 'arch': 'arm64', 'image': public_origin + '/downloads/' + names['image'], 'image_sha256': checksums['image']},
                'relay_region': relay}
    openssl = args.openssl or shutil.which('openssl')
    if not openssl:
        raise ValueError('An existing OpenSSL with Ed25519 support is required')
    envelope = signed(canonical(manifest), private, openssl)
    bootstrap = {'version': 'v1', 'control_url': control_origin, 'ca': ca_text, 'grant_public_key': grant_key, 'release': envelope}
    output.parent.mkdir(parents=True, exist_ok=True)
    bootstrap_file.parent.mkdir(parents=True, exist_ok=True)
    # All large files are hardlinks, so this does not duplicate the cached image
    # or the existing binaries. Publishing never chmods or modifies source inodes.
    staging = Path(tempfile.mkdtemp(prefix='.node-release-', dir=output.parent))
    published = False
    previous = None
    try:
        for name, source in sources.items():
            target = staging / names[name]
            os.link(source, target)
            if target.is_symlink() or digest(target) != checksums[name]:
                raise ValueError('Linked component changed while packaging')
        write_private(staging / 'release.json', canonical(envelope) + b'\n')
        write_private(staging / 'install.sh', render_installer(ROOT / 'scripts/install-node.sh', args.version, checksums['sbx'], sizes['sbx'], public_origin))
        subprocess.run(['sh', '-n', str(staging / 'install.sh')], check=True, capture_output=True)
        if output.exists():
            previous = output.with_name(output.name + '.previous-' + str(time.time_ns()))
            os.rename(output, previous)
        try:
            os.rename(staging, output)
        except Exception:
            if previous is not None:
                os.rename(previous, output)
            raise
        published = True
        write_private(bootstrap_file, canonical(bootstrap) + b'\n')
    finally:
        if not published:
            shutil.rmtree(staging)
    return {'version': args.version, 'output': str(output), 'bootstrap': str(bootstrap_file), 'signing_public_key': envelope['public_key'],
            'download_bytes': sum(sizes.values()), 'lima_unpacked_bytes': unpacked, 'additional_large_file_copies': 0,
            'previous_release': str(previous) if previous else None, 'component_sha256': checksums}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--origin', required=True)
    parser.add_argument('--control-url', required=True)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--grant-public-key', type=Path, required=True)
    parser.add_argument('--relay-json', type=Path, required=True)
    parser.add_argument('--cli', type=Path, default=ROOT / 'bin/darwin-arm64/sbx')
    parser.add_argument('--helper', type=Path, default=ROOT / 'bin/linux-arm64/sbx-guest-helper')
    parser.add_argument('--lima', type=Path, default=ROOT / '.cache/node-downloads' / LIMA_NAME)
    parser.add_argument('--lima-checksums', type=Path, default=ROOT / '.cache/node-downloads/SHA256SUMS')
    parser.add_argument('--juicefs', type=Path, default=ROOT / '.cache/images/juicefs-1.3.1-linux-arm64.tar.gz')
    parser.add_argument('--image', type=Path, default=ROOT / '.cache/images/ubuntu-24.04-arm64.img')
    parser.add_argument('--environment-id', default='ubuntu-2404-arm64')
    parser.add_argument('--output', type=Path, default=ROOT / '.sbx/node-release/current')
    parser.add_argument('--bootstrap-output', type=Path, default=ROOT / '.sbx/node-release/bootstrap.json')
    parser.add_argument('--private-dir', type=Path, default=ROOT / '.sbx/node-release-private')
    parser.add_argument('--openssl')
    parser.add_argument('--replace', action='store_true', help='retain previous release directory and replace current after complete staging')
    args = parser.parse_args()
    try:
        result = package(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        # No subprocess stdout/stderr or private key contents are printed.
        parser.exit(1, 'Release packaging failed: ' + str(error) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
