#!/usr/bin/env python3
"""Build signed Mac and Linux node releases without copying VM data or introducing deps.

The supplied hbx must already contain node connect. All component paths are
explicit. Publishing uses verified regular-file hardlinks; signing material
stays in a separate 0700 directory and is never copied to the download tree.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
import platform
from pathlib import Path, PurePosixPath
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
LIMA_NAME = 'lima-2.2.1-Darwin-arm64.tar.gz'
LIMA_SHA = '5e9354c0a29c23a85ced15b97268836226a951592ea868167e77038320f6bccf'
LIMA_SUMS_SHA = '86a743008f0788b32d473ff9964c1bd39c3352d043fc123364ab87caf8ca2288'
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
    if (not value.startswith('https://') or not u.hostname or u.username is not None or u.password is not None
            or '?' in value or '#' in value or u.path not in ('', '/') or u.port == 0
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)):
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
        raise ValueError('Lima package or build checksum file failed its pinned digest')
    if LIMA_SHA + '  ' + LIMA_NAME not in sums.read_text():
        raise ValueError('Pinned Lima file is absent from build checksums')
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


TARGETS = ('darwin/arm64', 'linux/amd64', 'linux/arm64')


def render_installer(template, version, checksum, size, public_origin, pins=None, drivers=None):
    pins = pins or {'darwin/arm64': (checksum, size, '')}
    cases = []
    for target, (sha, length, manifest_sha) in pins.items():
        if (target not in TARGETS or not re.fullmatch('[0-9a-f]{64}', sha)
                or type(length) is not int or length <= 0
                or manifest_sha and not re.fullmatch('[0-9a-f]{64}', manifest_sha)):
            raise ValueError('Invalid installer pin')
        suffix = target.replace('/', '-')
        driver = (drivers or {}).get(target, '')
        if driver and (not target.startswith('linux/') or not re.fullmatch('[0-9a-f]{64}', driver)):
            raise ValueError('Invalid BDS helper pin')
        cases.append(f'    {target}) hbx_sha256={sha}; hbx_size={length}; '
                     f'hbx_cli=/downloads/hbx-{suffix}; hbx_manifest={manifest_sha}; hbx_driver={driver} ;;')
    if not ID.fullmatch(version):
        raise ValueError('Invalid release version')
    values = {'__HBX_VERSION__': version, '# __HBX_TARGETS__': '\n'.join(cases),
              '__PUBLIC_ORIGIN__': origin(public_origin)}
    content = template.read_text()
    for key, value in values.items():
        if content.count(key) != 1:
            raise ValueError('Missing or repeated installer placeholder')
        content = content.replace(key, value)
    if any(key in content for key in values):
        raise ValueError('Installer placeholders were not fully replaced')
    return content.encode()


def check_binary(source, system, arch):
    with source.open('rb') as file:
        header = file.read(20)
    if system == 'darwin':
        if header[:4] != bytes.fromhex('cffaedfe') or int.from_bytes(header[4:8], 'little') != 0x0100000c:
            raise ValueError('CLI must be a Darwin ARM64 executable')
    elif (header[:6] != b'\x7fELF\x02\x01'
          or int.from_bytes(header[18:20], 'little') != {'amd64': 62, 'arm64': 183}[arch]):
        raise ValueError(f'{source.name} must be a Linux {arch} ELF executable')


BUDGET = 8 * 2**30


def zstd_metadata(source):
    """Hash the exact decoded stream without materializing a second disk image."""
    raw = hashlib.sha256()
    size = 0
    with subprocess.Popen(['zstd', '-qdc', '--memory=64MB', '--', str(source)],
                          stdout=subprocess.PIPE) as decoder:
        try:
            while chunk := decoder.stdout.read(1024 * 1024):
                size += len(chunk)
                if size > BUDGET:
                    raise ValueError('Unpacked component exceeds the installer budget')
                raw.update(chunk)
        finally:
            decoder.stdout.close()
        if decoder.wait() or not size:
            raise ValueError('Invalid or empty zstd component')
    return dict(format='zst', unpacked_size=size, unpacked_sha256=raw.hexdigest())


BASE_LIMIT = 104857600


def check_base_size(image, kernel=0):
    if image + kernel >= BASE_LIMIT:
        raise ValueError('Compressed node base and kernel must be smaller than 100 MiB')


def verify_node_images(directory):
    """Recheck the native jobs' compressed and raw digests with the release decoder."""
    expected = {'debian-slim-arm64.img.zst'}
    for arch in ('amd64', 'arm64'):
        expected.update({f'rootfs-linux-{arch}.ext4.zst', f'vmlinux-linux-{arch}.zst',
                         f'toolchains-linux-{arch}.ext4.zst'})
    manifest = json.loads(regular(directory / 'node-images-manifest.json').read_text())
    artifacts = manifest['artifacts']
    if set(artifacts) != expected or {p.name for p in directory.glob('*.zst')} != expected:
        raise ValueError('Incomplete or unexpected image set')
    for name in sorted(expected):
        path = regular(directory / name)
        metadata = dict(size=path.stat().st_size, sha256=digest(path), **zstd_metadata(path))
        if metadata != artifacts[name] or metadata['size'] + metadata['unpacked_size'] > BUDGET:
            raise ValueError('Image metadata or installer budget mismatch: ' + name)
    check_base_size(artifacts['debian-slim-arm64.img.zst']['size'])
    for arch in ('amd64', 'arm64'):
        check_base_size(artifacts[f'rootfs-linux-{arch}.ext4.zst']['size'],
                        artifacts[f'vmlinux-linux-{arch}.zst']['size'])


def components(args, target, relay, public_origin):
    system, arch = target.split('/')
    suffix = target.replace('/', '-')
    unpacked = 0
    if system == 'darwin':
        sources = {'hbx': args.cli, 'lima': args.lima, 'guest-helper': args.helper,
                   'image': args.image}
        plugin = getattr(args, 'juicefs', None)
        names = {'hbx': 'hbx-darwin-arm64', 'lima': LIMA_NAME, 'guest-helper': 'sbx-guest-helper-linux-arm64',
                 'juicefs': 'juicefs-1.3.1-linux-arm64.tar.gz', 'image': 'ubuntu-24.04-arm64.img'}
        environment_id = args.environment_id
    else:
        def path(kind):
            return getattr(args, f'linux_{arch}_{kind}')
        sources = {'hbx': path('cli'), 'guest-helper': path('helper'),
                   'image': path('rootfs'), 'kernel': path('kernel'),
                   'firecracker-helper': path('firecracker_helper')}
        plugin = getattr(args, f'linux_{arch}_juicefs', None)
        # Target-specific basenames keep the gateway allowlist unambiguous,
        # even if both ARM64 releases use the same source inode.
        names = {'hbx': f'hbx-{suffix}', 'guest-helper': f'guest-helper-{suffix}',
                 'juicefs': f'juicefs-{suffix}.tar.gz', 'image': f'rootfs-{suffix}.ext4',
                 'kernel': f'vmlinux-{suffix}', 'firecracker-helper': f'sbx-firecracker-helper-{suffix}'}
        environment_id = f'ubuntu-2404-{arch}'
    layer = getattr(args, 'toolchains' if system == 'darwin' else f'linux_{arch}_toolchains', None)
    if layer is not None:
        sources['toolchains'] = layer
        names['toolchains'] = f'toolchains-{suffix}.ext4'
    if plugin is not None:
        sources['juicefs'] = plugin
    sources = {k: regular(v) for k, v in sources.items()}
    check_binary(sources['hbx'], system, arch)
    if system == 'linux':
        check_binary(sources['firecracker-helper'], system, arch)
    check_binary(sources['guest-helper'], 'linux', arch)
    native_arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine())
    if (platform.system().lower(), native_arch) == (system, arch):
        check = subprocess.run([str(sources['hbx']), 'node', 'connect', '--help'], capture_output=True, text=True)
        if check.returncode or any(k not in check.stdout + check.stderr for k in ('-pair', '-server', '-token', '-release-sha256')):
            raise ValueError('Supplied CLI must implement node connect with --token and --pair')
    if system == 'darwin':
        unpacked = lima_size(sources['lima'], regular(args.lima_checksums))
    sizes = {name: source.stat().st_size for name, source in sources.items()}
    compressed = {}
    for name in ('image', 'kernel', 'toolchains'):
        if name in sources and sources[name].suffix == '.zst':
            if name == 'image':
                check_base_size(sizes[name], sizes.get('kernel', 0))
                environment_id = f'debian-slim-{arch}'
                if system == 'darwin':
                    names[name] = 'debian-slim-arm64.img'
            compressed[name] = zstd_metadata(sources[name])
            names[name] += '.zst'
    cost = {key: size + compressed.get(key, {}).get('unpacked_size', 0) for key, size in sizes.items()}
    if min(sizes.values()) <= 0 or cost.pop('toolchains', 0) > BUDGET or sum(cost.values()) + unpacked > BUDGET:
        raise ValueError('Empty component or release exceeds the installer component budget')
    checksums = {name: digest(source) for name, source in sources.items()}
    pinned = json.loads((ROOT / 'images/manifest.json').read_text())
    installed = {name: compressed.get(name, {}).get('unpacked_sha256', sha) for name, sha in checksums.items()}
    image_pin = (getattr(args, 'image_sha256', None) if 'image' in compressed
                 else pinned['images'][arch]['sha256']) if system == 'darwin' else None
    if ('juicefs' in checksums and checksums['juicefs'] != pinned['juicefs'][arch]['sha256'] or
            system == 'darwin' and installed['image'] != image_pin):
        raise ValueError('Guest image or JuiceFS archive does not match the project-pinned source')
    urls = {key: public_origin + '/downloads/' + name for key, name in names.items()}
    artifacts = []
    for name in sources:
        artifact = {'name': name, 'url': urls[name], 'sha256': checksums[name], 'size': sizes[name],
                    'format': 'tar.gz' if name == 'lima' else 'file'}
        if name == 'lima':
            artifact['unpacked_size'] = unpacked
        artifact.update(compressed.get(name, {}))
        artifacts.append(artifact)
    env = {'id': environment_id, 'arch': arch, 'image': urls['image'], 'image_sha256': installed['image']}
    if system == 'linux':
        env.update(kernel=urls['kernel'], kernel_sha256=installed['kernel'])
    manifest = {'version': args.version, 'os': system, 'arch': arch, 'artifacts': artifacts,
                'environment': env, 'relay_region': relay}
    files = {names[k]: (source, checksums[k]) for k, source in sources.items()}
    return manifest, files, checksums, unpacked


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
    targets = getattr(args, 'target', None) or ['darwin/arm64']
    if len(set(targets)) != len(targets):
        raise ValueError('Each target may be specified only once')
    primary = 'darwin/arm64' if 'darwin/arm64' in targets else targets[0]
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
    openssl = args.openssl or shutil.which('openssl')
    if not openssl:
        raise ValueError('An existing OpenSSL with Ed25519 support is required')
    files, releases, pins, digests = {}, {}, {}, {}
    unpacked = 0
    for target in targets:
        manifest, components_by_name, digests[target], extracted = components(args, target, relay, public_origin)
        if files.keys() & components_by_name.keys():
            raise ValueError('Duplicate download name')
        files.update(components_by_name)
        unpacked += extracted
        releases[target] = signed(canonical(manifest), private, openssl)
        cli = manifest['artifacts'][0]
        pins[target] = (cli['sha256'], cli['size'], hashlib.sha256(canonical(releases[target])).hexdigest())
    envelope = releases[primary]
    bootstrap = {'version': 'v1', 'control_url': control_origin, 'ca': ca_text, 'grant_public_key': grant_key,
                 'release': envelope}
    # With no explicit --target retain the old Mac-only wire shape for
    # clients which use DisallowUnknownFields on their first bootstrap.
    if getattr(args, 'target', None):
        bootstrap.update(supported_targets=targets, releases=releases)
    if len(canonical(bootstrap)) >= 2**20:
        raise ValueError('Bootstrap exceeds gateway metadata limit')
    output.parent.mkdir(parents=True, exist_ok=True)
    bootstrap_file.parent.mkdir(parents=True, exist_ok=True)
    # All large files are hardlinks, so this does not duplicate the cached image
    # or the existing binaries. Publishing never chmods or modifies source inodes.
    staging = Path(tempfile.mkdtemp(prefix='.node-release-', dir=output.parent))
    published = False
    previous = None
    try:
        for name, (source, checksum) in files.items():
            target = staging / name
            os.link(source, target)
            if target.is_symlink() or digest(target) != checksum:
                raise ValueError('Linked component changed while packaging')
        write_private(staging / 'release.json', canonical(envelope) + b'\n')
        for name, release in releases.items():
            write_private(staging / ('release-' + name.replace('/', '-') + '.json'), canonical(release))
        write_private(staging / 'install.sh', render_installer(ROOT / 'scripts/install-node.sh', args.version,
                                                             pins[primary][0], pins[primary][1], public_origin, pins,
                                                             {k: v.get('firecracker-helper', '') for k, v in digests.items()}))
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
            'download_bytes': sum(src.stat().st_size for src, _ in files.values()), 'lima_unpacked_bytes': unpacked, 'additional_large_file_copies': 0,
            'previous_release': str(previous) if previous else None, 'component_sha256': digests[primary],
            'target_sha256': digests}


def main():
    if sys.argv[1:2] == ['--verify-node-images']:
        verify = argparse.ArgumentParser(description=verify_node_images.__doc__)
        verify.add_argument('--verify-node-images', type=Path, required=True)
        verify_node_images(verify.parse_args().verify_node_images)
        print('Verified all seven compressed node images and raw digests')
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--origin', required=True)
    parser.add_argument('--control-url', required=True)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--grant-public-key', type=Path, required=True)
    parser.add_argument('--relay-json', type=Path, required=True)
    parser.add_argument('--target', choices=TARGETS, action='append', help='repeat for each target, default darwin/arm64')
    for arch in ('amd64', 'arm64'):
        prefix = f'--linux-{arch}-'
        bindir = ROOT / 'bin' / ('linux-' + arch)
        cache = ROOT / '.cache/images'
        parser.add_argument(prefix + 'cli', type=Path, default=bindir / 'hbx')
        parser.add_argument(prefix + 'helper', type=Path, default=bindir / 'sbx-guest-helper')
        parser.add_argument(prefix + 'firecracker-helper', type=Path, default=bindir / 'sbx-firecracker-helper')
        parser.add_argument(prefix + 'juicefs', type=Path, help='optional pinned JuiceFS archive for this target')
        parser.add_argument(prefix + 'toolchains', type=Path, help='optional ext4 or ext4.zst')
        parser.add_argument(prefix + 'rootfs', type=Path, default=cache / f'rootfs-linux-{arch}.ext4',
                            help='administrator-approved Firecracker rootfs, not a cloud disk image')
        parser.add_argument(prefix + 'kernel', type=Path, default=cache / f'vmlinux-linux-{arch}',
                            help='administrator-approved native Firecracker kernel')
    parser.add_argument('--cli', type=Path, default=ROOT / 'bin/darwin-arm64/hbx')
    parser.add_argument('--helper', type=Path, default=ROOT / 'bin/linux-arm64/sbx-guest-helper')
    parser.add_argument('--lima', type=Path, default=ROOT / '.cache/node-downloads' / LIMA_NAME)
    parser.add_argument('--lima-checksums', type=Path, default=ROOT / '.cache/node-downloads' / (LIMA_NAME + '.sha256'))
    parser.add_argument('--juicefs', type=Path, help='optional pinned JuiceFS archive for macOS nodes')
    parser.add_argument('--image-sha256', help='required approved raw disk SHA-256 for a compressed Mac image')
    parser.add_argument('--toolchains', type=Path, help='optional Mac guest ext4 or ext4.zst')
    parser.add_argument('--image', type=Path, default=ROOT / '.cache/images/ubuntu-24.04-arm64.img')
    parser.add_argument('--environment-id', default='ubuntu-2404-arm64')
    parser.add_argument('--output', type=Path, default=ROOT / '.hbx/node-release/current')
    parser.add_argument('--bootstrap-output', type=Path, help='default .hbx/node-release/onboarding-bootstrap.json with --target, otherwise legacy bootstrap.json')
    parser.add_argument('--private-dir', type=Path, default=ROOT / '.hbx/node-release-private')
    parser.add_argument('--openssl')
    parser.add_argument('--replace', action='store_true', help='retain previous release directory and replace current after complete staging')
    args = parser.parse_args()
    if args.bootstrap_output is None:
        filename = 'onboarding-bootstrap.json' if args.target else 'bootstrap.json'
        args.bootstrap_output = ROOT / '.hbx/node-release' / filename
    try:
        result = package(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        # No subprocess stdout/stderr or private key contents are printed.
        parser.exit(1, 'Release packaging failed: ' + str(error) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
