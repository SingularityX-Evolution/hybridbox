import base64
import importlib.util
import hashlib
from unittest.mock import patch
from types import SimpleNamespace
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('package_node_release', Path(__file__).with_name('package-node-release.py'))
package = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(package)


class NodeReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hbx-package-test-')
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    @unittest.skipUnless(shutil.which('zstd'), 'zstd CLI unavailable')
    def test_zstd_rejects_truncated_or_oversize_components(self):
        path = self.root / 'raw.zst'
        path.write_bytes(subprocess.check_output(['zstd', '-qc'], input=b'toolchains'))
        with patch.object(package, 'BUDGET', 5), self.assertRaisesRegex(ValueError, 'budget'):
            package.zstd_metadata(path)
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, 'Invalid'):
            package.zstd_metadata(path)

    def test_base_budget_includes_kernel_and_rejects_exact_limit(self):
        package.check_base_size(104857598, 1)
        with self.assertRaisesRegex(ValueError, '100 MiB'):
            package.check_base_size(104857599, 1)
        with self.assertRaisesRegex(ValueError, '100 MiB'):
            package.check_base_size(104857600)

    @unittest.skipUnless(shutil.which('zstd'), 'zstd CLI unavailable')
    def test_native_image_manifest_round_trip(self):
        incoming = self.root / 'incoming'
        incoming.mkdir()
        output = self.root / 'images-out'
        for arch in ('amd64', 'arm64'):
            names = [f'rootfs-linux-{arch}.ext4', f'vmlinux-linux-{arch}', f'toolchains-linux-{arch}.ext4']
            if arch == 'arm64':
                names.append('debian-slim-arm64.img')
            rows = []
            for name in names:
                raw = name.encode()
                path = incoming / (name + '.zst')
                path.write_bytes(subprocess.check_output(['zstd', '-qc'], input=raw))
                rows.append(f'{path.name}\t{package.digest(path)}\t{len(raw)}\t{hashlib.sha256(raw).hexdigest()}\n')
            (incoming / f'verified-{arch}.tsv').write_text(''.join(rows))
        subprocess.run(['python3', Path(__file__).with_name('images') / 'manifest.py', incoming, output], check=True)
        subprocess.run(['python3', SPEC.origin, '--verify-node-images', output], check=True, capture_output=True)
        self.assertEqual(len((output / 'SHA256SUMS').read_text().splitlines()), 8)
        path = output / 'node-images-manifest.json'
        data = json.loads(path.read_text())
        data['artifacts']['debian-slim-arm64.img.zst']['unpacked_sha256'] = 'a' * 64
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'mismatch'):
            package.verify_node_images(output)

    def test_origin_rejects_script_injection_and_insecure_transport(self):
        for origin in ['http://example.test', 'https://example.test/path', "https://example.test/'", 'https://user:secret@example.test', 'https://example.test/?token=secret']:
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                package.origin(origin)
        self.assertEqual(package.origin('https://sandbox.example.test:9443/'), 'https://sandbox.example.test:9443')

    def test_mac_preparation_fetches_plugin_only_on_request(self):
        script = Path(__file__).with_name('prepare-mac.py')
        image = self.root / 'debian-slim-arm64.img'
        image.write_bytes(b'slim')
        argv = [str(script), '--image', str(image), '--image-sha256', package.digest(image)]
        for flags, expected in [([], []), (['--with-juicefs'], ['juicefs-arm64'])]:
            with self.subTest(flags=flags), patch('sys.argv', argv + flags), \
                    patch('platform.system', return_value='Darwin'), patch('platform.machine', return_value='arm64'), \
                    patch('dev.disk_guard'), patch('dev.save') as save, patch('subprocess.run') as fetch, patch('builtins.print'):
                runpy.run_path(str(script))
                self.assertEqual(save.call_args.args[1][0]['id'], 'debian-slim-arm64')
                self.assertEqual([call.args[0][2] for call in fetch.call_args_list], expected)
        image.write_bytes(b'changed')
        with patch('sys.argv', argv), patch('platform.system', return_value='Darwin'), \
                patch('platform.machine', return_value='arm64'), patch('dev.disk_guard'), \
                patch('dev.save') as save, self.assertRaisesRegex(SystemExit, 'SHA-256 mismatch'):
            runpy.run_path(str(script))
        save.assert_not_called()

    def test_private_key_is_separate_and_signature_verifies(self):
        openssl = shutil.which('openssl')
        if not openssl:
            self.skipTest('Existing OpenSSL unavailable')
        private = package.private_dir(self.root / 'private')
        payload = package.canonical({'version': 'test-v1', 'unchanged': True})
        envelope = package.signed(payload, private, openssl)
        envelope2 = package.signed(payload, private, openssl)
        self.assertEqual(envelope, envelope2)
        key = private / 'release-ed25519.pem'
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(private.stat().st_mode & 0o777, 0o700)
        raw_public = base64.b64decode(envelope['public_key'])
        self.assertEqual(len(raw_public), 32)
        public = self.root / 'public.pem'
        public.write_bytes(subprocess.run([openssl, 'pkey', '-in', str(key), '-pubout'], capture_output=True, check=True).stdout)
        data, signature = self.root / 'data.json', self.root / 'signature'
        data.write_bytes(payload)
        signature.write_bytes(base64.b64decode(envelope['signature']))
        result = subprocess.run([openssl, 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(public), '-in', str(data), '-sigfile', str(signature)], capture_output=True)
        self.assertEqual(result.returncode, 0)
        data.write_bytes(b'tampered')
        result = subprocess.run([openssl, 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(public), '-in', str(data), '-sigfile', str(signature)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def test_public_component_must_be_regular_not_symlink(self):
        original = self.root / 'source'
        original.write_text('test')
        link = self.root / 'link'
        link.symlink_to(original)
        with self.assertRaises(ValueError):
            package.regular(link)
        self.assertEqual(package.regular(original), original)

    def test_relay_cannot_silently_publish_local_test_mode(self):
        path = self.root / 'relay.json'
        for node in [{'HostName': '127.0.0.1'}, {'HostName': 'localhost'}, {'HostName': 'relay.example.test', 'InsecureForTests': True}, {'HostName': 'relay.example.test', 'IPv4': '192.168.1.2'}, {'HostName': 'relay.example.test', 'ForceHTTP': True}]:
            path.write_text(json.dumps({'RegionID': 900, 'Nodes': [node]}))
            with self.subTest(node=node), self.assertRaises(ValueError):
                package.public_relay(path)
        path.write_text(json.dumps({'RegionID': 900, 'Nodes': [{'Name': 'relay-a', 'RegionID': 900, 'HostName': 'relay.example.test', 'DERPPort': 9443}]}))
        self.assertEqual(package.public_relay(path)['RegionID'], 900)

    def test_rendered_installer_is_pinned_and_parses(self):
        template = Path(__file__).with_name('install-node.sh')
        script = package.render_installer(template, 'test-v1', 'a' * 64, 1234, 'https://sandbox.example.test:9443')
        self.assertNotIn(b'__HBX_VERSION__', script)
        self.assertNotIn(b'__PUBLIC_ORIGIN__', script)
        self.assertNotIn(b'__HBX_TARGETS__', script)
        self.assertNotIn(b'sbx_', script)
        self.assertNotIn(b'__SBX_', script)
        self.assertIn(b'/.hbx-node', script)
        self.assertIn(b'-C -', script)
        self.assertIn(b'--retry 3 --retry-delay 2', script)
        self.assertIn(b'--speed-limit 1024 --speed-time 60', script)
        self.assertNotIn(b'--max-time 180', script)
        self.assertIn(b'curl_download "$hbx_origin/downloads/sbx-firecracker-helper-', script)
        self.assertIn(b'hbx_clean_retry', script)
        path = self.root / 'install.sh'
        path.write_bytes(script)
        self.assertEqual(subprocess.run(['sh', '-n', str(path)], capture_output=True).returncode, 0)
        self.assertIn(b'--max-filesize "$hbx_size"', script)
        self.assertIn(b'/downloads/hbx-darwin-arm64', script)
        self.assertIn(b'"$hbx_state/bin/hbx" node connect', script)
        self.assertIn(('a' * 64).encode(), script)

    def test_default_base_paths_are_compressed_and_environment_cannot_be_overridden(self):
        flags = ['package-node-release.py', '--version', 'test', '--origin', 'origin', '--control-url', 'control',
                 '--ca', 'ca', '--grant-public-key', 'key', '--relay-json', 'relay']
        with patch('sys.argv', flags), patch.object(package, 'package', return_value={}) as build, patch('builtins.print'):
            package.main()
            args = build.call_args.args[0]
            self.assertEqual(args.image.name, 'debian-slim-arm64.img.zst')
            for arch in ('amd64', 'arm64'):
                self.assertEqual(getattr(args, f'linux_{arch}_rootfs').name, f'rootfs-linux-{arch}.ext4.zst')
                self.assertEqual(getattr(args, f'linux_{arch}_kernel').name, f'vmlinux-linux-{arch}.zst')
        with patch('sys.argv', flags + ['--environment-id', 'ubuntu-2404-arm64']), patch('sys.stderr'), self.assertRaises(SystemExit):
            package.main()

    @unittest.skipUnless(shutil.which('zstd'), 'zstd CLI unavailable')
    def test_multi_target_package_has_independent_signatures_and_unique_names(self):
        openssl = shutil.which('openssl')
        self.assertIsNotNone(openssl)
        def source(name, data):
            path = self.root / name
            path.write_bytes(data)
            return path

        def elf(arch):
            return b'\x7fELF\x02\x01' + bytes(12) + (62 if arch == 'amd64' else 183).to_bytes(2, 'little')

        # Fixture binary headers, small image pins and a Lima size fixture.
        # Signing, hardlinks, bootstrap and the rendered installer are real.
        images, scripts = self.root / 'images', self.root / 'scripts'
        images.mkdir()
        scripts.mkdir()
        shutil.copyfile(Path(__file__).with_name('install-node.sh'), scripts / 'install-node.sh')
        def compressed(path):
            dest = path.with_suffix('.zst')
            subprocess.run(['zstd', '-q', str(path), '-o', str(dest)], check=True)
            return dest

        image = source('image', b'slim')
        juice = source('juice', b'archive')
        pins = {'juicefs': {arch: {'sha256': package.digest(juice)} for arch in ('amd64', 'arm64')}}
        (images / 'manifest.json').write_text(json.dumps(pins))
        args = SimpleNamespace(origin='https://example.test', control_url='https://control.example.test',
                               version='test-release', openssl=openssl,
                               target=['linux/arm64', 'darwin/arm64', 'linux/amd64'],
                               output=self.root / 'downloads', private_dir=self.root / 'private',
                               bootstrap_output=self.root / 'onboarding-bootstrap.json',
                               relay_json=source('relay', b'{"RegionID":901,"Nodes":[{"HostName":"relay.example.test"}]}'),
                               ca=source('ca', b'-----BEGIN CERTIFICATE-----\nY2E=\n-----END CERTIFICATE-----\n'),
                               grant_public_key=source('grant', base64.b64encode(os.urandom(32))),
                               cli=source('mac', bytes.fromhex('cffaedfe0c000001')),
                               helper=source('helper', elf('arm64')), juicefs=None, image=image,
                               lima=source('lima', b'tar'), lima_checksums=source('sums', b'pins'))
        for arch in ('amd64', 'arm64'):
            for key, value in {'cli': source('cli-' + arch, elf(arch)), 'helper': source(arch, elf(arch)),
                               'firecracker_helper': source('driver-' + arch, elf(arch)),
                               'kernel': source('kernel-' + arch, b'kernel'), 'juicefs': None,
                               'rootfs': source('root-' + arch, b'rootfs')}.items():
                setattr(args, 'linux_' + arch + '_' + key, value)
        with patch.object(package, 'ROOT', self.root), patch.object(package.platform, 'system', return_value='fixture'), \
                patch.object(package, 'lima_size', return_value=12), patch.object(package.ssl, 'create_default_context'):
            args.image_sha256 = package.digest(image)
            with self.assertRaisesRegex(ValueError, 'compressed'):
                package.components(args, 'darwin/arm64', {}, args.origin)
            args.image = self.root / 'missing.img.zst'
            with self.assertRaises(FileNotFoundError):
                package.components(args, 'darwin/arm64', {}, args.origin)
            args.image = compressed(image)
            for arch in ('amd64', 'arm64'):
                for name in ('rootfs', 'kernel'):
                    with self.assertRaisesRegex(ValueError, 'compressed'):
                        package.components(args, 'linux/' + arch, {}, args.origin)
                    attr = f'linux_{arch}_{name}'
                    setattr(args, attr, compressed(getattr(args, attr)))
            with patch.object(package, 'BASE_LIMIT', args.linux_amd64_rootfs.stat().st_size + args.linux_amd64_kernel.stat().st_size), self.assertRaisesRegex(ValueError, '100 MiB'):
                package.components(args, 'linux/amd64', {}, args.origin)
            package.package(args)
            boot = json.loads(args.bootstrap_output.read_bytes())
            self.assertEqual(boot['supported_targets'], args.target)
            self.assertEqual(boot['release'], boot['releases']['darwin/arm64'])
            self.assertEqual(boot['release'], json.loads((args.output / 'release.json').read_bytes()))
            names = set()
            for target in args.target:
                data = (args.output / ('release-' + target.replace('/', '-') + '.json')).read_bytes()
                envelope = json.loads(data)
                self.assertEqual(boot['releases'][target], envelope)
                self.assertIn(hashlib.sha256(data).hexdigest(), (args.output / 'install.sh').read_text())
                payload = base64.b64decode(envelope['payload'])
                self.assertEqual(package.signed(payload, args.private_dir, openssl), envelope)
                manifest = json.loads(payload)
                self.assertEqual(target, manifest['os'] + '/' + manifest['arch'])
                self.assertEqual(manifest['arch'], manifest['environment']['arch'])
                expected_id = 'debian-slim-' + manifest['arch']
                self.assertEqual(manifest['environment']['id'], expected_id)
                runtime = 'kernel' if target.startswith('linux/') else 'lima'
                self.assertEqual({item['name'] for item in manifest['artifacts']},
                                 {'hbx', 'image', 'guest-helper', runtime} |
                                 ({'firecracker-helper'} if target.startswith('linux/') else set()))
                if target.startswith('linux/'):
                    driver = next(a for a in manifest['artifacts'] if a['name'] == 'firecracker-helper')
                    self.assertIn('hbx_driver=' + driver['sha256'], (args.output / 'install.sh').read_text())
                self.assertFalse(list(args.output.glob('juicefs*')))
                for artifact in manifest['artifacts']:
                    name = artifact['url'].split('/')[-1]
                    self.assertNotIn(name, names)
                    names.add(name)
                    self.assertEqual(artifact['sha256'], package.digest(args.output / name))
                self.assertEqual('kernel' in manifest['environment'], target.startswith('linux/'))
            args.target = ['linux/amd64']
            args.output = self.root / 'single'
            package.package(args)
            single = json.loads(args.bootstrap_output.read_bytes())
            self.assertEqual(single['release'], boot['releases']['linux/amd64'])
            args.target = None
            args.output = self.root / 'legacy'
            package.package(args)
            legacy = json.loads(args.bootstrap_output.read_bytes())
            self.assertEqual(set(legacy), {'version', 'control_url', 'ca', 'grant_public_key', 'release'})
            self.assertEqual(legacy['release'], boot['release'])
            args.output = self.root / 'with-plugin'
            args.target = list(package.TARGETS)
            args.juicefs = args.linux_amd64_juicefs = juice
            package.package(args)
            with_plugin = json.loads(args.bootstrap_output.read_bytes())
            for target, release in with_plugin['releases'].items():
                entries = json.loads(base64.b64decode(release['payload']))['artifacts']
                plugins = [item for item in entries if item['name'] == 'juicefs']
                if target == 'linux/arm64':
                    self.assertEqual(plugins, [])
                    continue
                self.assertEqual(len(plugins), 1)
                self.assertEqual(plugins[0]['sha256'], package.digest(juice))
                self.assertTrue((args.output / plugins[0]['url'].split('/')[-1]).samefile(juice))
            args.toolchains = args.linux_arm64_toolchains = compressed(source('tools', b'tools'))
            args.output = self.root / 'compressed'
            package.package(args)
            packed = json.loads(args.bootstrap_output.read_bytes())
            for target, release in packed['releases'].items():
                m = json.loads(base64.b64decode(release['payload']))
                by_name = {a['name']: a for a in m['artifacts']}
                expected_id = 'debian-slim-' + m['arch']
                self.assertEqual(m['environment']['id'], expected_id)
                self.assertEqual(by_name['hbx']['format'], 'file')
                self.assertEqual('toolchains' in by_name, target != 'linux/amd64')
                for name, item in by_name.items():
                    if item['format'] != 'zst':
                        self.assertNotIn('unpacked_sha256', item)
                        continue
                    file = args.output / item['url'].split('/')[-1]
                    raw = subprocess.check_output(['zstd', '-qdc', str(file)])
                    self.assertEqual(item['size'], file.stat().st_size)
                    self.assertEqual(item['sha256'], package.digest(file))
                    self.assertEqual(item['unpacked_size'], len(raw))
                    self.assertEqual(item['unpacked_sha256'], hashlib.sha256(raw).hexdigest())
                    if name != 'toolchains':
                        self.assertEqual(item['unpacked_sha256'], m['environment'][name + '_sha256'])
            args.image_sha256 = '0' * 64
            args.output = self.root / 'bad-image-pin'
            with self.assertRaisesRegex(ValueError, 'pinned'):
                package.package(args)
            args.image_sha256 = package.digest(image)
            args.output = self.root / 'bad-plugin'
            args.juicefs = source('wrong-archive', b'wrong')
            with self.assertRaisesRegex(ValueError, 'pinned'):
                package.package(args)
            self.assertFalse(args.output.exists())
            args.target = ['linux/amd64']
            args.output = self.root / 'wrong'
            args.linux_amd64_cli = args.linux_arm64_cli
            with self.assertRaisesRegex(ValueError, 'ELF'):
                package.package(args)

    def test_installer_selects_verified_cli_and_fails_closed(self):
        origin = 'https://example.test'
        tools = self.root / 'tools'
        tools.mkdir()

        def tool(name, content):
            path = tools / name
            path.write_text('#!/bin/sh\nset -eu\n' + content)
            path.chmod(0o700)

        tool('uname', 'case "$1" in -s) echo "$OS_NAME" ;; -m) echo "$MACHINE" ;; esac\n')
        tool('stat', 'echo 700\n')
        tool('df', "printf 'volume\\nfs 0 0 99999999\\n'\n")
        tool('sleep', 'exit 0')
        tool('sudo', 'touch "$FIXTURES/sudo-called"\nexit 1')
        tool('curl', '''
echo "$*" > "$FIXTURES/curl-flags"
resume=no
while [ "$1" != "-o" ]; do
    if [ "$1" = "-C" ] && [ "$2" = "-" ]; then resume=yes; fi
    url=$1
    shift
done
src="$FIXTURES/$(basename "$url")"
case "$(basename "$src")" in
    sbx-firecracker-helper-*)
        basename "$src" > "$FIXTURES/driver-request"
        exit 22 ;;
    hbx-*)
        [ "$resume" = yes ] || exit 1
        if [ -f "$FIXTURES/interrupt" ]; then
            rm "$FIXTURES/interrupt"
            head -c 10 "$src" > "$2"
            exit 18
        fi
        if [ -f "$FIXTURES/corrupt" ]; then
            rm "$FIXTURES/corrupt"
            tr h x < "$src" > "$2"
            exit 0
        fi
        if [ -f "$FIXTURES/oversize" ]; then
            rm "$FIXTURES/oversize"
            cp "$src" "$2"
            echo extra >> "$2"
            exit 0
        fi
        if [ -s "$2" ]; then
            [ "$(wc -c < "$2" | tr -d ' ')" = 10 ] || exit 33
            tail -c +11 "$src" >> "$2"
            touch "$FIXTURES/resumed"
            exit 0
        fi ;;
esac
cp "$src" "$2"
''')
        pins = {}
        for target in package.TARGETS:
            suffix = target.replace('/', '-')
            cli = self.root / ('hbx-' + suffix)
            cli.write_text('#!/bin/sh\necho "' + target + ' $*" > "$FIXTURES/called"\n')
            manifest = self.root / ('release-' + suffix + '.json')
            manifest.write_text(target)
            pins[target] = (package.digest(cli), cli.stat().st_size, package.digest(manifest))
        script = self.root / 'install.sh'
        script.write_bytes(package.render_installer(Path(__file__).with_name('install-node.sh'), 'test-v1',
                                                    None, None, origin, pins))
        called = self.root / 'called'

        def run(os_name, machine, flag='--token', state=None, installer=script, progress=''):
            called.unlink(missing_ok=True)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'], OS_NAME=os_name,
                       MACHINE=machine, HOME=str(self.root), FIXTURES=str(self.root), HBX_PROGRESS=progress)
            args = ['/bin/sh', str(installer), '--connect', '--server', origin, flag, 'pair-id']
            if state is not None:
                args.extend(['--state', str(state)])
            return subprocess.run(args, env=env, capture_output=True, text=True)

        self.assertEqual(subprocess.run(['/bin/sh', str(script), '--help'], capture_output=True).returncode, 0)
        legacy = self.root / '.sbx-node'
        legacy.mkdir(mode=0o700)
        for marker in ('installation.json', 'node.json'):
            (legacy / marker).write_text('{}')
            result = run('Darwin', 'arm64')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--state ' + str(legacy), called.read_text())
            self.assertFalse((self.root / '.hbx-node').exists())
            custom = self.root / 'preferred'
            self.assertEqual(run('Darwin', 'arm64', state=custom).returncode, 0)
            self.assertIn('--state ' + str(custom), called.read_text())
            (legacy / marker).unlink()
        for mode in ('', '0', '1'):
            result = run('Linux', 'arm64', progress=mode)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Downloading hybridbox CLI (linux/arm64, 0.0 MiB)', result.stderr)
            flags = (self.root / 'curl-flags').read_text()
            self.assertIn('--location', flags)
            self.assertEqual('--silent' in flags, mode != '1')
            self.assertIn('--connect-timeout 15 --speed-limit 1024 --speed-time 60', flags)
        protected = self.root / 'protected'
        (protected / 'runtime/mac').mkdir(parents=True)
        (protected / 'bin').mkdir()
        live = protected / 'bin/hbx'
        live.write_bytes(b'preserve installed image')
        blocked = run('Darwin', 'arm64', state=protected)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertEqual(json.loads(blocked.stderr)['code'], 'rollback_blocked')
        self.assertEqual(live.read_bytes(), b'preserve installed image')
        self.assertFalse(called.exists())
        live.write_bytes((self.root / 'hbx-darwin-arm64').read_bytes())
        live.chmod(0o700)
        inode = live.stat().st_ino
        self.assertEqual(run('Darwin', 'arm64', state=protected).returncode, 0)
        self.assertEqual(live.stat().st_ino, inode)
        (self.root / 'interrupt').touch()
        self.assertEqual(run('Linux', 'arm64').returncode, 0)
        self.assertTrue((self.root / 'resumed').exists())
        self.assertIn('--state ' + str(self.root / '.hbx-node'), called.read_text())
        (legacy / 'node.json').write_text('{}')
        (self.root / 'corrupt').touch()
        recovered = run('Linux', 'arm64')
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertIn('CLI SHA256 mismatch', recovered.stderr)
        self.assertIn('--state ' + str(self.root / '.hbx-node'), called.read_text())
        (self.root / 'oversize').touch()
        recovered = run('Linux', 'arm64')
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertEqual(recovered.stderr.count('CLI download interrupted'), 1, recovered.stderr)
        for os_name, machine, target in [('Darwin', 'arm64', 'darwin/arm64'), ('Linux', 'x86_64', 'linux/amd64'),
                                         ('Linux', 'aarch64', 'linux/arm64'), ('Linux', 'arm64', 'linux/arm64')]:
            result = run(os_name, machine, '--pair' if os_name == 'Darwin' else '--token')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(target + ' node connect --server ' + origin + ' --token pair-id --state', called.read_text())
            self.assertIn('--release-sha256 ' + pins[target][2], called.read_text())
            self.assertEqual((self.root / '.hbx-node/bin/hbx').stat().st_mode & 0o777, 0o700)
        self.assertNotEqual(run('Darwin', 'x86_64').returncode, 0)
        self.assertFalse(called.exists())
        target = 'linux/arm64'
        rendered = package.render_installer(
            Path(__file__).with_name('install-node.sh'), 'test-v1', None, None, origin,
            {target: (*pins[target][:2], '')}, drivers={target: 'd' * 64})
        self.assertIn(b'hbx_driver=' + b'd' * 64, rendered)
        # Keep both helper probes independent of the host running the test.
        pinned = self.root / 'pinned.sh'
        pinned.write_bytes(rendered.replace(b'/usr/local/libexec/', b'"$FIXTURES/tools"/'))
        request = self.root / 'driver-request'
        with self.subTest('transport-only node skips the pinned driver'):
            result = run('Linux', 'arm64', installer=pinned)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(target + ' node connect', called.read_text())
            self.assertNotIn('--release-sha256', called.read_text())
            self.assertFalse(request.exists())
            self.assertFalse((self.root / 'sudo-called').exists())
        with self.subTest('provisioned node selects the driver without a manifest'):
            tool('sbx-host-helper', 'exit 1')
            result = run('Linux', 'arm64', installer=pinned)
            self.assertEqual(result.returncode, 22, result.stderr)
            self.assertEqual(request.read_text().strip(), 'sbx-firecracker-helper-linux-arm64')
            self.assertFalse((self.root / 'sudo-called').exists())
        cli = self.root / 'hbx-linux-arm64'
        cli.write_bytes(b'x' * cli.stat().st_size)
        self.assertIn('CLI SHA256', run('Linux', 'arm64').stderr)
        self.assertFalse(called.exists())
        (self.root / 'release-linux-amd64.json').write_bytes(b'changed')
        self.assertIn('Release SHA256', run('Linux', 'amd64').stderr)
        self.assertFalse(called.exists())


if __name__ == '__main__':
    unittest.main()
