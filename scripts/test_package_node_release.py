import base64
import importlib.util
import hashlib
from unittest.mock import patch
from types import SimpleNamespace
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('package_node_release', Path(__file__).with_name('package-node-release.py'))
package = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(package)


class NodeReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sbx-package-test-')
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def test_origin_rejects_script_injection_and_insecure_transport(self):
        for origin in ['http://example.test', 'https://example.test/path', "https://example.test/'", 'https://user:secret@example.test', 'https://example.test/?token=secret']:
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                package.origin(origin)
        self.assertEqual(package.origin('https://sandbox.example.test:9443/'), 'https://sandbox.example.test:9443')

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
        self.assertNotIn(b'__SBX_VERSION__', script)
        self.assertNotIn(b'__PUBLIC_ORIGIN__', script)
        path = self.root / 'install.sh'
        path.write_bytes(script)
        self.assertEqual(subprocess.run(['sh', '-n', str(path)], capture_output=True).returncode, 0)
        self.assertIn(b'--max-filesize "$sbx_size"', script)
        self.assertIn(b'/downloads/hbx-darwin-arm64', script)
        self.assertIn(b'"$sbx_state/bin/hbx" node connect', script)
        self.assertIn(('a' * 64).encode(), script)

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
        image = source('image', b'cloud')
        juice = source('juice', b'archive')
        pins = {'images': {'arm64': {'sha256': package.digest(image)}},
                'juicefs': {arch: {'sha256': package.digest(juice)} for arch in ('amd64', 'arm64')}}
        (images / 'manifest.json').write_text(json.dumps(pins))
        args = SimpleNamespace(origin='https://example.test', control_url='https://control.example.test',
                               version='test-release', environment_id='ubuntu-arm64', openssl=openssl,
                               target=['linux/arm64', 'darwin/arm64', 'linux/amd64'],
                               output=self.root / 'downloads', private_dir=self.root / 'private',
                               bootstrap_output=self.root / 'onboarding-bootstrap.json',
                               relay_json=source('relay', b'{"RegionID":901,"Nodes":[{"HostName":"relay.example.test"}]}'),
                               ca=source('ca', b'-----BEGIN CERTIFICATE-----\nY2E=\n-----END CERTIFICATE-----\n'),
                               grant_public_key=source('grant', base64.b64encode(os.urandom(32))),
                               cli=source('mac', bytes.fromhex('cffaedfe0c000001')),
                               helper=source('helper', elf('arm64')), juicefs=juice, image=image,
                               lima=source('lima', b'tar'), lima_checksums=source('sums', b'pins'))
        for arch in ('amd64', 'arm64'):
            for key, value in {'cli': source('cli-' + arch, elf(arch)), 'helper': source(arch, elf(arch)),
                               'kernel': source('kernel-' + arch, b'kernel'), 'juicefs': juice,
                               'rootfs': source('root-' + arch, b'rootfs')}.items():
                setattr(args, 'linux_' + arch + '_' + key, value)
        with patch.object(package, 'ROOT', self.root), patch.object(package.platform, 'system', return_value='fixture'), \
                patch.object(package, 'lima_size', return_value=12), patch.object(package.ssl, 'create_default_context'):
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
        tool('curl', 'while [ "$1" != "-o" ]; do url=$1; shift; done\ncp "$FIXTURES/$(basename "$url")" "$2"\n')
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

        def run(os_name, machine, flag='--token'):
            called.unlink(missing_ok=True)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'], OS_NAME=os_name,
                       MACHINE=machine, HOME=str(self.root), FIXTURES=str(self.root))
            return subprocess.run(['/bin/sh', str(script), '--connect', '--server', origin, flag, 'pair-id'],
                                  env=env, capture_output=True, text=True)

        self.assertEqual(subprocess.run(['/bin/sh', str(script), '--help'], capture_output=True).returncode, 0)
        for os_name, machine, target in [('Darwin', 'arm64', 'darwin/arm64'), ('Linux', 'x86_64', 'linux/amd64'),
                                         ('Linux', 'aarch64', 'linux/arm64'), ('Linux', 'arm64', 'linux/arm64')]:
            result = run(os_name, machine, '--pair' if os_name == 'Darwin' else '--token')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(target + ' node connect --server ' + origin + ' --token pair-id --state', called.read_text())
            self.assertIn('--release-sha256 ' + pins[target][2], called.read_text())
            self.assertEqual((self.root / '.sbx-node/bin/hbx').stat().st_mode & 0o777, 0o700)
        self.assertNotEqual(run('Darwin', 'x86_64').returncode, 0)
        self.assertFalse(called.exists())
        cli = self.root / 'hbx-linux-arm64'
        cli.write_bytes(b'x' * cli.stat().st_size)
        self.assertIn('CLI SHA256', run('Linux', 'arm64').stderr)
        self.assertFalse(called.exists())
        (self.root / 'release-linux-amd64.json').write_bytes(b'changed')
        self.assertIn('Release SHA256', run('Linux', 'amd64').stderr)
        self.assertFalse(called.exists())


if __name__ == '__main__':
    unittest.main()
