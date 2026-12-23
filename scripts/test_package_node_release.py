import base64
import importlib.util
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


if __name__ == '__main__':
    unittest.main()
