"""The landing page preview is one file, and the hosting bundle is unchanged."""
from hashlib import sha256
from base64 import b64encode
import importlib.util
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

LANDING = Path(__file__).resolve().parents[1] / 'sites/landing'
spec = importlib.util.spec_from_file_location('landing_package', LANDING / 'scripts/package.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PackageTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def write(self, **files):
        for name, text in files.items():
            (self.folder / (name + '.js')).write_text(text, encoding='utf-8')

    def test_preview_is_self_contained_and_pins_its_script(self):
        html = package.standalone()
        script = re.search(r'<script type="module">(.*?)</script>', html, re.S)[1]
        digest = b64encode(sha256(script.encode()).digest()).decode()
        self.assertEqual(html.count('<script'), 1)
        self.assertIn(f"script-src 'sha256-{digest}';", html)
        self.assertNotIn("'self'", re.search(r'http-equiv="Content-Security-Policy"[^>]*', html)[0])
        for tag in re.findall(r'<(?!a\b)[a-zA-Z][^>]*>', re.sub(r'<(script|style)\b.*?</\1>', '', html, flags=re.S)):
            for name, value in re.findall(r'\b(src|href|srcset|poster|data-src|data-srcset)="([^"]*)"', tag):
                if 'rel="canonical"' not in tag and 'rel="alternate"' not in tag:
                    self.assertRegex(value, r'^(data:|#|$)', tag[:120])
        for style in re.findall(r'<style>(.*?)</style>', html, re.S):
            for value in re.findall(r'url\(\s*["\']?([^"\')]{1,40})', style):
                self.assertRegex(value, r'^(data:|#)')

    def test_bundle_holds_every_file_unchanged(self):
        with patch('builtins.print'):
            package.package(self.folder)
        with ZipFile(self.folder / 'hybridbox-site.zip') as archive:
            files = {item.name: item.read_bytes() for item in package.dist.iterdir()
                     if item.is_file() and not item.name.startswith('.')}
            self.assertEqual({name: archive.read(name) for name in archive.namelist()}, files)
        self.assertLessEqual({'index.html', 'install.sh', 'install.ps1'}, set(files))

    def test_modules_join_in_import_order(self):
        self.write(app='import { one, two as second } from "./b.js";\nimport { three } from "./c.js";\nconsole.log(one, second(), three);',
                   b='import {\n  three,\n} from "./c.js";\nexport const one = three;\nfunction two() {}\nexport { two };',
                   c='export const three = 3;')
        code = package.joined_modules('app.js', self.folder)
        self.assertLess(code.index('// c.js'), code.index('// b.js'))
        self.assertLess(code.index('// b.js'), code.index('// app.js'))
        self.assertIn('const { one, two: second } = $modules[1];', code)
        self.assertEqual(code.count('// c.js'), 1)

    def test_unsupported_modules_stop_the_build(self):
        for text in ('export default 1;', 'export let a = 1;', 'import * as b from "./b.js";', 'import("./b.js");',
                     'export * from "./b.js";', 'console.log(import.meta.url);', 'import { missing } from "./b.js";',
                     'import "./b.js";'):
            with self.subTest(text=text):
                self.write(app=text, b='export const one = 1;')
                with self.assertRaises(ValueError):
                    package.joined_modules('app.js', self.folder)
        self.write(app='import { a } from "./b.js";\nexport const c = 1;', b='import { c } from "./app.js";\nexport const a = 1;')
        with self.assertRaisesRegex(ValueError, 'Circular import'):
            package.joined_modules('app.js', self.folder)


if __name__ == '__main__':
    unittest.main()
