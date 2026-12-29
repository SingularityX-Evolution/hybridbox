import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_fuse_adapters as adapters


class AdapterBuildTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name) / "bin"

    def build(self, args, *, env, cwd, check):
        self.assertTrue(check)
        self.assertEqual(cwd, adapters.ROOT)
        self.assertEqual((env["CGO_ENABLED"], env["GOOS"], env["GOARCH"]), ("0", "linux", self.arch))
        self.assertEqual(args[-1], "./cmd/hbx-fuse-adapter")
        image = Path(args[args.index("-o") + 1])
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[18] = adapters.MACHINES[self.arch]
        image.write_bytes(header)

    @patch("build_fuse_adapters.subprocess.run")
    def test_both_architectures_and_safe_replacement(self, run):
        run.side_effect = self.build
        for arch in adapters.MACHINES:
            self.arch = arch
            adapters.install(arch, self.output, replace=arch == "arm64")
            self.assertEqual(len(list(self.output.iterdir())), 8)
            for driver in adapters.DRIVERS:
                for name in (driver, "hbx-fuse-" + driver):
                    path = self.output / name
                    self.assertTrue(path.is_file() and not path.is_symlink())
                    self.assertTrue(os.path.samefile(path, self.output / "layerfs"))
                    self.assertEqual(path.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(path.read_bytes()[18], adapters.MACHINES[arch])
            with self.assertRaises(ValueError):
                adapters.install(arch, self.output)
        self.assertEqual(run.call_count, 2)

    @patch("build_fuse_adapters.subprocess.run")
    def test_links_and_wrong_image_fail_closed(self, run):
        self.output.mkdir()
        link = self.output / "hbx-fuse-ossfs"
        link.symlink_to("missing")
        with self.assertRaises(ValueError):
            adapters.install("arm64", self.output, replace=True)
        run.assert_not_called()
        link.unlink()
        run.side_effect = lambda args, **kw: Path(args[args.index("-o") + 1]).write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            adapters.install("amd64", self.output)
        self.assertEqual(list(self.output.iterdir()), [])
