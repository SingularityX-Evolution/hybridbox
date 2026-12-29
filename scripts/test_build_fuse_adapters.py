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
    def test_reject_linked_parent_before_creating_children(self, run):
        external = self.output.parent / "external"
        external.mkdir()
        self.output.symlink_to(external, target_is_directory=True)
        with self.assertRaises(ValueError):
            adapters.install("amd64", self.output / "plugins" / "bin")
        run.assert_not_called()
        self.assertEqual(list(external.iterdir()), [])

    @patch("build_fuse_adapters.subprocess.run")
    def test_reject_linked_directory_including_dangling_link(self, run):
        external = self.output.parent / "external"
        self.output.symlink_to(external, target_is_directory=True)
        with self.assertRaises(ValueError):
            adapters.install("amd64", self.output)
        self.assertFalse(external.exists())
        external.mkdir()
        with self.assertRaises(ValueError):
            adapters.install("amd64", self.output, replace=True)
        run.assert_not_called()
        self.assertEqual(list(external.iterdir()), [])

    @patch("build_fuse_adapters.subprocess.run")
    def test_create_private_components_and_reject_writable_directory(self, run):
        self.arch = "amd64"
        run.side_effect = self.build
        output = self.output / "plugins" / "bin"
        adapters.install(self.arch, output)
        for directory in (self.output, output.parent, output):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        output.chmod(0o770)
        with self.assertRaises(ValueError):
            adapters.install(self.arch, output, replace=True)
        self.assertEqual(run.call_count, 1)

    @patch("build_fuse_adapters.subprocess.run")
    def test_recheck_all_destinations_before_replacing_any(self, run):
        self.arch = "amd64"
        for kind in ("directory", "symlink"):
            with self.subTest(kind=kind):
                output = self.output / kind
                output.mkdir(parents=True)
                first = output / "hbx-fuse-layerfs"
                first.write_bytes(b"previous")
                last = output / "ossfs"

                def change_during_build(*args, **kwargs):
                    self.build(*args, **kwargs)
                    if kind == "directory":
                        last.mkdir()
                    else:
                        last.symlink_to(first)

                run.side_effect = change_during_build
                with self.assertRaises(ValueError):
                    adapters.install(self.arch, output, replace=True)
                self.assertEqual(first.read_bytes(), b"previous")
                self.assertEqual(set(output.iterdir()), {first, last})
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
