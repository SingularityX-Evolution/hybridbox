"""Exercise the guest image locale setup without mounts or root privileges."""
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest


prepare_locale = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "images/prepare-locale.py")
)["prepare_locale"]


class ImageLocaleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.locale = self.root / "etc/default/locale"
        self.locale.parent.mkdir(parents=True)
        self.conf = self.root / "etc/locale.conf"
        self.vendor = self.root / "usr/lib/tmpfiles.d/debian.conf"
        self.vendor.parent.mkdir(parents=True)
        self.override = self.root / "etc/tmpfiles.d/debian.conf"

    def test_vendor_override_and_first_boot(self):
        other = b"# keep this\nL+ /etc/other - - - - ../other\n"
        rule = b"L+ /etc/default/locale - - - - ../locale.conf\n"
        self.vendor.write_bytes(other + rule)
        self.conf.write_bytes(b"LANG=C.UTF-8\n")
        self.locale.symlink_to("../locale.conf")
        prepare_locale(self.root)
        self.assertEqual(self.vendor.read_bytes(), other + rule)
        self.assertEqual(self.override.read_bytes(), other + rule.replace(b"L+", b"L"))
        self.assertFalse(self.locale.is_symlink())
        self.assertEqual(self.locale.read_bytes(), b"LANG=C.UTF-8\n")
        self.assertEqual(str(self.conf.readlink()), "default/locale")

        capsule = b"LANG=en_GB.UTF-8\n"
        self.locale.write_bytes(capsule)
        if shutil.which("systemd-tmpfiles"):
            subprocess.run(["systemd-tmpfiles", "--create", "--boot", f"--root={self.root}",
                            "--prefix=/etc/default/locale", "debian.conf"], check=True)
            print("Applied systemd-tmpfiles boot rules to the temporary guest root")
        self.assertFalse(self.locale.is_symlink())
        self.assertEqual(self.conf.read_bytes(), capsule)

    def test_existing_override_and_regular_locale(self):
        self.vendor.write_bytes(b"# vendor\n")
        self.override.parent.mkdir(parents=True)
        self.override.write_bytes(b"# local\nL+!\t/etc/default/locale - - - - ../locale.conf\n")
        self.locale.write_bytes(b"LANG=C\n")
        prepare_locale(self.root)
        prepare_locale(self.root)
        self.assertEqual(self.override.read_bytes(), b"# local\nL!\t/etc/default/locale - - - - ../locale.conf\n")
        self.assertFalse(self.locale.is_symlink())
        self.assertEqual(self.conf.read_bytes(), b"LANG=C\n")

    def test_missing_locale(self):
        prepare_locale(self.root)
        self.assertFalse(self.override.exists())
        self.assertFalse(self.locale.is_symlink())
        self.assertEqual(self.conf.read_bytes(), b"")
