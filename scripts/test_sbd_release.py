"""Exercise the real build manifest and staging logic without compiling or publishing."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VolumeReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hbx-release-test-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        shutil.copy(ROOT / "scripts/build.sh", scripts)
        for name in ("go.mod", "go.sum"):
            (self.root / name).touch()
        # Replace only the compiler and git metadata probes. Record each
        # build's actual command arguments in its output for stamp checks.
        (scripts / "git").write_text("""#!/bin/sh
case "$1" in
  describe) echo v1.2.3 ;;
  rev-parse) echo test-commit ;;
  status) exit 0 ;;
  *) exit 1 ;;
esac
""")
        (scripts / "go").write_text("""#!/bin/sh
set -eu
case "$1" in
  env) echo go1.27.2 ;;
  mod) exit 0 ;;
  list)
    for name in cmd/hbx internal/client internal/transport internal/protocol internal/egress internal/mcp; do
      echo "github.com/SingularityX-Evolution/hybridbox/$name"
    done
    if [ "$GOOS" = "$LEAK" ]; then
      echo "github.com/SingularityX-Evolution/hybridbox/internal/sbd"
    fi ;;
  build)
    flags="$*"
    while [ "$1" != -o ]; do shift; done
    echo "$flags" > "$2" ;;
  *) exit 1 ;;
esac
""")
        for name in ("go", "git"):
            (scripts / name).chmod(0o755)

    def build(self, leak=""):
        env = dict(os.environ, SBX_BUILD_MIN_FREE_GB="1", HBX_RELEASE_TAG="v1.2.3",
                   PATH=str(self.root / "scripts") + os.pathsep + os.environ["PATH"], LEAK=leak)
        return subprocess.run(["sh", "scripts/build.sh"], cwd=self.root, env=env,
                              text=True, capture_output=True, check=not leak)

    def test_helper_stamp_and_manifest(self):
        self.build()
        out = self.root / "bin"
        manifest = json.loads((out / "manifest.json").read_text())
        self.assertEqual(len(manifest["files"]), 14)
        for arch in ("amd64", "arm64"):
            name = f"sbx-firecracker-helper-linux-{arch}"
            rel = f"linux-{arch}/sbx-firecracker-helper"
            self.assertEqual(manifest["aliases"][name], rel)
            self.assertEqual(os.readlink(out / name), rel)
            args = (out / name).read_bytes()
            self.assertIn(b"-ldflags -X main.version=v1.2.3", args)
            self.assertEqual(manifest["files"][rel]["sha256"], hashlib.sha256(args).hexdigest())

    def test_release_stage(self):
        self.build()
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        stage = workflow.split("- name: Verify artifact manifest and stage release assets", 1)[1]
        code = textwrap.dedent(stage.split("run: |", 1)[1].split("\n      - name:", 1)[0])
        subprocess.run([sys.executable, "-c", code], cwd=self.root, capture_output=True, check=True)
        assets = self.root / "release-assets"
        self.assertEqual(len(list(assets.iterdir())), 16)
        sums = (assets / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(sums), 15)
        for line in sums:
            digest, name = line.split("  ")
            self.assertEqual(digest, hashlib.sha256((assets / name).read_bytes()).hexdigest())

    def test_client_only_rejects_sbd(self):
        for target in ("darwin", "linux", "windows"):
            with self.subTest(target=target):
                result = self.build(leak=target)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"forbidden package for {target}/", result.stderr)
                self.assertIn("internal/sbd", result.stderr)
