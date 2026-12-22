"""Unit tests for the M2 cross-platform snapshot acceptance validator."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import m2_cross_platform_snapshot as acc


class M2CrossPlatformSnapshotAcceptanceTest(unittest.TestCase):
    def test_simulated_acceptance_passes_and_checks_real_hbx_purity(self):
        evidence = acc.build_simulated_evidence()
        report = acc.run_acceptance_checks(mode="simulated", evidence=evidence, repo_root=REPO_ROOT)
        self.assertTrue(report["overall_passed"], report)
        self.assertEqual(report["measurement_mode"], "simulated")
        self.assertFalse(report["is_hardware_measurement"])
        self.assertEqual(len(report["checks"]), 5)
        md = acc.render_markdown(report)
        self.assertIn("WARNING (Simulated Verification)", md)
        self.assertIn("hbx_four_platform_purity", md)

    def test_hardware_mode_refuses_simulated_evidence(self):
        evidence = acc.build_simulated_evidence()
        with self.assertRaisesRegex(ValueError, "hardware acceptance requires"):
            acc.run_acceptance_checks(mode="hardware", evidence=evidence, repo_root=REPO_ROOT)

    def test_tamper_failure_is_caught(self):
        evidence = acc.build_simulated_evidence()
        evidence["tamper_rejection"]["cases"]["ciphertext_bit_flip"] = {
            "rejected_fail_closed": False,
            "workspace_mutated": True,
        }
        report = acc.run_acceptance_checks(mode="simulated", evidence=evidence, repo_root=REPO_ROOT)
        self.assertFalse(report["overall_passed"])
        tamper = next(c for c in report["checks"] if c["id"] == "tamper_rejection")
        self.assertEqual(tamper["status"], "failed")
        self.assertTrue(any("ciphertext_bit_flip" in err for err in tamper["errors"]))

    def test_secrets_leakage_and_special_files_are_rejected(self):
        digest = hashlib.sha256(b"secret").hexdigest()
        bad = {
            "root_path": "/workspace",
            "secrets_tmpfs_verified": True,
            "entries": [
                {"path": "run/sbx-secrets/token", "type": "file", "mode": 0o600, "size": 6, "mod_time_ns": 0, "chunk_digests": [digest]},
                {"path": "devnull", "type": "char", "mode": 0o666, "size": 0, "mod_time_ns": 0},
                {"path": "escape", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 0, "link_target": "../../etc/hosts"},
                {"path": "suidbin", "type": "file", "mode": 0o4755, "size": 6, "mod_time_ns": 0, "chunk_digests": [digest]},
            ],
        }
        result = acc.validate_secrets_and_hygiene(bad)
        self.assertEqual(result["status"], "failed")
        self.assertGreaterEqual(len(result["errors"]), 4)

    def test_hbx_four_platform_manifest_verification(self):
        good_hash = hashlib.sha256(b"binary").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = pathlib.Path(tmp) / "manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "files": {
                        art: {"sha256": good_hash, "bytes": 1234}
                        for art in acc.EXPECTED_HBX_ARTIFACTS
                    }
                }),
                encoding="utf-8",
            )
            res = acc.validate_hbx_four_platform_purity(REPO_ROOT, manifest_path=manifest_path)
            self.assertEqual(res["status"], "passed", res)
            self.assertTrue(res["manifest_checked"])

            # Remove windows artifact and confirm failure.
            manifest_path.write_text(
                json.dumps({
                    "files": {
                        art: {"sha256": good_hash, "bytes": 1234}
                        for art in acc.EXPECTED_HBX_ARTIFACTS[:-1]
                    }
                }),
                encoding="utf-8",
            )
            res_missing = acc.validate_hbx_four_platform_purity(REPO_ROOT, manifest_path=manifest_path)
            self.assertEqual(res_missing["status"], "failed")
            self.assertTrue(any("windows-amd64/hbx.exe" in e for e in res_missing["errors"]))

    def test_cli_outputs_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "reports"
            rc = acc.main(["--mode", "simulated", "--format", "both", "--output-dir", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "m2-acceptance-report.json").is_file())
            self.assertTrue((out / "m2-acceptance-report.md").is_file())


if __name__ == "__main__":
    unittest.main()
