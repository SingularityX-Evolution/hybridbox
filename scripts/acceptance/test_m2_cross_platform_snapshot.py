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
sys.path.insert(0, str(REPO_ROOT / "scripts" / "benchmarks"))

import canonical_snapshot as canon
import m2_cross_platform_snapshot as acc

GO_GOLDEN_RICH_SHA256 = "9bb7ab47546ec94092592a3d20e211feaf716f7cd7edddb7547946caee096687"
SAMPLE_COMMIT = "77a6096cdd956a97af103e90454659f0d1624c08"


def _build_full_hardware_fixture(tmp_dir: pathlib.Path) -> tuple[dict, pathlib.Path]:
    """Create a complete hardware acceptance evidence bundle with real temp binaries and manifest."""
    bin_root = tmp_dir / "bin"
    files_meta = {}
    for artifact in acc.EXPECTED_HBX_ARTIFACTS:
        p = bin_root / artifact
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = f"binary-payload-for-{artifact}".encode("utf-8")
        p.write_bytes(payload)
        files_meta[artifact] = {
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
        }
    manifest_path = bin_root / "manifest.json"
    manifest_path.write_text(
        json.dumps({"commit": SAMPLE_COMMIT, "files": files_meta}, indent=2),
        encoding="utf-8",
    )

    ev = acc.build_simulated_evidence()
    ev["measurement_mode"] = "hardware"
    ev["is_hardware_measurement"] = True
    ev["hbx_purity_receipt"] = {
        "commit": SAMPLE_COMMIT,
        "targets": {
            target: {
                "command": f"GOOS={target.split('/')[0]} GOARCH={target.split('/')[1]} CGO_ENABLED=0 scripts/go list -mod=readonly -deps ./cmd/hbx",
                "exit_code": 0,
                "required_packages_present": list(acc.HBX_REQUIRED_PACKAGES),
                "forbidden_packages_checked": list(acc.HBX_FORBIDDEN_INTERNAL),
                "violations": [],
            }
            for target in acc.EXPECTED_HBX_TARGETS
        },
    }
    return ev, manifest_path


class M2CrossPlatformSnapshotAcceptanceTest(unittest.TestCase):
    def test_acceptance_uses_go_compatible_canonical_digest(self):
        def _sha(s: str) -> str:
            return hashlib.sha256(s.encode("utf-8")).hexdigest()

        entries = [
            {"link_target": "../docs/a<b>&c-中文.txt", "mod_time_ns": 1734825600000000000, "size": 0, "mode": 0o777, "type": "symlink", "path": "src/link-&-ref"},
            {"path": "src/main.go", "type": "file", "mode": 0o644, "size": 64, "mod_time_ns": 1734825600000000000, "chunk_digests": [_sha("chunk-1"), _sha("chunk-2")]},
            {"path": "src/empty.txt", "type": "file", "mode": 0o600, "size": 0, "mod_time_ns": 1734825600000000000},
            {"path": "src", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
            {"path": "docs", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
            {"path": "docs/a<b>&c-中文.txt", "type": "file", "mode": 0o644, "size": 15, "mod_time_ns": 1734825600000000000, "chunk_digests": [_sha("hello <world> & 中文")]},
        ]
        self.assertEqual(canon.canonical_tree_sha256(entries), GO_GOLDEN_RICH_SHA256)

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

    def test_hardware_acceptance_passes_with_full_receipts_and_disk_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path = _build_full_hardware_fixture(pathlib.Path(tmp))
            report = acc.run_acceptance_checks(
                mode="hardware",
                evidence=ev,
                repo_root=REPO_ROOT,
                manifest_path=manifest_path,
            )
            self.assertTrue(report["overall_passed"], report)
            purity = next(c for c in report["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(purity["manifest_checked"])
            self.assertTrue(purity["binaries_hashed"])
            self.assertTrue(purity["transitive_deps_checked"])

    def test_hardware_mode_refuses_simulated_or_non_bool_evidence(self):
        evidence = acc.build_simulated_evidence()
        with self.assertRaisesRegex(ValueError, "hardware acceptance requires"):
            acc.run_acceptance_checks(mode="hardware", evidence=evidence, repo_root=REPO_ROOT)

        evidence["measurement_mode"] = "hardware"
        evidence["is_hardware_measurement"] = "true"
        with self.assertRaisesRegex(ValueError, "strict boolean"):
            acc.run_acceptance_checks(mode="hardware", evidence=evidence, repo_root=REPO_ROOT)

    def test_lifecycle_rejects_missing_receipts_and_mismatched_snapshot_binding(self):
        ev = acc.build_simulated_evidence()
        # Self-reported booleans without executions MUST FAIL.
        ev["snapshot_cli_lifecycle"] = {
            "commands_verified": ["create", "list", "get", "delete"],
            "state_transitions": ["creating", "ready", "deleting", "deleted"],
            "viewer_create_denied_403": True,
            "cross_project_isolated": True,
        }
        report = acc.run_acceptance_checks(mode="simulated", evidence=ev, repo_root=REPO_ROOT)
        self.assertFalse(report["overall_passed"])
        lc = next(c for c in report["checks"] if c["id"] == "snapshot_cli_lifecycle")
        self.assertEqual(lc["status"], "failed")

        # Mismatched snapshot_id between lifecycle and --from-snapshot MUST FAIL.
        ev2 = acc.build_simulated_evidence()
        ev2["cross_platform_restore"]["create_receipt"]["argv"][-2] = "snap-other-999"
        report2 = acc.run_acceptance_checks(mode="simulated", evidence=ev2, repo_root=REPO_ROOT)
        self.assertFalse(report2["overall_passed"])
        restore = next(c for c in report2["checks"] if c["id"] == "cross_platform_restore")
        self.assertEqual(restore["status"], "failed")
        self.assertTrue(any("does not match lifecycle snapshot_id" in e for e in restore["errors"]))

    def test_tamper_failure_and_missing_before_after_digests_caught(self):
        evidence = acc.build_simulated_evidence()
        evidence["tamper_rejection"]["cases"]["ciphertext_bit_flip"] = {
            "rejected_fail_closed": False,
            "workspace_mutated": True,
            "exit_code": 0,
            "error_code": "",
        }
        report = acc.run_acceptance_checks(mode="simulated", evidence=evidence, repo_root=REPO_ROOT)
        self.assertFalse(report["overall_passed"])
        tamper = next(c for c in report["checks"] if c["id"] == "tamper_rejection")
        self.assertEqual(tamper["status"], "failed")
        self.assertTrue(any("ciphertext_bit_flip" in err for err in tamper["errors"]))

    def test_hygiene_binds_actual_restored_tree_and_enforces_0711_mode(self):
        digest = hashlib.sha256(b"secret").hexdigest()
        # Wrong /run/sbx-secrets mode (0700 instead of 0711) MUST FAIL.
        ev_mode = acc.build_simulated_evidence()
        ev_mode["secrets_and_hygiene"]["secrets_tmpfs_probe"]["mode"] = "0700"
        rep_mode = acc.run_acceptance_checks(mode="simulated", evidence=ev_mode, repo_root=REPO_ROOT)
        self.assertFalse(rep_mode["overall_passed"])
        hyg = next(c for c in rep_mode["checks"] if c["id"] == "secrets_zero_leakage")
        self.assertTrue(any("0711" in e for e in hyg["errors"]))

        # Leaked secret path, special file, suid bit, escaping symlink in ACTUAL restored_entries MUST FAIL.
        bad_entries = [
            {"path": "run/sbx-secrets/token", "type": "file", "mode": 0o600, "size": 6, "mod_time_ns": 0, "chunk_digests": [digest]},
            {"path": "devnull", "type": "char", "mode": 0o666, "size": 0, "mod_time_ns": 0},
            {"path": "escape", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 0, "link_target": "../../etc/hosts"},
            {"path": "suidbin", "type": "file", "mode": 0o4755, "size": 6, "mod_time_ns": 0, "chunk_digests": [digest]},
        ]
        res = acc.validate_secrets_and_hygiene(
            {
                "root_path": "/workspace",
                "secrets_tmpfs_probe": {"path": "/run/sbx-secrets", "fs_magic": acc.TMPFS_MAGIC_HEX, "mode": "0711", "owner_uid": 0},
            },
            bound_source_entries=bad_entries,
            bound_restored_entries=bad_entries,
        )
        self.assertEqual(res["status"], "failed")
        self.assertTrue(any("forbidden secret" in e for e in res["errors"]))

        # Empty restored_entries MUST FAIL.
        res_empty = acc.validate_secrets_and_hygiene(
            {
                "root_path": "/workspace",
                "secrets_tmpfs_probe": {"path": "/run/sbx-secrets", "fs_magic": acc.TMPFS_MAGIC_HEX, "mode": "0711", "owner_uid": 0},
            },
            bound_source_entries=[],
            bound_restored_entries=[],
        )
        self.assertEqual(res_empty["status"], "failed")

    def test_hardware_purity_requires_manifest_transitive_receipt_and_matching_disk_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev, manifest_path = _build_full_hardware_fixture(root)

            # 1. Missing manifest in hardware mode fails.
            rep_no_man = acc.run_acceptance_checks(mode="hardware", evidence=ev, repo_root=REPO_ROOT, manifest_path=None)
            self.assertFalse(rep_no_man["overall_passed"])

            # 2. Commit mismatch between manifest and purity receipt fails.
            ev_bad_commit = json.loads(json.dumps(ev))
            ev_bad_commit["hbx_purity_receipt"]["commit"] = "0" * 40
            rep_commit = acc.run_acceptance_checks(mode="hardware", evidence=ev_bad_commit, repo_root=REPO_ROOT, manifest_path=manifest_path)
            self.assertFalse(rep_commit["overall_passed"])

            # 3. Reported forbidden package violation fails.
            ev_viol = json.loads(json.dumps(ev))
            ev_viol["hbx_purity_receipt"]["targets"]["windows/amd64"]["violations"] = [f"{acc.HBX_MODULE}/internal/guest"]
            rep_viol = acc.run_acceptance_checks(mode="hardware", evidence=ev_viol, repo_root=REPO_ROOT, manifest_path=manifest_path)
            self.assertFalse(rep_viol["overall_passed"])

            # 4. Tampered binary on disk vs manifest SHA-256 fails.
            (root / "bin" / "windows-amd64" / "hbx.exe").write_bytes(b"corrupted-binary")
            rep_hash = acc.run_acceptance_checks(mode="hardware", evidence=ev, repo_root=REPO_ROOT, manifest_path=manifest_path)
            self.assertFalse(rep_hash["overall_passed"])
            purity = next(c for c in rep_hash["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("artifact mismatch" in e for e in purity["errors"]))

    def test_cli_outputs_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "reports"
            rc = acc.main(["--mode", "simulated", "--format", "both", "--output-dir", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "m2-acceptance-report.json").is_file())
            self.assertTrue((out / "m2-acceptance-report.md").is_file())


if __name__ == "__main__":
    unittest.main()
