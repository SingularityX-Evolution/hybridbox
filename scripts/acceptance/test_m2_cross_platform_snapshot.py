"""Unit tests for the M2 cross-platform snapshot acceptance validator."""

from __future__ import annotations

import copy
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
SAMPLE_COMMIT = "50069706914919115beeac4708d541172174aaf3"


def _clean_deps_output() -> list[str]:
    return list(acc.HBX_REQUIRED_PACKAGES) + [
        f"{acc.HBX_MODULE}/internal/egress",
        "fmt",
        "net/http",
    ]


def _build_full_hardware_fixture(tmp_dir: pathlib.Path) -> tuple[dict, pathlib.Path]:
    """Create a complete bidirectional hardware evidence fixture with real temp binaries and raw deps."""
    bin_root = tmp_dir / "bin"
    files_meta = {}
    for _, _, artifact in acc.EXPECTED_HBX_TARGETS:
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
    ev["collector"] = {
        "collector_version": "m2-acceptance-1.0",
        "collected_at": "2026-12-22T13:30:00Z",
        "source_host_id": "host-mac-arm64-01",
        "target_host_id": "host-kvm-amd64-01",
        "simulated_fixture": False,
        "transcript_sha256": hashlib.sha256(b"hardware-transcript").hexdigest(),
    }
    ev["hbx_purity_receipt"] = {
        "commit": SAMPLE_COMMIT,
        "targets": [
            {
                "target": f"{goos}/{goarch}",
                "env": {"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"},
                "command": "go list -mod=readonly -deps ./cmd/hbx",
                "exit_code": 0,
                "artifact_path": artifact,
                "deps_output": _clean_deps_output(),
            }
            for goos, goarch, artifact in acc.EXPECTED_HBX_TARGETS
        ],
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

    def test_simulated_acceptance_passes_with_simulated_verdict(self):
        evidence = acc.build_simulated_evidence()
        report = acc.run_acceptance_checks(mode="simulated", evidence=evidence, repo_root=REPO_ROOT)
        self.assertTrue(report["overall_passed"], report)
        self.assertEqual(report["hardware_acceptance_verdict"], "SIMULATED_SCHEMA_CHECK_ONLY")
        self.assertFalse(report["is_hardware_measurement"])
        md = acc.render_markdown(report)
        self.assertIn("WARNING (Simulated Verification)", md)

    def test_hardware_acceptance_passes_with_bidirectional_provenance_and_recomputed_purity(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path = _build_full_hardware_fixture(pathlib.Path(tmp))
            report = acc.run_acceptance_checks(
                mode="hardware",
                evidence=ev,
                repo_root=REPO_ROOT,
                manifest_path=manifest_path,
                expected_commit=SAMPLE_COMMIT,
            )
            self.assertTrue(report["overall_passed"], report)
            self.assertEqual(report["hardware_acceptance_verdict"], "HARDWARE_ACCEPTANCE_PASSED")
            purity = next(c for c in report["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(purity["transitive_deps_recomputed"])
            self.assertTrue(purity["binaries_hashed"])

    def test_missing_collector_provenance_cannot_pass_hardware_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path = _build_full_hardware_fixture(pathlib.Path(tmp))
            del ev["collector"]
            report = acc.run_acceptance_checks(
                mode="hardware",
                evidence=ev,
                repo_root=REPO_ROOT,
                manifest_path=manifest_path,
                expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(report["overall_passed"])
            self.assertTrue(report["schema_validation_passed"])
            self.assertEqual(report["hardware_acceptance_verdict"], "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED")

    def test_bidirectional_negative_cases_unidirectional_duplicate_invalid_pair_and_reverse_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path = _build_full_hardware_fixture(pathlib.Path(tmp))

            # 1. Unidirectional only MUST FAIL.
            ev_uni = copy.deepcopy(ev)
            ev_uni["migrations"] = [ev_uni["migrations"][0]]
            rep_uni = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_uni, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_uni["overall_passed"])

            # 2. Duplicate same direction MUST FAIL.
            ev_dup = copy.deepcopy(ev)
            ev_dup["migrations"] = [ev_dup["migrations"][0], copy.deepcopy(ev_dup["migrations"][0])]
            rep_dup = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_dup, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_dup["overall_passed"])

            # 3. Invalid platform combination (mac-vz/amd64) MUST FAIL.
            ev_bad_plat = copy.deepcopy(ev)
            ev_bad_plat["migrations"][0]["source_arch"] = "amd64"
            rep_plat = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_bad_plat, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_plat["overall_passed"])

            # 4. Reverse direction failure (e.g. tmpfs probe boot_id mismatch) MUST FAIL.
            ev_rev = copy.deepcopy(ev)
            ev_rev["migrations"][1]["secrets_tmpfs_probe"]["boot_id"] = "boot-wrong"
            rep_rev = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_rev, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_rev["overall_passed"])

    def test_cli_arg_binding_and_stage_bound_tamper_rejection_negatives(self):
        # 1. get positional snapshot ID mismatch MUST FAIL.
        ev1 = acc.build_simulated_evidence()
        ev1["migrations"][0]["snapshot_cli_lifecycle"]["executions"][2]["argv"] = ["hbx", "snapshot", "get", "snap-wrong"]
        rep1 = acc.run_acceptance_checks(mode="simulated", evidence=ev1, repo_root=REPO_ROOT)
        self.assertFalse(rep1["overall_passed"])

        # 2. Restore --node mismatch MUST FAIL.
        ev2 = acc.build_simulated_evidence()
        ev2["migrations"][0]["restore_receipt"]["argv"][4] = "node-wrong"
        rep2 = acc.run_acceptance_checks(mode="simulated", evidence=ev2, repo_root=REPO_ROOT)
        self.assertFalse(rep2["overall_passed"])

        # 3. Missing reported_tree_sha256 MUST FAIL.
        ev3 = acc.build_simulated_evidence()
        del ev3["migrations"][0]["reported_tree_sha256"]
        rep3 = acc.run_acceptance_checks(mode="simulated", evidence=ev3, repo_root=REPO_ROOT)
        self.assertFalse(rep3["overall_passed"])

        # 4. Generic infrastructure error masquerading as tamper rejection MUST FAIL.
        ev4 = acc.build_simulated_evidence()
        ev4["tamper_rejection"]["cases"]["ciphertext_bit_flip"]["error_code"] = "connection_timeout"
        rep4 = acc.run_acceptance_checks(mode="simulated", evidence=ev4, repo_root=REPO_ROOT)
        self.assertFalse(rep4["overall_passed"])

        # 5. Wrong tamper failed_stage MUST FAIL.
        ev5 = acc.build_simulated_evidence()
        ev5["tamper_rejection"]["cases"]["manifest_signature_invalid"]["failed_stage"] = "chunk_aead"
        rep5 = acc.run_acceptance_checks(mode="simulated", evidence=ev5, repo_root=REPO_ROOT)
        self.assertFalse(rep5["overall_passed"])

    def test_hbx_purity_recomputes_transitive_deps_and_rejects_wrong_platform_duplicate_stale_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev, manifest_path = _build_full_hardware_fixture(root)

            # 1. Wrong GOOS/GOARCH env in target receipt MUST FAIL.
            ev_env = copy.deepcopy(ev)
            ev_env["hbx_purity_receipt"]["targets"][3]["env"]["GOOS"] = "linux"
            rep_env = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_env, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_env["overall_passed"])

            # 2. Duplicate target receipt (missing windows/amd64) MUST FAIL.
            ev_dup = copy.deepcopy(ev)
            ev_dup["hbx_purity_receipt"]["targets"][3] = copy.deepcopy(ev_dup["hbx_purity_receipt"]["targets"][0])
            rep_dup = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_dup, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_dup["overall_passed"])

            # 3. Forbidden transitive dependency in raw deps_output MUST FAIL (even if self-report omitted).
            ev_forb = copy.deepcopy(ev)
            ev_forb["hbx_purity_receipt"]["targets"][2]["deps_output"].append(f"{acc.HBX_MODULE}/internal/runtime/firecracker")
            rep_forb = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_forb, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_forb["overall_passed"])
            purity = next(c for c in rep_forb["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("internal/runtime" in e for e in purity["errors"]))

            # 4. Stale commit (expected_commit != manifest/receipt commit) MUST FAIL.
            rep_stale = acc.run_acceptance_checks(
                mode="hardware", evidence=ev, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit="a" * 40,
            )
            self.assertFalse(rep_stale["overall_passed"])

    def test_cli_outputs_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "reports"
            rc = acc.main(["--mode", "simulated", "--format", "both", "--output-dir", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "m2-acceptance-report.json").is_file())
            self.assertTrue((out / "m2-acceptance-report.md").is_file())


if __name__ == "__main__":
    unittest.main()
