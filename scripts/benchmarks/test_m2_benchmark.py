"""Unit tests for the M2 benchmark harness and dev-toolchain dry-run plan."""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import m2_benchmark as bench


class M2BenchmarkTest(unittest.TestCase):
    def test_simulated_report_is_explicitly_non_hardware(self):
        report = bench.build_simulated_report(runtime="linux-firecracker")
        self.assertEqual(report["measurement_mode"], "simulated")
        self.assertFalse(report["is_hardware_measurement"])
        self.assertTrue(report["overall_passed"])
        self.assertGreaterEqual(report["startup_comparison"]["cow_vs_full_copy_p50_reduction_pct"], 50.0)
        self.assertLess(report["startup_comparison"]["warm_pool_claim"]["p95_ms"], 1500.0)
        self.assertLess(report["snapshot_dedup"]["new_upload_ratio_pct"], 15.0)
        self.assertTrue(report["cross_arch_restore"]["passed"])

        md = bench.render_markdown(report)
        self.assertIn("WARNING (Simulated Data)", md)
        self.assertIn("is_hardware_measurement=false", md)

    def test_hardware_mode_rejects_simulated_evidence(self):
        fake = bench.build_simulated_report()
        with self.assertRaisesRegex(ValueError, "hardware mode requires"):
            bench.build_hardware_report(fake)

    def test_hardware_mode_accepts_valid_evidence_and_checks_dod(self):
        entries = bench._sample_workspace_entries()
        evidence = {
            "measurement_mode": "hardware",
            "is_hardware_measurement": True,
            "host_metadata": {"runtime": "mac-vz", "arch": "arm64"},
            "startup_samples_ms": {
                "cold_full_copy": [7000.0, 7200.0, 7100.0],
                "cow_cold_start": [2100.0, 2200.0, 2000.0],
                "warm_pool_claim": [420.0, 480.0, 450.0],
            },
            "snapshot_dedup": {
                "full_logical_bytes": 10_000_000,
                "full_uploaded_bytes": 9_500_000,
                "full_chunk_count": 12,
                "incremental_logical_bytes": 10_000_000,
                "incremental_uploaded_bytes": 600_000,
                "incremental_reused_bytes": 9_400_000,
                "reused_chunk_count": 11,
                "new_chunk_count": 1,
                "mutation_ratio_pct": 5.0,
            },
            "cross_arch_restore": {
                "source_runtime": "mac-vz",
                "source_arch": "arm64",
                "target_runtime": "linux-firecracker",
                "target_arch": "amd64",
                "source_entries": entries,
                "restored_entries": entries,
                "secrets_excluded": True,
            },
        }
        report = bench.build_hardware_report(evidence)
        self.assertTrue(report["is_hardware_measurement"])
        self.assertEqual(report["measurement_mode"], "hardware")
        self.assertTrue(report["overall_passed"])
        md = bench.render_markdown(report)
        self.assertNotIn("WARNING (Simulated Data)", md)
        self.assertIn("`mac-vz` / `arm64`", md)

    def test_hardware_mode_fails_when_dod_thresholds_breached(self):
        entries = bench._sample_workspace_entries()
        evidence = {
            "measurement_mode": "hardware",
            "is_hardware_measurement": True,
            "host_metadata": {"runtime": "linux-firecracker", "arch": "amd64"},
            "startup_samples_ms": {
                "cold_full_copy": [5000.0, 5000.0],
                "cow_cold_start": [4000.0, 4100.0],  # Only 19% reduction (< 50%)
                "warm_pool_claim": [1800.0, 2000.0],  # > 1500ms
            },
            "snapshot_dedup": {
                "full_logical_bytes": 1_000_000,
                "full_uploaded_bytes": 1_000_000,
                "full_chunk_count": 4,
                "incremental_logical_bytes": 1_000_000,
                "incremental_uploaded_bytes": 300_000,  # 30% > 15%
                "incremental_reused_bytes": 700_000,
                "reused_chunk_count": 3,
                "new_chunk_count": 1,
                "mutation_ratio_pct": 5.0,
            },
            "cross_arch_restore": {
                "source_runtime": "linux-firecracker",
                "source_arch": "amd64",
                "target_runtime": "mac-vz",
                "target_arch": "arm64",
                "source_entries": entries,
                "restored_entries": entries,
                "secrets_excluded": False,
            },
        }
        report = bench.build_hardware_report(evidence)
        self.assertFalse(report["overall_passed"])
        self.assertFalse(report["startup_comparison"]["passed"])
        self.assertFalse(report["snapshot_dedup"]["passed"])
        self.assertFalse(report["cross_arch_restore"]["passed"])
        self.assertIn("secrets_tmpfs_not_excluded", report["cross_arch_restore"]["mismatches"])

    def test_fastcdc_dedup_on_five_percent_mutation(self):
        res = bench.run_simulated_snapshot_dedup(file_count=20, file_size_bytes=65536, mutation_fraction=0.05)
        self.assertTrue(res["passed"])
        self.assertLess(res["new_upload_ratio_pct"], 15.0)
        self.assertGreater(res["incremental_snapshot"]["reused_chunk_count"], 0)
        self.assertGreater(res["incremental_snapshot"]["new_chunk_count"], 0)

    def test_canonical_tree_rejects_escape_and_special_bits(self):
        digest = hashlib.sha256(b"x").hexdigest()
        with self.assertRaises(ValueError):
            bench.canonical_tree_sha256([
                {"path": "link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 0, "link_target": "../../etc/passwd"}
            ])
        with self.assertRaises(ValueError):
            bench.canonical_tree_sha256([
                {"path": "suid", "type": "file", "mode": 0o4755, "size": 1, "mod_time_ns": 0, "chunk_digests": [digest]}
            ])
        with self.assertRaises(ValueError):
            bench.canonical_tree_sha256([
                {"path": "/etc/shadow", "type": "file", "mode": 0o644, "size": 1, "mod_time_ns": 0, "chunk_digests": [digest]}
            ])

    def test_cli_writes_both_json_and_markdown_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "out"
            rc = bench.main(["--mode", "simulated", "--format", "both", "--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            json_path = out_dir / "m2-benchmark-report.json"
            md_path = out_dir / "m2-benchmark-report.md"
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["measurement_mode"], "simulated")
            self.assertIn("# Hybridbox M2 Benchmark Report", md_path.read_text(encoding="utf-8"))

    def test_dev_toolchain_build_script_dry_run_plan(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        proc = subprocess.run(
            ["bash", str(script), "--dry-run", "--print-plan", "--arch", "amd64"],
            capture_output=True,
            text=True,
            check=True,
        )
        plan = json.loads(proc.stdout)
        self.assertEqual(plan["mode"], "dry-run")
        self.assertEqual(plan["recipe_id"], "hybridbox-dev-toolchain-ubuntu2404")
        self.assertEqual(plan["arch"], "amd64")
        self.assertEqual(plan["user"]["name"], "sbx")
        self.assertEqual(plan["mounts"]["workspace"]["path"], "/workspace")
        self.assertEqual(plan["mounts"]["secrets_tmpfs"]["path"], "/run/sbx-secrets")
        self.assertEqual(plan["mounts"]["secrets_tmpfs"]["fstype"], "tmpfs")
        self.assertEqual(plan["toolchains"]["go"]["version"], "1.27.2")
        self.assertEqual(plan["toolchains"]["node"]["major"], 22)
        self.assertEqual(plan["toolchains"]["python"]["version"], "3.12")
        self.assertTrue(plan["cow_hook"]["optional"])

    def test_dev_toolchain_script_rejects_bad_sha256(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        proc = subprocess.run(
            ["bash", str(script), "--dry-run", "--go-sha256", "not-a-valid-sha"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid --go-sha256", proc.stderr)


if __name__ == "__main__":
    unittest.main()
