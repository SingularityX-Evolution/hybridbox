"""Unit tests for the M2 benchmark harness, canonical Go parity, and dev-toolchain script."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import canonical_snapshot as canon
import m2_benchmark as bench

# Authoritative Go protocol.SnapshotManifest.CanonicalTreeSHA256() golden digests
# generated directly from internal/protocol/snapshot.go on Go 1.27.2.
GO_GOLDEN_EMPTY_SHA256 = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
GO_GOLDEN_RICH_SHA256 = "9bb7ab47546ec94092592a3d20e211feaf716f7cd7edddb7547946caee096687"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _go_golden_entries() -> list[dict]:
    # Deliberately unsorted paths and scrambled dict key orders to verify
    # canonical field ordering, UTF-8 sorting, omitempty, and Go HTML escaping.
    return [
        {"link_target": "../docs/a<b>&c-中文.txt", "mod_time_ns": 1734825600000000000, "size": 0, "mode": 0o777, "type": "symlink", "path": "src/link-&-ref"},
        {"chunk_digests": [_sha("chunk-1"), _sha("chunk-2")], "path": "src/main.go", "type": "file", "mode": 0o644, "size": 64, "mod_time_ns": 1734825600000000000},
        {"path": "src/empty.txt", "type": "file", "mode": 0o600, "size": 0, "mod_time_ns": 1734825600000000000},
        {"mode": 0o755, "path": "src", "type": "dir", "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "docs", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "docs/a<b>&c-中文.txt", "type": "file", "mode": 0o644, "size": 15, "mod_time_ns": 1734825600000000000, "chunk_digests": [_sha("hello <world> & 中文")]},
    ]


def _valid_hardware_evidence() -> dict:
    entries = bench._sample_workspace_entries()
    tree_sha = canon.canonical_tree_sha256(entries)
    return {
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
        "cross_arch_restores": [
            {
                "source_runtime": "mac-vz",
                "source_arch": "arm64",
                "target_runtime": "linux-firecracker",
                "target_arch": "amd64",
                "source_entries": entries,
                "restored_entries": entries,
                "secrets_excluded": True,
                "expected_tree_sha256": tree_sha,
            },
            {
                "source_runtime": "linux-firecracker",
                "source_arch": "amd64",
                "target_runtime": "mac-vz",
                "target_arch": "arm64",
                "source_entries": entries,
                "restored_entries": entries,
                "secrets_excluded": True,
                "expected_tree_sha256": tree_sha,
            },
        ],
    }


class M2BenchmarkTest(unittest.TestCase):
    def test_canonical_tree_matches_go_protocol_golden_vectors(self):
        self.assertEqual(canon.canonical_tree_sha256([]), GO_GOLDEN_EMPTY_SHA256)
        self.assertEqual(canon.canonical_tree_sha256(_go_golden_entries()), GO_GOLDEN_RICH_SHA256)
        # Reversing input order must yield identical Go digest.
        self.assertEqual(
            canon.canonical_tree_sha256(list(reversed(_go_golden_entries()))),
            GO_GOLDEN_RICH_SHA256,
        )

    def test_simulated_report_is_explicitly_non_hardware(self):
        report = bench.build_simulated_report(runtime="linux-firecracker")
        self.assertEqual(report["measurement_mode"], "simulated")
        self.assertFalse(report["is_hardware_measurement"])
        self.assertTrue(report["overall_passed"])
        self.assertTrue(report["bidirectional_restore_passed"])
        self.assertGreaterEqual(report["startup_comparison"]["cow_vs_full_copy_p50_reduction_pct"], 50.0)
        self.assertLess(report["startup_comparison"]["warm_pool_claim"]["p95_ms"], 1500.0)
        self.assertLess(report["snapshot_dedup"]["new_upload_ratio_pct"], 15.0)

        md = bench.render_markdown(report)
        self.assertIn("WARNING (Simulated Data)", md)
        self.assertIn("is_hardware_measurement=false", md)

    def test_hardware_mode_rejects_simulated_or_non_bool_flag(self):
        fake = bench.build_simulated_report()
        with self.assertRaisesRegex(ValueError, "hardware mode requires"):
            bench.build_hardware_report(fake)

        bad_flag = _valid_hardware_evidence()
        bad_flag["is_hardware_measurement"] = "true"
        with self.assertRaisesRegex(ValueError, "strict boolean"):
            bench.build_hardware_report(bad_flag)

    def test_hardware_mode_accepts_valid_bidirectional_evidence(self):
        evidence = _valid_hardware_evidence()
        report = bench.build_hardware_report(evidence)
        self.assertTrue(report["is_hardware_measurement"])
        self.assertEqual(report["measurement_mode"], "hardware")
        self.assertTrue(report["bidirectional_restore_passed"])
        self.assertTrue(report["overall_passed"])
        md = bench.render_markdown(report)
        self.assertNotIn("WARNING (Simulated Data)", md)
        self.assertIn("`mac-vz` / `arm64`", md)

    def test_hardware_mode_rejects_string_secrets_excluded_same_arch_empty_and_non_5pct(self):
        # String "false" must NOT be coerced to True.
        ev = _valid_hardware_evidence()
        ev["cross_arch_restores"][0]["secrets_excluded"] = "false"
        report = bench.build_hardware_report(ev)
        self.assertFalse(report["overall_passed"])
        self.assertIn("secrets_excluded_must_be_strict_bool", report["cross_arch_restores"][0]["mismatches"])

        # Same architecture (arm64 -> arm64) must fail.
        ev2 = _valid_hardware_evidence()
        ev2["cross_arch_restores"][0]["target_arch"] = "arm64"
        report2 = bench.build_hardware_report(ev2)
        self.assertFalse(report2["overall_passed"])
        self.assertIn("same_arch_not_cross_arch:arm64", report2["cross_arch_restores"][0]["mismatches"])

        # Empty entries must fail.
        ev3 = _valid_hardware_evidence()
        ev3["cross_arch_restores"][0]["restored_entries"] = []
        report3 = bench.build_hardware_report(ev3)
        self.assertFalse(report3["overall_passed"])

        # Unidirectional only must fail bidirectional gate.
        ev4 = _valid_hardware_evidence()
        ev4["cross_arch_restores"] = [ev4["cross_arch_restores"][0]]
        report4 = bench.build_hardware_report(ev4)
        self.assertFalse(report4["bidirectional_restore_passed"])
        self.assertFalse(report4["overall_passed"])

        # Mutation ratio outside 5% band (e.g., 1.0%) must fail hardware dedup gate.
        ev5 = _valid_hardware_evidence()
        ev5["snapshot_dedup"]["mutation_ratio_pct"] = 1.0
        report5 = bench.build_hardware_report(ev5)
        self.assertFalse(report5["snapshot_dedup"]["passed"])
        self.assertFalse(report5["overall_passed"])

    def test_unrounded_threshold_boundary_precision(self):
        # 49.996% reduction rounds to 50.00% display, but raw value < 50.0% MUST FAIL.
        res = bench.evaluate_startup_comparison(
            cold_copy_ms=[10000.0],
            cow_cold_ms=[5000.4],
            warm_pool_claim_ms=[1499.996],
            runtime="mac-vz",
        )
        self.assertEqual(res["cow_vs_full_copy_p50_reduction_pct"], 50.0)
        self.assertFalse(res["gates"]["cow_reduction_passed"])
        # 1499.996ms rounds to 1500.0ms display, but raw value < 1500.0ms MUST PASS.
        self.assertEqual(res["warm_pool_claim"]["p95_ms"], 1500.0)
        self.assertTrue(res["gates"]["warm_pool_p95_passed"])

        # 1500.001ms MUST FAIL even though rounded display is 1500.0ms.
        res2 = bench.evaluate_startup_comparison(
            cold_copy_ms=[10000.0],
            cow_cold_ms=[4000.0],
            warm_pool_claim_ms=[1500.001],
            runtime="mac-vz",
        )
        self.assertFalse(res2["gates"]["warm_pool_p95_passed"])

    def test_zero_mutation_fraction_mutates_zero_files(self):
        res = bench.run_simulated_snapshot_dedup(file_count=10, file_size_bytes=32768, mutation_fraction=0.0)
        self.assertEqual(res["mutation_ratio_pct"], 0.0)
        self.assertEqual(res["incremental_snapshot"]["new_uploaded_bytes"], 0)
        self.assertEqual(res["incremental_snapshot"]["new_chunk_count"], 0)
        self.assertTrue(res["passed"])

    def test_fastcdc_dedup_on_five_percent_mutation(self):
        res = bench.run_simulated_snapshot_dedup(file_count=20, file_size_bytes=65536, mutation_fraction=0.05)
        self.assertTrue(res["passed"])
        self.assertLess(res["new_upload_ratio_pct"], 15.0)
        self.assertGreater(res["incremental_snapshot"]["reused_chunk_count"], 0)
        self.assertGreater(res["incremental_snapshot"]["new_chunk_count"], 0)

    def test_extract_runtime_smoke_sample(self):
        smoke = {
            "status": "passed",
            "m2_timing_summary": {
                "measurement_mode": "hardware",
                "runtime": "mac-vz",
                "arch": "arm64",
                "total_ms": 3100.5,
                "phase_ms": {"create": 1450.25, "restart": 890.0},
            },
        }
        sample = bench.extract_runtime_smoke_sample(smoke)
        self.assertEqual(sample["create_ms"], 1450.25)
        self.assertEqual(sample["restart_ms"], 890.0)

        bad_smoke = dict(smoke, status="failed")
        with self.assertRaisesRegex(ValueError, "failed or incomplete"):
            bench.extract_runtime_smoke_sample(bad_smoke)

    def test_canonical_tree_rejects_escape_and_special_bits(self):
        digest = hashlib.sha256(b"x").hexdigest()
        with self.assertRaises(ValueError):
            canon.canonical_tree_sha256([
                {"path": "link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 0, "link_target": "../../etc/passwd"}
            ])
        with self.assertRaises(ValueError):
            canon.canonical_tree_sha256([
                {"path": "suid", "type": "file", "mode": 0o4755, "size": 1, "mod_time_ns": 0, "chunk_digests": [digest]}
            ])
        with self.assertRaises(ValueError):
            canon.canonical_tree_sha256([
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

    def test_dev_toolchain_build_script_dry_run_and_print_plan_arches(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        for argv, expected_arch in (
            (["bash", str(script), "--dry-run", "--print-plan", "--arch", "amd64"], "amd64"),
            (["bash", str(script), "--dry-run", "--arch", "arm64"], "arm64"),
            (["bash", str(script), "--print-plan", "--arch", "amd64"], "amd64"),
        ):
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                check=True,
            )
            plan = json.loads(proc.stdout)
            self.assertEqual(plan["mode"], "dry-run")
            self.assertEqual(plan["recipe_id"], "hybridbox-dev-toolchain-ubuntu2404")
            self.assertEqual(plan["arch"], expected_arch)
            self.assertEqual(plan["user"]["name"], "sbx")
            self.assertEqual(plan["user"]["uid"], 1000)
            self.assertEqual(plan["mounts"]["workspace"]["path"], "/workspace")
            self.assertEqual(plan["mounts"]["secrets_tmpfs"]["path"], "/run/sbx-secrets")
            self.assertEqual(plan["mounts"]["secrets_tmpfs"]["fstype"], "tmpfs")
            self.assertEqual(plan["mounts"]["secrets_tmpfs"]["mode"], "0711")
            self.assertIn("mode=0711", plan["mounts"]["secrets_tmpfs"]["options"])
            self.assertEqual(plan["toolchains"]["go"]["version"], "1.27.2")
            self.assertEqual(plan["toolchains"]["node"]["major"], 22)
            self.assertEqual(plan["toolchains"]["python"]["version"], "3.12")
            self.assertTrue(plan["cow_hook"]["optional"])
            self.assertTrue(plan["cow_hook"]["require_executable"])

    def test_dev_toolchain_verify_inputs_rejects_bad_digest_even_under_python_optimize(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            img = root / "base.img"
            img.write_bytes(b"wrong-image-bytes")
            helper = root / "helper"
            elf = bytearray(64)
            elf[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<H", elf, 18, 62)  # amd64
            helper.write_bytes(elf)
            go_tb = root / "go.tar.gz"
            go_tb.write_bytes(b"go-bytes")
            node_tb = root / "node.tar.xz"
            node_tb.write_bytes(b"node-bytes")
            env = dict(os.environ, PYTHONOPTIMIZE="1")
            proc = subprocess.run(
                [
                    "bash",
                    str(script),
                    "--verify-inputs",
                    "--arch",
                    "amd64",
                    "--input",
                    str(img),
                    "--helper",
                    str(helper),
                    "--go-tarball",
                    str(go_tb),
                    "--go-sha256",
                    hashlib.sha256(b"go-bytes").hexdigest(),
                    "--node-tarball",
                    str(node_tb),
                    "--node-sha256",
                    hashlib.sha256(b"node-bytes").hexdigest(),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("input image SHA-256 mismatch", proc.stderr)

    def test_dev_toolchain_cow_hook_requires_executable_in_plan(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        with tempfile.TemporaryDirectory() as tmp:
            hook = pathlib.Path(tmp) / "hook.sh"
            hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            hook.chmod(0o644)
            proc = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--cow-hook", str(hook)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("executable regular file", proc.stderr)

            hook.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            proc_ok = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--cow-hook", str(hook)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                check=True,
            )
            plan = json.loads(proc_ok.stdout)
            self.assertEqual(plan["cow_hook"]["status"], "enabled")

    def test_dev_toolchain_script_rejects_bad_sha256(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        proc = subprocess.run(
            ["bash", str(script), "--dry-run", "--go-sha256", "not-a-valid-sha"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid --go-sha256", proc.stderr)


if __name__ == "__main__":
    unittest.main()
