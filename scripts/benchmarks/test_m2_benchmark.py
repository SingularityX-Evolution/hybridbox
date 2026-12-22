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
            "mutation_numerator": 1,
            "mutation_denominator": 20,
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
        self.assertEqual(
            canon.canonical_tree_sha256(list(reversed(_go_golden_entries()))),
            GO_GOLDEN_RICH_SHA256,
        )

    def test_canonical_rejects_whitespace_sha256_and_int64_overflow(self):
        padded_ws = " " * 4 + "a" * 60
        self.assertEqual(len(padded_ws), 64)
        self.assertFalse(canon.is_valid_sha256(padded_ws))
        with self.assertRaisesRegex(ValueError, "invalid snapshot chunk digest"):
            canon.canonical_tree_sha256([
                {"path": "f.txt", "type": "file", "mode": 0o644, "size": 1, "mod_time_ns": 0, "chunk_digests": [padded_ws]}
            ])

        valid_sha = _sha("ok")
        with self.assertRaisesRegex(ValueError, "int64 snapshot size"):
            canon.canonical_tree_sha256([
                {"path": "big.bin", "type": "file", "mode": 0o644, "size": 1 << 63, "mod_time_ns": 0, "chunk_digests": [valid_sha]}
            ])
        with self.assertRaisesRegex(ValueError, "int64 snapshot mod_time_ns"):
            canon.canonical_tree_sha256([
                {"path": "future.txt", "type": "file", "mode": 0o644, "size": 1, "mod_time_ns": 1 << 63, "chunk_digests": [valid_sha]}
            ])
        with self.assertRaisesRegex(ValueError, "int64 snapshot mod_time_ns"):
            canon.canonical_tree_sha256([
                {"path": "past.txt", "type": "file", "mode": 0o644, "size": 1, "mod_time_ns": -(1 << 63) - 1, "chunk_digests": [valid_sha]}
            ])

    def test_canonical_tree_rejects_escape_and_special_bits(self):
        digest = hashlib.sha256(b"x").hexdigest()
        with self.assertRaisesRegex(ValueError, "invalid workspace link target"):
            canon.canonical_tree_sha256([
                {"path": "link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 0, "link_target": "../../etc/passwd"}
            ])
        with self.assertRaisesRegex(ValueError, "invalid snapshot permissions"):
            canon.canonical_tree_sha256([
                {"path": "suid", "type": "file", "mode": 0o4755, "size": 1, "mod_time_ns": 0, "chunk_digests": [digest]}
            ])
        with self.assertRaisesRegex(ValueError, "invalid relative workspace path"):
            canon.canonical_tree_sha256([
                {"path": "/etc/shadow", "type": "file", "mode": 0o644, "size": 1, "mod_time_ns": 0, "chunk_digests": [digest]}
            ])

    def test_workspace_hygiene_allows_normal_data_and_run_notes_but_rejects_external_mounts(self):
        valid_sha = _sha("report")
        legit = [
            {"path": "data", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 0},
            {"path": "data/report.txt", "type": "file", "mode": 0o644, "size": 6, "mod_time_ns": 0, "chunk_digests": [valid_sha]},
            {"path": "run_notes", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 0},
            {"path": "run_notes/a.txt", "type": "file", "mode": 0o644, "size": 6, "mod_time_ns": 0, "chunk_digests": [valid_sha]},
        ]
        digest, errs = canon.check_workspace_hygiene(legit, included_mounts=["/workspace"])
        self.assertEqual(errs, [])
        self.assertTrue(canon.is_valid_sha256(digest))

        _, errs_mnt = canon.check_workspace_hygiene(legit, included_mounts=["/workspace", "/data/shared"])
        self.assertTrue(any("external mount leaked" in e for e in errs_mnt))

        leaked_entry = list(legit) + [
            {"path": "ext.txt", "type": "file", "mode": 0o644, "size": 6, "mod_time_ns": 0, "chunk_digests": [valid_sha], "source_mount": "/data/shared"}
        ]
        _, errs_src = canon.check_workspace_hygiene(leaked_entry)
        self.assertTrue(any("external mount" in e for e in errs_src))

        secret_entry = [
            {"path": "run/sbx-secrets/tok", "type": "file", "mode": 0o600, "size": 6, "mod_time_ns": 0, "chunk_digests": [valid_sha]}
        ]
        _, errs_sec = canon.check_workspace_hygiene(secret_entry)
        self.assertTrue(any("forbidden secret" in e for e in errs_sec))

    def test_simulated_report_is_explicitly_non_hardware(self):
        report = bench.build_simulated_report(runtime="linux-firecracker")
        self.assertEqual(report["measurement_mode"], "simulated")
        self.assertFalse(report["is_hardware_measurement"])
        self.assertTrue(report["overall_passed"])
        self.assertTrue(report["bidirectional_restore_passed"])
        self.assertEqual(report["snapshot_dedup"]["mutation_numerator"], 1)
        self.assertEqual(report["snapshot_dedup"]["mutation_denominator"], 20)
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

    def test_hardware_mode_rejects_invalid_platform_pair_and_chunk_byte_mismatch(self):
        bad_host = _valid_hardware_evidence()
        bad_host["host_metadata"] = {"runtime": "mac-vz", "arch": "amd64"}
        with self.assertRaisesRegex(ValueError, "allowed \\(runtime, arch\\)"):
            bench.build_hardware_report(bad_host)

        bad_chunks = _valid_hardware_evidence()
        bad_chunks["snapshot_dedup"]["new_chunk_count"] = 0
        bad_chunks["snapshot_dedup"]["incremental_uploaded_bytes"] = 1024
        with self.assertRaisesRegex(ValueError, "inconsistent new chunks"):
            bench.build_hardware_report(bad_chunks)

        bad_mut = _valid_hardware_evidence()
        bad_mut["snapshot_dedup"]["mutation_numerator"] = 5
        bad_mut["snapshot_dedup"]["mutation_denominator"] = 20
        with self.assertRaisesRegex(ValueError, "inconsistent with"):
            bench.build_hardware_report(bad_mut)

    def test_hardware_mode_accepts_valid_bidirectional_evidence(self):
        evidence = _valid_hardware_evidence()
        report = bench.build_hardware_report(evidence)
        self.assertTrue(report["is_hardware_measurement"])
        self.assertEqual(report["measurement_mode"], "hardware")
        self.assertTrue(report["bidirectional_restore_passed"])
        self.assertTrue(report["overall_passed"])
        md = bench.render_markdown(report)
        self.assertNotIn("WARNING (Simulated Data)", md)

    def test_hardware_mode_rejects_string_secrets_excluded_same_arch_empty_and_non_5pct(self):
        ev = _valid_hardware_evidence()
        ev["cross_arch_restores"][0]["secrets_excluded"] = "false"
        report = bench.build_hardware_report(ev)
        self.assertFalse(report["overall_passed"])
        self.assertIn("secrets_excluded_must_be_strict_bool", report["cross_arch_restores"][0]["mismatches"])

        ev2 = _valid_hardware_evidence()
        ev2["cross_arch_restores"][0]["target_arch"] = "arm64"
        report2 = bench.build_hardware_report(ev2)
        self.assertFalse(report2["overall_passed"])

        ev3 = _valid_hardware_evidence()
        ev3["cross_arch_restores"][0]["restored_entries"] = []
        report3 = bench.build_hardware_report(ev3)
        self.assertFalse(report3["overall_passed"])

        ev4 = _valid_hardware_evidence()
        ev4["cross_arch_restores"] = [ev4["cross_arch_restores"][0]]
        report4 = bench.build_hardware_report(ev4)
        self.assertFalse(report4["bidirectional_restore_passed"])
        self.assertFalse(report4["overall_passed"])

        ev5 = _valid_hardware_evidence()
        ev5["snapshot_dedup"]["mutation_ratio_pct"] = 1.0
        ev5["snapshot_dedup"]["mutation_numerator"] = 1
        ev5["snapshot_dedup"]["mutation_denominator"] = 100
        report5 = bench.build_hardware_report(ev5)
        self.assertFalse(report5["snapshot_dedup"]["passed"])
        self.assertFalse(report5["overall_passed"])

    def test_unrounded_threshold_boundary_precision(self):
        res = bench.evaluate_startup_comparison(
            cold_copy_ms=[10000.0],
            cow_cold_ms=[5000.4],
            warm_pool_claim_ms=[1499.996],
            runtime="mac-vz",
        )
        self.assertEqual(res["cow_vs_full_copy_p50_reduction_pct"], 50.0)
        self.assertFalse(res["gates"]["cow_reduction_passed"])
        self.assertEqual(res["warm_pool_claim"]["p95_ms"], 1500.0)
        self.assertTrue(res["gates"]["warm_pool_p95_passed"])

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
        self.assertEqual(res["mutation_numerator"], 0)
        self.assertEqual(res["mutation_denominator"], 10)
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

        bad_smoke = dict(smoke, status="failed")
        with self.assertRaisesRegex(ValueError, "failed or incomplete"):
            bench.extract_runtime_smoke_sample(bad_smoke)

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
            self.assertEqual(plan["arch"], expected_arch)
            self.assertEqual(plan["mounts"]["secrets_tmpfs"]["mode"], "0711")
            self.assertIn("mode=0711", plan["mounts"]["secrets_tmpfs"]["options"])

    def test_dev_toolchain_rejects_unsafe_install_dirs_and_recipe_invariants_before_mount(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        base_recipe = json.loads((REPO_ROOT / "images" / "dev-toolchain.json").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for bad_dir in ("/", "/dev", "/usr/local", "/usr/local/bin", "/etc/go", "/usr/local/../dev"):
                bad = json.loads(json.dumps(base_recipe))
                bad["toolchains"]["go"]["install_dir"] = bad_dir
                rp = root / "bad.json"
                rp.write_text(json.dumps(bad), encoding="utf-8")
                proc = subprocess.run(
                    ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp)],
                    capture_output=True, text=True, encoding="utf-8", timeout=30,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected failure for install_dir={bad_dir!r}")
                self.assertIn("recipe validation failed", proc.stderr)

            # Reject unsupported rootfs fstype.
            bad_fs = json.loads(json.dumps(base_recipe))
            bad_fs["mounts"]["rootfs"]["fstype"] = "btrfs"
            rp_fs = root / "bad_fs.json"
            rp_fs.write_text(json.dumps(bad_fs), encoding="utf-8")
            proc_fs = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_fs)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc_fs.returncode, 0)
            self.assertIn("unsupported rootfs mount", proc_fs.stderr)

            # Reject root user UID 0.
            bad_uid = json.loads(json.dumps(base_recipe))
            bad_uid["user"]["uid"] = 0
            rp_uid = root / "bad_uid.json"
            rp_uid.write_text(json.dumps(bad_uid), encoding="utf-8")
            proc_uid = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_uid)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc_uid.returncode, 0)
            self.assertIn("non-root integers", proc_uid.stderr)

            # Reject secrets_tmpfs options drifting from mode=0711.
            bad_sec = json.loads(json.dumps(base_recipe))
            bad_sec["mounts"]["secrets_tmpfs"]["options"] = "mode=0700,uid=0,gid=0,size=16m,noexec,nosuid,nodev"
            rp_sec = root / "bad_sec.json"
            rp_sec.write_text(json.dumps(bad_sec), encoding="utf-8")
            proc_sec = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_sec)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc_sec.returncode, 0)
            self.assertIn("mode=0711", proc_sec.stderr)

            # Accept valid non-default custom install directories under /opt/.
            custom = json.loads(json.dumps(base_recipe))
            custom["toolchains"]["go"]["install_dir"] = "/opt/hybridbox-go"
            custom["toolchains"]["node"]["install_dir"] = "/opt/hybridbox-node"
            rp_ok = root / "custom.json"
            rp_ok.write_text(json.dumps(custom), encoding="utf-8")
            proc_ok = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_ok)],
                capture_output=True, text=True, encoding="utf-8", timeout=30, check=True,
            )
            plan = json.loads(proc_ok.stdout)
            self.assertEqual(plan["toolchains"]["go"]["install_dir"], "/opt/hybridbox-go")
            self.assertEqual(plan["toolchains"]["node"]["install_dir"], "/opt/hybridbox-node")

    def test_dev_toolchain_verify_inputs_rejects_bad_digest_even_under_python_optimize(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            img = root / "base.img"
            img.write_bytes(b"wrong-image-bytes")
            helper = root / "helper"
            elf = bytearray(64)
            elf[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<H", elf, 18, 62)
            helper.write_bytes(elf)
            go_tb = root / "go.tar.gz"
            go_tb.write_bytes(b"go-bytes")
            node_tb = root / "node.tar.xz"
            node_tb.write_bytes(b"node-bytes")
            env = dict(os.environ, PYTHONOPTIMIZE="1")
            proc = subprocess.run(
                [
                    "bash", str(script), "--verify-inputs", "--arch", "amd64",
                    "--input", str(img), "--helper", str(helper),
                    "--go-tarball", str(go_tb), "--go-sha256", hashlib.sha256(b"go-bytes").hexdigest(),
                    "--node-tarball", str(node_tb), "--node-sha256", hashlib.sha256(b"node-bytes").hexdigest(),
                ],
                capture_output=True, text=True, encoding="utf-8", timeout=30, env=env,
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
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("executable regular file", proc.stderr)

            hook.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            proc_ok = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--cow-hook", str(hook)],
                capture_output=True, text=True, encoding="utf-8", timeout=30, check=True,
            )
            plan = json.loads(proc_ok.stdout)
            self.assertEqual(plan["cow_hook"]["status"], "enabled")

    def test_dev_toolchain_script_rejects_bad_sha256(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        proc = subprocess.run(
            ["bash", str(script), "--dry-run", "--go-sha256", "not-a-valid-sha"],
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid --go-sha256", proc.stderr)

    def test_dev_toolchain_rejects_duplicate_conflicting_tmpfs_options_and_node_version_mismatch(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        base_recipe = json.loads((REPO_ROOT / "images" / "dev-toolchain.json").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1. Conflicting duplicate mode= options in secrets_tmpfs MUST FAIL.
            bad_dup = json.loads(json.dumps(base_recipe))
            bad_dup["mounts"]["secrets_tmpfs"]["options"] = (
                "mode=0711,mode=0700,uid=0,gid=0,size=16m,noexec,nosuid,nodev"
            )
            rp_dup = root / "bad_dup.json"
            rp_dup.write_text(json.dumps(bad_dup), encoding="utf-8")
            proc_dup = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_dup)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc_dup.returncode, 0)
            self.assertIn("duplicate or conflicting option key", proc_dup.stderr)

            # 2. Mismatched node.version vs node.major MUST FAIL.
            bad_node = json.loads(json.dumps(base_recipe))
            bad_node["toolchains"]["node"]["version"] = "20.x"
            bad_node["toolchains"]["node"]["major"] = 22
            rp_node = root / "bad_node.json"
            rp_node.write_text(json.dumps(bad_node), encoding="utf-8")
            proc_node = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_node)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc_node.returncode, 0)
            self.assertIn("does not match toolchains.node.major", proc_node.stderr)

            # 3. Missing node.version MUST FAIL.
            missing_node = json.loads(json.dumps(base_recipe))
            del missing_node["toolchains"]["node"]["version"]
            rp_miss = root / "missing_node.json"
            rp_miss.write_text(json.dumps(missing_node), encoding="utf-8")
            proc_miss = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_miss)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(proc_miss.returncode, 0)
            self.assertIn("invalid toolchains.node.version", proc_miss.stderr)

            # 4. Valid options with spaces normalize cleanly in emitted plan.
            norm_recipe = json.loads(json.dumps(base_recipe))
            norm_recipe["mounts"]["secrets_tmpfs"]["options"] = (
                "mode=0711, uid=0, gid=0, size=16m, noexec, nosuid, nodev"
            )
            rp_norm = root / "norm.json"
            rp_norm.write_text(json.dumps(norm_recipe), encoding="utf-8")
            proc_norm = subprocess.run(
                ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp_norm)],
                capture_output=True, text=True, encoding="utf-8", timeout=30, check=True,
            )
            plan = json.loads(proc_norm.stdout)
            self.assertEqual(
                plan["mounts"]["secrets_tmpfs"]["options"],
                "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,nodev",
            )

    def test_release_workflow_semver_regex_rejects_leading_zero_prerelease_and_build_metadata(self):
        import re

        wf_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        m = re.search(r"grep -Eq '([^']+)'", wf_text)
        self.assertIsNotNone(m, "SemVer grep pattern missing in release.yml")
        pat = re.compile(m.group(1))
        for good in ("v1.2.3", "v0.1.0", "v1.2.3-rc.1", "v1.2.3-rc.0", "v1.2.3-01a", "v2.0.0-alpha.1.beta"):
            self.assertIsNotNone(pat.fullmatch(good), f"expected valid SemVer tag {good!r}")
        for bad in (
            "v1.2.3-rc.01",
            "v1.2.3-00",
            "v1.2.3-",
            "v1.2.3-rc..1",
            "v01.2.3",
            "v1.2.3+build.1",
            "v1.2.3-rc.1+sha.abc",
        ):
            self.assertIsNone(pat.fullmatch(bad), f"expected invalid SemVer tag {bad!r} to be rejected")

    def test_dev_toolchain_rejects_mutually_exclusive_tmpfs_flags_in_both_orders(self):
        script = REPO_ROOT / "images" / "build-dev-toolchain.sh"
        base_recipe = json.loads((REPO_ROOT / "images" / "dev-toolchain.json").read_text(encoding="utf-8"))

        conflicting_cases = [
            "mode=0711,uid=0,gid=0,size=16m,noexec,exec,nosuid,nodev",
            "mode=0711,uid=0,gid=0,size=16m,exec,noexec,nosuid,nodev",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,suid,nodev",
            "mode=0711,uid=0,gid=0,size=16m,noexec,suid,nosuid,nodev",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,nodev,dev",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,dev,nodev",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,nodev,ro,rw",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,nodev,rw,ro",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,nodev,atime,noatime",
            "mode=0711,uid=0,gid=0,size=16m,noexec,nosuid,nodev,noatime,atime",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for idx, bad_opts in enumerate(conflicting_cases):
                bad = json.loads(json.dumps(base_recipe))
                bad["mounts"]["secrets_tmpfs"]["options"] = bad_opts
                rp = root / f"conflict_{idx}.json"
                rp.write_text(json.dumps(bad), encoding="utf-8")
                proc = subprocess.run(
                    ["bash", str(script), "--dry-run", "--arch", "amd64", "--recipe", str(rp)],
                    capture_output=True, text=True, encoding="utf-8", timeout=30,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected rejection for options={bad_opts!r}")
                self.assertIn("mutually exclusive flags", proc.stderr)


if __name__ == "__main__":
    unittest.main()
