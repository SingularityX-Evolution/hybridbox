"""Unit tests for the M2 cross-platform snapshot acceptance validator."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(REPO_ROOT / "scripts" / "benchmarks"))

import canonical_snapshot as canon
import m2_cross_platform_snapshot as acc

GO_GOLDEN_RICH_SHA256 = "9bb7ab47546ec94092592a3d20e211feaf716f7cd7edddb7547946caee096687"
SAMPLE_COMMIT = "5b70e4be3fa948ff3975da33b34a57de32187b5f"


def _clean_deps_output() -> list[str]:
    return list(acc.HBX_REQUIRED_PACKAGES) + [
        f"{acc.HBX_MODULE}/internal/egress",
        "fmt",
        "net/http",
    ]


def _build_full_hardware_fixture(tmp_dir: pathlib.Path) -> tuple[dict, pathlib.Path, pathlib.Path]:
    """Create a complete validator test fixture with temp binaries, manifest, and real JSONL transcript file."""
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
        json.dumps({"commit": SAMPLE_COMMIT, "working_tree_dirty": False, "files": files_meta}, indent=2),
        encoding="utf-8",
    )

    ev = acc.build_simulated_evidence()
    ev["measurement_mode"] = "hardware"
    ev["is_hardware_measurement"] = True

    transcript_path = tmp_dir / "collector-transcript.jsonl"
    events = acc.build_transcript_events_from_evidence(ev)
    transcript_bytes = ("\n".join(json.dumps(item, separators=(",", ":")) for item in events) + "\n").encode("utf-8")
    transcript_path.write_bytes(transcript_bytes)
    transcript_sha = hashlib.sha256(transcript_bytes).hexdigest()

    ev["collector"] = {
        "collector_version": "m2-acceptance-1.0",
        "collected_at": "2026-12-22T13:45:00Z",
        "source_host_id": "host-mac-arm64-01",
        "target_host_id": "host-kvm-amd64-01",
        "simulated_fixture": False,
        "transcript_path": str(transcript_path),
        "transcript_sha256": transcript_sha,
    }
    ev["hbx_purity_receipt"] = {
        "commit": SAMPLE_COMMIT,
        "source_commit_before": SAMPLE_COMMIT,
        "source_commit_after": SAMPLE_COMMIT,
        "working_tree_dirty": False,
        "targets": [
            {
                "target": f"{goos}/{goarch}",
                "env": {"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"},
                "argv": ["/usr/local/go/bin/go", "list", "-mod=readonly", "-deps", "./cmd/hbx"],
                "exit_code": 0,
                "artifact_path": artifact,
                "deps_output": _clean_deps_output(),
            }
            for goos, goarch, artifact in acc.EXPECTED_HBX_TARGETS
        ],
    }
    return ev, manifest_path, transcript_path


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

    def test_hardware_acceptance_passes_with_transcript_bidirectional_and_recomputed_purity(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path, _ = _build_full_hardware_fixture(pathlib.Path(tmp))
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
            prov = next(c for c in report["checks"] if c["id"] == "collector_provenance")
            self.assertGreater(prov["events_verified"], 15)

    def test_hardware_mode_refuses_simulated_or_non_bool_flag(self):
        evidence = acc.build_simulated_evidence()
        with self.assertRaisesRegex(ValueError, "hardware acceptance requires"):
            acc.run_acceptance_checks(mode="hardware", evidence=evidence, repo_root=REPO_ROOT)

        evidence["measurement_mode"] = "hardware"
        evidence["is_hardware_measurement"] = "true"
        with self.assertRaisesRegex(ValueError, "strict boolean"):
            acc.run_acceptance_checks(mode="hardware", evidence=evidence, repo_root=REPO_ROOT)

    def test_collector_transcript_missing_sha_mismatch_and_event_divergence_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path, transcript_path = _build_full_hardware_fixture(pathlib.Path(tmp))

            # 1. Missing collector object -> SCHEMA_ONLY_NOT_HARDWARE_VERIFIED.
            ev_no_col = copy.deepcopy(ev)
            del ev_no_col["collector"]
            rep_no_col = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_no_col, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_no_col["overall_passed"])
            self.assertEqual(rep_no_col["hardware_acceptance_verdict"], "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED")

            # 2. Missing transcript file on disk -> FAIL.
            ev_missing = copy.deepcopy(ev)
            ev_missing["collector"]["transcript_path"] = str(pathlib.Path(tmp) / "does-not-exist.jsonl")
            rep_missing = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_missing, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_missing["overall_passed"])
            prov_m = next(c for c in rep_missing["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("transcript file not found" in e for e in prov_m["errors"]))

            # 3. Transcript bytes modified without updating SHA-256 -> FAIL.
            ev_sha = copy.deepcopy(ev)
            tampered_t = pathlib.Path(tmp) / "tampered.jsonl"
            tampered_t.write_bytes(transcript_path.read_bytes() + b'{"event_type":"extra"}\n')
            ev_sha["collector"]["transcript_path"] = str(tampered_t)
            rep_sha = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_sha, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_sha["overall_passed"])
            prov_s = next(c for c in rep_sha["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("SHA-256 mismatch" in e for e in prov_s["errors"]))

            # 4. Transcript SHA-256 matches file, but event content diverges from evidence receipt -> FAIL.
            ev_div = copy.deepcopy(ev)
            lines = transcript_path.read_text(encoding="utf-8").splitlines()
            parsed = [json.loads(line) for line in lines]
            for item in parsed:
                if item.get("event_type") == "tmpfs_probe":
                    item["boot_id"] = "boot-different-in-transcript"
                    break
            div_t = pathlib.Path(tmp) / "diverged.jsonl"
            div_bytes = ("\n".join(json.dumps(x) for x in parsed) + "\n").encode("utf-8")
            div_t.write_bytes(div_bytes)
            ev_div["collector"]["transcript_path"] = str(div_t)
            ev_div["collector"]["transcript_sha256"] = hashlib.sha256(div_bytes).hexdigest()
            rep_div = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_div, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_div["overall_passed"])
            prov_d = next(c for c in rep_div["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("tmpfs_probe" in e for e in prov_d["errors"]))

    def test_bidirectional_negative_cases_unidirectional_duplicate_invalid_pair_and_reverse_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev, manifest_path, _ = _build_full_hardware_fixture(pathlib.Path(tmp))

            ev_uni = copy.deepcopy(ev)
            ev_uni["migrations"] = [ev_uni["migrations"][0]]
            rep_uni = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_uni, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_uni["overall_passed"])

            ev_dup = copy.deepcopy(ev)
            ev_dup["migrations"] = [ev_dup["migrations"][0], copy.deepcopy(ev_dup["migrations"][0])]
            rep_dup = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_dup, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_dup["overall_passed"])

            ev_bad_plat = copy.deepcopy(ev)
            ev_bad_plat["migrations"][0]["source_arch"] = "amd64"
            rep_plat = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_bad_plat, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_plat["overall_passed"])

            ev_rev = copy.deepcopy(ev)
            ev_rev["migrations"][1]["secrets_tmpfs_probe"]["boot_id"] = "boot-wrong"
            rep_rev = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_rev, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_rev["overall_passed"])

    def test_strict_cli_parser_rejects_extra_positionals_missing_flags_duplicate_flags_double_dash_and_deleted_state(self):
        # 1. Extra positional argument on create MUST FAIL (matches cmd/hbx/operations.go:118).
        ev1 = acc.build_simulated_evidence()
        ev1["migrations"][0]["restore_receipt"]["argv"].append("extra-pos-arg")
        rep1 = acc.run_acceptance_checks(mode="simulated", evidence=ev1, repo_root=REPO_ROOT)
        self.assertFalse(rep1["overall_passed"])
        mig1 = next(c for c in rep1["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("exactly 1 positional" in e for e in mig1["errors"]))

        # 2. Tamper create missing required --environment MUST FAIL.
        ev2 = acc.build_simulated_evidence()
        ev2["tamper_rejection"]["cases"]["ciphertext_bit_flip"]["argv"] = [
            "hbx", "create", "t1", "--node", "node-linux-01", "--runtime", "linux-firecracker",
            "--from-snapshot", "snap-sim-mac2linux",
        ]
        rep2 = acc.run_acceptance_checks(mode="simulated", evidence=ev2, repo_root=REPO_ROOT)
        self.assertFalse(rep2["overall_passed"])
        t2 = next(c for c in rep2["checks"] if c["id"] == "tamper_rejection")
        self.assertTrue(any("missing required flag --environment" in e for e in t2["errors"]))

        # 3. Duplicate --from-snapshot flag MUST FAIL.
        ev3 = acc.build_simulated_evidence()
        ev3["migrations"][0]["restore_receipt"]["argv"].extend(["--from-snapshot", "snap-other"])
        rep3 = acc.run_acceptance_checks(mode="simulated", evidence=ev3, repo_root=REPO_ROOT)
        self.assertFalse(rep3["overall_passed"])
        mig3 = next(c for c in rep3["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("duplicate flag '--from-snapshot'" in e for e in mig3["errors"]))

        # 4. '--' delimiter in create argv MUST FAIL.
        ev4 = acc.build_simulated_evidence()
        ev4["migrations"][0]["restore_receipt"]["argv"].extend(["--", "ignored"])
        rep4 = acc.run_acceptance_checks(mode="simulated", evidence=ev4, repo_root=REPO_ROOT)
        self.assertFalse(rep4["overall_passed"])

        # 5. Non-protocol 'deleted' snapshot state MUST FAIL (frozen enum has only creating/ready/deleting/failed).
        ev5 = acc.build_simulated_evidence()
        ev5["migrations"][0]["snapshot_cli_lifecycle"]["state_transitions"] = ["creating", "ready", "deleting", "deleted"]
        rep5 = acc.run_acceptance_checks(mode="simulated", evidence=ev5, repo_root=REPO_ROOT)
        self.assertFalse(rep5["overall_passed"])
        mig5 = next(c for c in rep5["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("non-protocol snapshot state" in e for e in mig5["errors"]))

    def test_tamper_stage_error_code_and_missing_before_after_digests_fail(self):
        ev1 = acc.build_simulated_evidence()
        ev1["tamper_rejection"]["cases"]["ciphertext_bit_flip"]["error_code"] = "connection_timeout"
        rep1 = acc.run_acceptance_checks(mode="simulated", evidence=ev1, repo_root=REPO_ROOT)
        self.assertFalse(rep1["overall_passed"])

        ev2 = acc.build_simulated_evidence()
        ev2["tamper_rejection"]["cases"]["manifest_signature_invalid"]["failed_stage"] = "chunk_aead"
        rep2 = acc.run_acceptance_checks(mode="simulated", evidence=ev2, repo_root=REPO_ROOT)
        self.assertFalse(rep2["overall_passed"])

        # Missing before/after workspace digests MUST FAIL.
        ev3 = acc.build_simulated_evidence()
        del ev3["tamper_rejection"]["cases"]["chunk_aad_index_swap"]["after_workspace_sha256"]
        rep3 = acc.run_acceptance_checks(mode="simulated", evidence=ev3, repo_root=REPO_ROOT)
        self.assertFalse(rep3["overall_passed"])
        t3 = next(c for c in rep3["checks"] if c["id"] == "tamper_rejection")
        self.assertTrue(any("before/after workspace digests" in e for e in t3["errors"]))

        # Duplicate attempt_id across cases MUST FAIL.
        ev4 = acc.build_simulated_evidence()
        ev4["tamper_rejection"]["cases"]["plain_chunk_digest_mismatch"]["attempt_id"] = "att-tamper-1"
        rep4 = acc.run_acceptance_checks(mode="simulated", evidence=ev4, repo_root=REPO_ROOT)
        self.assertFalse(rep4["overall_passed"])

    def test_hygiene_rejects_wrong_0700_mode_and_restored_tree_secret_leak(self):
        # Wrong /run/sbx-secrets mode (0700 instead of 0711) MUST FAIL.
        ev_mode = acc.build_simulated_evidence()
        ev_mode["migrations"][0]["secrets_tmpfs_probe"]["mode"] = "0700"
        rep_mode = acc.run_acceptance_checks(mode="simulated", evidence=ev_mode, repo_root=REPO_ROOT)
        self.assertFalse(rep_mode["overall_passed"])
        mig_m = next(c for c in rep_mode["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("mode must be '0711'" in e for e in mig_m["errors"]))

        # Leaked secret path inside restored_entries MUST FAIL.
        ev_leak = acc.build_simulated_evidence()
        leak = {"path": "run/sbx-secrets/token", "type": "file", "mode": 0o600, "size": 6, "mod_time_ns": 0, "chunk_digests": [hashlib.sha256(b"secret").hexdigest()]}
        ev_leak["migrations"][0]["source_entries"].append(leak)
        ev_leak["migrations"][0]["restored_entries"].append(leak)
        rep_leak = acc.run_acceptance_checks(mode="simulated", evidence=ev_leak, repo_root=REPO_ROOT)
        self.assertFalse(rep_leak["overall_passed"])
        mig_l = next(c for c in rep_leak["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("forbidden secret" in e for e in mig_l["errors"]))

    def test_hbx_purity_recomputes_transitive_deps_and_rejects_wrong_platform_duplicate_stale_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev, manifest_path, _ = _build_full_hardware_fixture(root)

            ev_env = copy.deepcopy(ev)
            ev_env["hbx_purity_receipt"]["targets"][3]["env"]["GOOS"] = "linux"
            rep_env = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_env, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_env["overall_passed"])

            ev_dup = copy.deepcopy(ev)
            ev_dup["hbx_purity_receipt"]["targets"][3] = copy.deepcopy(ev_dup["hbx_purity_receipt"]["targets"][0])
            rep_dup = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_dup, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_dup["overall_passed"])

            ev_forb = copy.deepcopy(ev)
            ev_forb["hbx_purity_receipt"]["targets"][2]["deps_output"].append(f"{acc.HBX_MODULE}/internal/runtime/firecracker")
            rep_forb = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_forb, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_forb["overall_passed"])
            purity = next(c for c in rep_forb["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("internal/runtime" in e for e in purity["errors"]))

            rep_stale = acc.run_acceptance_checks(
                mode="hardware", evidence=ev, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit="a" * 40,
            )
            self.assertFalse(rep_stale["overall_passed"])

    def test_hbx_purity_rejects_head_drift_dirty_tree_and_tampered_windows_binary_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev, manifest_path, _ = _build_full_hardware_fixture(root)

            # 1. Source HEAD changed during collection (before != after) -> FAIL.
            ev_drift = copy.deepcopy(ev)
            ev_drift["hbx_purity_receipt"]["source_commit_after"] = "b" * 40
            rep_drift = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_drift, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_drift["overall_passed"])
            p_drift = next(c for c in rep_drift["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("HEAD changed during purity collection" in e for e in p_drift["errors"]))

            # 2. Dirty working tree in purity receipt -> FAIL.
            ev_dirty = copy.deepcopy(ev)
            ev_dirty["hbx_purity_receipt"]["working_tree_dirty"] = True
            rep_dirty = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_dirty, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_dirty["overall_passed"])
            p_dirty = next(c for c in rep_dirty["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("working_tree_dirty must be false" in e for e in p_dirty["errors"]))

            # 3. Corrupted Windows hbx.exe binary on disk vs manifest SHA-256 -> FAIL.
            (root / "bin" / "windows-amd64" / "hbx.exe").write_bytes(b"corrupted-binary-payload")
            rep_bin = acc.run_acceptance_checks(
                mode="hardware", evidence=ev, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_bin["overall_passed"])
            p_bin = next(c for c in rep_bin["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("artifact mismatch for windows-amd64/hbx.exe" in e for e in p_bin["errors"]))

    def test_collect_hbx_purity_receipt_rejects_head_mismatch_and_dirty_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / "repo"
            repo.mkdir()
            git_env = {
                **dict(os.environ),
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True, timeout=30)
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=repo, check=True, timeout=30)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True, timeout=30)
            actual_head = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True, timeout=30
            ).stdout.strip()

            # 1. Expected commit B != actual repo HEAD A -> rejected BEFORE running go list.
            with self.assertRaisesRegex(ValueError, "source HEAD before collection"):
                acc.collect_hbx_purity_receipt(repo, expected_commit="c" * 40)

            # 2. Dirty working tree on matching HEAD -> rejected BEFORE running go list.
            (repo / "dirty.txt").write_text("untracked\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "dirty working tree"):
                acc.collect_hbx_purity_receipt(repo, expected_commit=actual_head)

    def test_cli_outputs_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "reports"
            rc = acc.main(["--mode", "simulated", "--format", "both", "--output-dir", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "m2-acceptance-report.json").is_file())
            self.assertTrue((out / "m2-acceptance-report.md").is_file())


if __name__ == "__main__":
    unittest.main()
