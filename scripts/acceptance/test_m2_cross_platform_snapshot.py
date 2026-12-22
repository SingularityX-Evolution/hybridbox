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
        "source_kind": "git",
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

    def test_hardware_transcript_rejects_empty_array_blank_file_and_missing_event_and_accepts_json_array_relative(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev, manifest_path, transcript_path = _build_full_hardware_fixture(root)

            # 1. Valid JSON empty array '[]' with matching SHA-256 MUST FAIL and exit non-zero via CLI.
            ev_empty = copy.deepcopy(ev)
            empty_t = root / "empty.json"
            empty_bytes = b"[]\n"
            empty_t.write_bytes(empty_bytes)
            ev_empty["collector"]["transcript_path"] = str(empty_t)
            ev_empty["collector"]["transcript_sha256"] = hashlib.sha256(empty_bytes).hexdigest()
            rep_empty = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_empty, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_empty["overall_passed"])
            self.assertEqual(rep_empty["hardware_acceptance_verdict"], "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED")
            prov_empty = next(c for c in rep_empty["checks"] if c["id"] == "collector_provenance")
            self.assertEqual(prov_empty["events_verified"], 0)
            self.assertTrue(any("zero events" in e for e in prov_empty["errors"]))

            ev_empty_file = root / "ev_empty.json"
            ev_empty_file.write_text(json.dumps(ev_empty), encoding="utf-8")
            out_dir = root / "out_empty"
            rc_empty = acc.main([
                "--mode", "hardware",
                "--evidence", str(ev_empty_file),
                "--manifest", str(manifest_path),
                "--expected-commit", SAMPLE_COMMIT,
                "--output-dir", str(out_dir),
            ])
            self.assertEqual(rc_empty, 1)

            # 2. Blank whitespace-only transcript file with matching SHA-256 MUST FAIL.
            ev_blank = copy.deepcopy(ev)
            blank_t = root / "blank.jsonl"
            blank_bytes = b"   \n\t\n"
            blank_t.write_bytes(blank_bytes)
            ev_blank["collector"]["transcript_path"] = str(blank_t)
            ev_blank["collector"]["transcript_sha256"] = hashlib.sha256(blank_bytes).hexdigest()
            rep_blank = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_blank, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_blank["overall_passed"])
            self.assertEqual(rep_blank["hardware_acceptance_verdict"], "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED")

            # 3. Missing one required event (drop tree_digest) with matching SHA-256 MUST FAIL.
            ev_drop = copy.deepcopy(ev)
            all_events = [json.loads(line) for line in transcript_path.read_text(encoding="utf-8").splitlines()]
            dropped = [e for e in all_events if not (e.get("event_type") == "tree_digest" and e.get("migration_id") == "mig-mac-to-linux")]
            drop_t = root / "dropped.jsonl"
            drop_bytes = ("\n".join(json.dumps(x) for x in dropped) + "\n").encode("utf-8")
            drop_t.write_bytes(drop_bytes)
            ev_drop["collector"]["transcript_path"] = str(drop_t)
            ev_drop["collector"]["transcript_sha256"] = hashlib.sha256(drop_bytes).hexdigest()
            rep_drop = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_drop, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_drop["overall_passed"])
            prov_drop = next(c for c in rep_drop["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("tree_digest" in e for e in prov_drop["errors"]))

            # 4. Positive: JSON array transcript via relative path resolved from evidence directory -> PASS & exit 0.
            ev_rel = copy.deepcopy(ev)
            sub_dir = root / "bundle"
            (sub_dir / "logs").mkdir(parents=True)
            arr_t = sub_dir / "logs" / "transcript.json"
            arr_bytes = json.dumps(all_events, indent=2).encode("utf-8")
            arr_t.write_bytes(arr_bytes)
            ev_rel["collector"]["transcript_path"] = "logs/transcript.json"
            ev_rel["collector"]["transcript_sha256"] = hashlib.sha256(arr_bytes).hexdigest()
            ev_rel_file = sub_dir / "evidence.json"
            ev_rel_file.write_text(json.dumps(ev_rel), encoding="utf-8")
            out_ok = root / "out_ok"
            rc_ok = acc.main([
                "--mode", "hardware",
                "--evidence", str(ev_rel_file),
                "--manifest", str(manifest_path),
                "--expected-commit", SAMPLE_COMMIT,
                "--output-dir", str(out_ok),
            ])
            self.assertEqual(rc_ok, 0)
            rep_ok = json.loads((out_ok / "m2-acceptance-report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_ok["hardware_acceptance_verdict"], "HARDWARE_ACCEPTANCE_PASSED")

    def test_bidirectional_host_swap_boot_id_causal_order_and_conflicting_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev, manifest_path, transcript_path = _build_full_hardware_fixture(root)

            # 1. Same-direction hosts (no swap between forward and reverse migrations) MUST FAIL.
            ev_noswap = copy.deepcopy(ev)
            ev_noswap["migrations"][1]["source_host_id"] = "host-mac-arm64-01"
            ev_noswap["migrations"][1]["target_host_id"] = "host-kvm-amd64-01"
            noswap_events = acc.build_transcript_events_from_evidence(ev_noswap)
            noswap_t = root / "noswap.jsonl"
            noswap_bytes = ("\n".join(json.dumps(x) for x in noswap_events) + "\n").encode("utf-8")
            noswap_t.write_bytes(noswap_bytes)
            ev_noswap["collector"]["transcript_path"] = str(noswap_t)
            ev_noswap["collector"]["transcript_sha256"] = hashlib.sha256(noswap_bytes).hexdigest()
            rep_noswap = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_noswap, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_noswap["overall_passed"])
            mig_ns = next(c for c in rep_noswap["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
            self.assertTrue(any("must swap hosts" in e for e in mig_ns["errors"]))

            # 2. Wrong boot_id in tree_digest transcript event MUST FAIL.
            ev_boot = copy.deepcopy(ev)
            parsed = [json.loads(line) for line in transcript_path.read_text(encoding="utf-8").splitlines()]
            for item in parsed:
                if item.get("event_type") == "tree_digest":
                    item["boot_id"] = "boot-wrong-in-tree"
                    break
            boot_t = root / "bad_boot.jsonl"
            boot_bytes = ("\n".join(json.dumps(x) for x in parsed) + "\n").encode("utf-8")
            boot_t.write_bytes(boot_bytes)
            ev_boot["collector"]["transcript_path"] = str(boot_t)
            ev_boot["collector"]["transcript_sha256"] = hashlib.sha256(boot_bytes).hexdigest()
            rep_boot = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_boot, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_boot["overall_passed"])
            prov_b = next(c for c in rep_boot["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("tree_digest" in e for e in prov_b["errors"]))

            # 3. Premature delete (snapshot_delete seq < restore_create seq) MUST FAIL.
            ev_order = copy.deepcopy(ev)
            parsed_ord = [json.loads(line) for line in transcript_path.read_text(encoding="utf-8").splitlines()]
            r_ev = next(x for x in parsed_ord if x.get("migration_id") == "mig-mac-to-linux" and x.get("kind") == "restore_create")
            d_ev = next(x for x in parsed_ord if x.get("migration_id") == "mig-mac-to-linux" and x.get("kind") == "snapshot_delete")
            r_ev["seq"], d_ev["seq"] = d_ev["seq"], r_ev["seq"]
            ord_t = root / "bad_order.jsonl"
            ord_bytes = ("\n".join(json.dumps(x) for x in parsed_ord) + "\n").encode("utf-8")
            ord_t.write_bytes(ord_bytes)
            ev_order["collector"]["transcript_path"] = str(ord_t)
            ev_order["collector"]["transcript_sha256"] = hashlib.sha256(ord_bytes).hexdigest()
            rep_ord = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_order, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_ord["overall_passed"])
            prov_o = next(c for c in rep_ord["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("causal violation" in e for e in prov_o["errors"]))

            # 4. Conflicting duplicate event for the same (migration_id, kind) MUST FAIL.
            ev_conf = copy.deepcopy(ev)
            parsed_conf = [json.loads(line) for line in transcript_path.read_text(encoding="utf-8").splitlines()]
            dup_ev = copy.deepcopy(next(x for x in parsed_conf if x.get("kind") == "snapshot_viewer_denied"))
            dup_ev["seq"] = max(x["seq"] for x in parsed_conf) + 1
            dup_ev["error_code"] = "different_error"
            parsed_conf.append(dup_ev)
            conf_t = root / "conflicting.jsonl"
            conf_bytes = ("\n".join(json.dumps(x) for x in parsed_conf) + "\n").encode("utf-8")
            conf_t.write_bytes(conf_bytes)
            ev_conf["collector"]["transcript_path"] = str(conf_t)
            ev_conf["collector"]["transcript_sha256"] = hashlib.sha256(conf_bytes).hexdigest()
            rep_conf = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_conf, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep_conf["overall_passed"])
            prov_c = next(c for c in rep_conf["checks"] if c["id"] == "collector_provenance")
            self.assertTrue(any("conflicting duplicate" in e for e in prov_c["errors"]))

    def test_async_wait_enforcement_unique_operation_ids_and_sync_reject(self):
        # 1. Normal restore without --wait and without paired restore_wait_receipt MUST FAIL.
        ev_nowait = acc.build_simulated_evidence()
        ev_nowait["migrations"][0]["restore_receipt"]["argv"] = [
            tok for tok in ev_nowait["migrations"][0]["restore_receipt"]["argv"] if tok != "--wait"
        ]
        rep_nw = acc.run_acceptance_checks(mode="simulated", evidence=ev_nowait, repo_root=REPO_ROOT)
        self.assertFalse(rep_nw["overall_passed"])
        mig_nw = next(c for c in rep_nw["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("restore_wait_receipt" in e for e in mig_nw["errors"]))

        # 2. Normal restore without --wait WITH paired restore_wait_receipt PASSES (including hardware transcript).
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ev_pair, manifest_path, _ = _build_full_hardware_fixture(root)
            ev_pair["migrations"][0]["restore_receipt"]["argv"] = [
                tok for tok in ev_pair["migrations"][0]["restore_receipt"]["argv"] if tok != "--wait"
            ]
            ev_pair["migrations"][0]["restore_receipt"]["operation_state"] = "pending"
            op_id = ev_pair["migrations"][0]["restore_receipt"]["operation_id"]
            ev_pair["migrations"][0]["restore_wait_receipt"] = {
                "argv": ["hbx", "operations", op_id, "--wait"],
                "exit_code": 0,
                "operation_id": op_id,
                "operation_state": "succeeded",
                "stdout_sha256": hashlib.sha256(b"restore-wait-ok").hexdigest(),
            }
            pair_events = acc.build_transcript_events_from_evidence(ev_pair)
            pair_t = root / "pair.jsonl"
            pair_bytes = ("\n".join(json.dumps(x) for x in pair_events) + "\n").encode("utf-8")
            pair_t.write_bytes(pair_bytes)
            ev_pair["collector"]["transcript_path"] = str(pair_t)
            ev_pair["collector"]["transcript_sha256"] = hashlib.sha256(pair_bytes).hexdigest()
            rep_pair = acc.run_acceptance_checks(
                mode="hardware", evidence=ev_pair, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertTrue(rep_pair["overall_passed"], rep_pair)

        # 3. Async tamper without --wait AND without wait_receipt MUST FAIL.
        ev_tnw = acc.build_simulated_evidence()
        del ev_tnw["tamper_rejection"]["cases"]["manifest_signature_invalid"]["wait_receipt"]
        rep_tnw = acc.run_acceptance_checks(mode="simulated", evidence=ev_tnw, repo_root=REPO_ROOT)
        self.assertFalse(rep_tnw["overall_passed"])
        t_nw = next(c for c in rep_tnw["checks"] if c["id"] == "tamper_rejection")
        self.assertTrue(any("wait_receipt" in e for e in t_nw["errors"]))

        # 4. Cross-attempt duplicate operation_id MUST FAIL.
        ev_dupop = acc.build_simulated_evidence()
        ev_dupop["tamper_rejection"]["cases"]["plain_chunk_digest_mismatch"]["operation_id"] = (
            ev_dupop["migrations"][0]["restore_receipt"]["operation_id"]
        )
        rep_dupop = acc.run_acceptance_checks(mode="simulated", evidence=ev_dupop, repo_root=REPO_ROOT)
        self.assertFalse(rep_dupop["overall_passed"])
        t_dupop = next(c for c in rep_dupop["checks"] if c["id"] == "tamper_rejection")
        self.assertTrue(any("reuses operation_id" in e for e in t_dupop["errors"]))

        # 5. Contradictory operation_state='succeeded' on async tamper MUST FAIL.
        ev_state = acc.build_simulated_evidence()
        ev_state["tamper_rejection"]["cases"]["ciphertext_bit_flip"]["operation_state"] = "succeeded"
        rep_state = acc.run_acceptance_checks(mode="simulated", evidence=ev_state, repo_root=REPO_ROOT)
        self.assertFalse(rep_state["overall_passed"])
        t_state = next(c for c in rep_state["checks"] if c["id"] == "tamper_rejection")
        self.assertTrue(any("async operation_state must be 'failed'" in e for e in t_state["errors"]))

        # 6. Synchronous rejection mode works without operation_id, but rejects invented operation_id.
        ev_sync = acc.build_simulated_evidence()
        ev_sync["tamper_rejection"]["cases"]["manifest_signature_invalid"] = {
            "attempt_id": "att-tamper-3",
            "rejection_mode": "sync_reject",
            "snapshot_id": "snap-sim-linux2mac",
            "target_sandbox_id": "sb-tamper-3",
            "target_node_id": "node-mac-01",
            "target_runtime": "mac-vz",
            "argv": [
                "hbx", "create", "t3", "--node", "node-mac-01", "--runtime", "mac-vz",
                "--environment", "/etc/hybridbox/env.json", "--from-snapshot", "snap-sim-linux2mac",
            ],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "http_status": 400,
            "failed_stage": "manifest_verify",
            "error_code": "manifest_signature_invalid",
            "stderr_sha256": hashlib.sha256(b"sync-err").hexdigest(),
            "before_workspace_sha256": ev_sync["migrations"][1]["reported_tree_sha256"],
            "after_workspace_sha256": ev_sync["migrations"][1]["reported_tree_sha256"],
        }
        rep_sync_ok = acc.run_acceptance_checks(mode="simulated", evidence=ev_sync, repo_root=REPO_ROOT)
        self.assertTrue(rep_sync_ok["overall_passed"], rep_sync_ok)

        ev_sync_bad = copy.deepcopy(ev_sync)
        ev_sync_bad["tamper_rejection"]["cases"]["manifest_signature_invalid"]["operation_id"] = "op-invented"
        rep_sync_bad = acc.run_acceptance_checks(mode="simulated", evidence=ev_sync_bad, repo_root=REPO_ROOT)
        self.assertFalse(rep_sync_bad["overall_passed"])
        t_sb = next(c for c in rep_sync_bad["checks"] if c["id"] == "tamper_rejection")
        self.assertTrue(any("must not invent an operation_id" in e for e in t_sb["errors"]))

    def test_collect_hbx_purity_receipt_rejects_non_git_dir_and_unknown_source_kind(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            non_git = root / "plain-export"
            non_git.mkdir()
            (non_git / "README.md").write_text("exported\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "requires a real Git checkout"):
                acc.collect_hbx_purity_receipt(non_git, expected_commit=SAMPLE_COMMIT)

            ev, manifest_path, _ = _build_full_hardware_fixture(root)
            ev["hbx_purity_receipt"]["source_kind"] = "export"
            rep = acc.run_acceptance_checks(
                mode="hardware", evidence=ev, repo_root=REPO_ROOT,
                manifest_path=manifest_path, expected_commit=SAMPLE_COMMIT,
            )
            self.assertFalse(rep["overall_passed"])
            purity = next(c for c in rep["checks"] if c["id"] == "hbx_four_platform_purity")
            self.assertTrue(any("source_kind must be 'git'" in e for e in purity["errors"]))

    def test_restored_regressions_wrong_get_snap_wrong_node_missing_reported_sha_and_restored_only_secret(self):
        # 1. snapshot get pointing to wrong snapshot ID MUST FAIL.
        ev_get = acc.build_simulated_evidence()
        for rec in ev_get["migrations"][0]["snapshot_cli_lifecycle"]["executions"]:
            if rec["command"] == "get":
                rec["argv"] = ["hbx", "--json", "snapshot", "get", "snap-other-999"]
        rep_get = acc.run_acceptance_checks(mode="simulated", evidence=ev_get, repo_root=REPO_ROOT)
        self.assertFalse(rep_get["overall_passed"])
        mig_g = next(c for c in rep_get["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("snapshot get positional" in e for e in mig_g["errors"]))

        # 2. restore --node mismatch MUST FAIL.
        ev_node = acc.build_simulated_evidence()
        argv = ev_node["migrations"][0]["restore_receipt"]["argv"]
        argv[argv.index("--node") + 1] = "node-wrong-99"
        rep_node = acc.run_acceptance_checks(mode="simulated", evidence=ev_node, repo_root=REPO_ROOT)
        self.assertFalse(rep_node["overall_passed"])
        mig_n = next(c for c in rep_node["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("restore_receipt --node" in e for e in mig_n["errors"]))

        # 3. Missing reported_tree_sha256 MUST FAIL.
        ev_sha = acc.build_simulated_evidence()
        del ev_sha["migrations"][0]["reported_tree_sha256"]
        rep_sha = acc.run_acceptance_checks(mode="simulated", evidence=ev_sha, repo_root=REPO_ROOT)
        self.assertFalse(rep_sha["overall_passed"])
        mig_s = next(c for c in rep_sha["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("missing required valid reported_tree_sha256" in e for e in mig_s["errors"]))

        # 4. Secret entry added ONLY to restored_entries (clean source_entries) MUST FAIL on restored_entries specifically.
        ev_ro = acc.build_simulated_evidence()
        leak = {
            "path": "run/sbx-secrets/only-restored",
            "type": "file",
            "mode": 0o600,
            "size": 6,
            "mod_time_ns": 0,
            "chunk_digests": [hashlib.sha256(b"secret").hexdigest()],
        }
        ev_ro["migrations"][0]["restored_entries"].append(leak)
        rep_ro = acc.run_acceptance_checks(mode="simulated", evidence=ev_ro, repo_root=REPO_ROOT)
        self.assertFalse(rep_ro["overall_passed"])
        mig_ro = next(c for c in rep_ro["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(
            any("restored_entries:" in e and "forbidden secret" in e for e in mig_ro["errors"]),
            mig_ro["errors"],
        )

    def test_strict_cli_parser_rejects_non_numeric_resources_and_invalid_protocol_ids(self):
        # 1. Non-numeric --cpu MUST FAIL.
        ev_cpu = acc.build_simulated_evidence()
        argv = ev_cpu["migrations"][0]["restore_receipt"]["argv"]
        argv[argv.index("--cpu") + 1] = "two"
        rep_cpu = acc.run_acceptance_checks(mode="simulated", evidence=ev_cpu, repo_root=REPO_ROOT)
        self.assertFalse(rep_cpu["overall_passed"])
        mig_cpu = next(c for c in rep_cpu["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("requires positive integer" in e for e in mig_cpu["errors"]))

        # 2. Zero --memory MUST FAIL.
        ev_mem = acc.build_simulated_evidence()
        argv_m = ev_mem["migrations"][0]["restore_receipt"]["argv"]
        argv_m[argv_m.index("--memory") + 1] = "0"
        rep_mem = acc.run_acceptance_checks(mode="simulated", evidence=ev_mem, repo_root=REPO_ROOT)
        self.assertFalse(rep_mem["overall_passed"])
        mig_mem = next(c for c in rep_mem["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("requires positive integer" in e for e in mig_mem["errors"]))

        # 3. Invalid protocol.ValidID on --from-snapshot MUST FAIL.
        ev_id = acc.build_simulated_evidence()
        argv_id = ev_id["migrations"][0]["restore_receipt"]["argv"]
        argv_id[argv_id.index("--from-snapshot") + 1] = "Bad_Snap!"
        rep_id = acc.run_acceptance_checks(mode="simulated", evidence=ev_id, repo_root=REPO_ROOT)
        self.assertFalse(rep_id["overall_passed"])
        mig_id = next(c for c in rep_id["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("requires valid protocol ID" in e for e in mig_id["errors"]))

        # 4. Invalid protocol.ValidID on --node MUST FAIL.
        ev_nid = acc.build_simulated_evidence()
        argv_nid = ev_nid["migrations"][0]["restore_receipt"]["argv"]
        argv_nid[argv_nid.index("--node") + 1] = "NODE_UPPER"
        rep_nid = acc.run_acceptance_checks(mode="simulated", evidence=ev_nid, repo_root=REPO_ROOT)
        self.assertFalse(rep_nid["overall_passed"])
        mig_nid = next(c for c in rep_nid["checks"] if c["id"] == "bidirectional_cross_platform_migrations")
        self.assertTrue(any("requires valid protocol ID" in e for e in mig_nid["errors"]))


if __name__ == "__main__":
    unittest.main()
