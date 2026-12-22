#!/usr/bin/env python3
"""Hybridbox M2 cross-platform Type A snapshot acceptance checklist & validator.

Validates:
  1. hbx snapshot create/list/get/delete lifecycle with real CLI receipts & RBAC
  2. hbx create --from-snapshot cross-platform / cross-arch restore integrity
  3. Fail-Closed tamper rejection (ciphertext, chunk digest, manifest, signature)
  4. /run/sbx-secrets (TMPFS_MAGIC, mode 0711) zero-leakage & POSIX tree hygiene
     computed directly on the actual restored workspace entries
  5. 4-platform hbx transitive dependency purity (matching scripts/build.sh) and
     real artifact SHA-256 verification against bin/manifest.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_BENCH_DIR = REPO_ROOT / "scripts" / "benchmarks"
if str(_BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(_BENCH_DIR))

from canonical_snapshot import (
    canonical_tree_sha256,
    check_workspace_hygiene,
    is_strict_bool,
    is_strict_int,
    is_valid_sha256,
)

HBX_MODULE = "github.com/SingularityX-Evolution/hybridbox"
HBX_REQUIRED_PACKAGES = (
    f"{HBX_MODULE}/cmd/hbx",
    f"{HBX_MODULE}/internal/client",
    f"{HBX_MODULE}/internal/transport",
    f"{HBX_MODULE}/internal/protocol",
)
HBX_FORBIDDEN_INTERNAL = (
    "control",
    "agent",
    "runtime",
    "onboarding",
    "hoststorage",
    "devidp",
    "websso",
    "guest",
    "snapshot",
    "warmpool",
)
EXPECTED_HBX_TARGETS = (
    "darwin/arm64",
    "linux/arm64",
    "linux/amd64",
    "windows/amd64",
)
EXPECTED_HBX_ARTIFACTS = (
    "darwin-arm64/hbx",
    "linux-arm64/hbx",
    "linux-amd64/hbx",
    "windows-amd64/hbx.exe",
)
REQUIRED_TAMPER_CASES = (
    "ciphertext_bit_flip",
    "plain_chunk_digest_mismatch",
    "manifest_signature_invalid",
    "chunk_aad_index_swap",
)
VALID_RUNTIMES = ("linux-firecracker", "mac-vz")
VALID_ARCHES = ("amd64", "arm64")
TMPFS_MAGIC_HEX = "0x01021994"
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _valid_cli_argv(argv: Any) -> bool:
    if not isinstance(argv, list) or len(argv) < 2 or not all(isinstance(a, str) and a for a in argv):
        return False
    prog = pathlib.Path(argv[0]).name
    return prog in ("hbx", "hbx.exe", "sbx")


def validate_snapshot_cli_lifecycle(record: Any) -> tuple[dict[str, Any], str]:
    """Validate real CLI execution receipts for snapshot create/list/get/delete & RBAC."""
    errors: list[str] = []
    bound_snapshot_id = ""

    if not isinstance(record, dict):
        return {
            "id": "snapshot_cli_lifecycle",
            "title": "hbx snapshot create/list/get/delete lifecycle & RBAC",
            "status": "failed",
            "errors": ["snapshot_cli_lifecycle must be a JSON object"],
        }, ""

    snapshot_id = record.get("snapshot_id")
    if not isinstance(snapshot_id, str) or not snapshot_id.strip():
        errors.append("missing snapshot_id")
    else:
        bound_snapshot_id = snapshot_id

    executions = record.get("executions")
    if not isinstance(executions, list) or not executions:
        errors.append("missing real CLI execution receipts (executions)")
    else:
        by_cmd: dict[str, dict[str, Any]] = {}
        for item in executions:
            if not isinstance(item, dict):
                errors.append("execution receipt must be an object")
                continue
            cmd = item.get("command")
            argv = item.get("argv")
            exit_code = item.get("exit_code")
            if cmd not in ("create", "list", "get", "delete"):
                errors.append(f"unexpected snapshot receipt command: {cmd!r}")
                continue
            if not _valid_cli_argv(argv) or "snapshot" not in argv or cmd not in argv:
                errors.append(f"invalid CLI argv for snapshot {cmd}: {argv!r}")
            if not is_strict_int(exit_code) or exit_code != 0:
                errors.append(f"snapshot {cmd} receipt did not exit 0: {exit_code!r}")
            if bound_snapshot_id and item.get("snapshot_id") != bound_snapshot_id:
                errors.append(f"snapshot {cmd} receipt snapshot_id mismatch: {item.get('snapshot_id')!r} != {bound_snapshot_id!r}")
            if cmd in ("create", "delete"):
                op_id = item.get("operation_id")
                if not isinstance(op_id, str) or not op_id.strip():
                    errors.append(f"snapshot {cmd} receipt missing operation_id")
            by_cmd[cmd] = item
        missing = sorted({"create", "list", "get", "delete"} - set(by_cmd))
        if missing:
            errors.append(f"missing CLI receipts for commands: {', '.join(missing)}")

    transitions = record.get("state_transitions")
    if not isinstance(transitions, list) or transitions[:2] != ["creating", "ready"]:
        errors.append(f"expected creating->ready transition, got {transitions!r}")
    elif "deleting" not in transitions and "deleted" not in transitions:
        errors.append("missing deleting/deleted terminal transition")

    viewer_receipt = record.get("viewer_denied_receipt")
    if not isinstance(viewer_receipt, dict):
        errors.append("missing viewer_denied_receipt")
    else:
        if (
            not _valid_cli_argv(viewer_receipt.get("argv"))
            or "snapshot" not in viewer_receipt.get("argv", [])
            or not is_strict_int(viewer_receipt.get("exit_code"))
            or viewer_receipt["exit_code"] == 0
            or viewer_receipt.get("http_status") != 403
        ):
            errors.append("viewer_denied_receipt must record non-zero exit and HTTP 403")

    cross_proj = record.get("cross_project_denied_receipt")
    if not isinstance(cross_proj, dict):
        errors.append("missing cross_project_denied_receipt")
    else:
        if (
            not _valid_cli_argv(cross_proj.get("argv"))
            or not is_strict_int(cross_proj.get("exit_code"))
            or cross_proj["exit_code"] == 0
            or cross_proj.get("http_status") not in (403, 404)
        ):
            errors.append("cross_project_denied_receipt must record non-zero exit and HTTP 403/404")

    return {
        "id": "snapshot_cli_lifecycle",
        "title": "hbx snapshot create/list/get/delete lifecycle & RBAC",
        "status": "passed" if not errors else "failed",
        "snapshot_id": bound_snapshot_id,
        "errors": errors,
    }, bound_snapshot_id


def validate_cross_platform_restore(
    record: Any,
    *,
    expected_snapshot_id: str = "",
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], str]:
    """Validate hbx create --from-snapshot receipt and Go-compatible canonical tree match."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return {
            "id": "cross_platform_restore",
            "title": "hbx create --from-snapshot cross-platform & cross-arch restore",
            "status": "failed",
            "errors": ["cross_platform_restore must be a JSON object"],
        }, [], [], ""

    receipt = record.get("create_receipt")
    if not isinstance(receipt, dict):
        errors.append("missing create_receipt for hbx create --from-snapshot")
    else:
        argv = receipt.get("argv")
        if not _valid_cli_argv(argv) or "create" not in argv or "--from-snapshot" not in argv:
            errors.append(f"invalid create_receipt argv: {argv!r}")
        else:
            idx = argv.index("--from-snapshot")
            arg_snap = argv[idx + 1] if idx + 1 < len(argv) else ""
            if not arg_snap:
                errors.append("--from-snapshot missing snapshot ID argument")
            elif expected_snapshot_id and arg_snap != expected_snapshot_id:
                errors.append(
                    f"--from-snapshot ID {arg_snap!r} does not match lifecycle snapshot_id {expected_snapshot_id!r}"
                )
        if not is_strict_int(receipt.get("exit_code")) or receipt["exit_code"] != 0:
            errors.append(f"create_receipt exit_code must be 0, got {receipt.get('exit_code')!r}")
        if not isinstance(receipt.get("operation_id"), str) or not receipt["operation_id"].strip():
            errors.append("create_receipt missing operation_id")
        if not isinstance(receipt.get("target_sandbox_id"), str) or not receipt["target_sandbox_id"].strip():
            errors.append("create_receipt missing target_sandbox_id")

    source_rt = record.get("source_runtime", "")
    target_rt = record.get("target_runtime", "")
    source_arch = record.get("source_arch", "")
    target_arch = record.get("target_arch", "")
    if source_rt not in VALID_RUNTIMES or target_rt not in VALID_RUNTIMES or source_rt == target_rt:
        errors.append(f"expected distinct valid runtimes, got {source_rt!r} -> {target_rt!r}")
    if source_arch not in VALID_ARCHES or target_arch not in VALID_ARCHES or source_arch == target_arch:
        errors.append(f"expected distinct valid architectures, got {source_arch!r} -> {target_arch!r}")

    source_entries = record.get("source_entries")
    restored_entries = record.get("restored_entries")
    src_digest = ""
    dst_digest = ""
    if not isinstance(source_entries, list) or not source_entries:
        errors.append("source_entries must be a non-empty list")
        source_entries = []
    if not isinstance(restored_entries, list) or not restored_entries:
        errors.append("restored_entries must be a non-empty list")
        restored_entries = []

    if source_entries:
        try:
            src_digest = canonical_tree_sha256(source_entries)
        except ValueError as exc:
            errors.append(f"source_entries invalid: {exc}")
    if restored_entries:
        try:
            dst_digest = canonical_tree_sha256(restored_entries)
        except ValueError as exc:
            errors.append(f"restored_entries invalid: {exc}")

    if src_digest and dst_digest and src_digest != dst_digest:
        errors.append(f"canonical tree digest mismatch: {src_digest} != {dst_digest}")

    reported = record.get("reported_tree_sha256")
    if reported is not None:
        if not is_valid_sha256(reported) or (dst_digest and reported != dst_digest):
            errors.append("reported_tree_sha256 does not match computed canonical digest")

    return (
        {
            "id": "cross_platform_restore",
            "title": "hbx create --from-snapshot cross-platform & cross-arch restore",
            "status": "passed" if not errors else "failed",
            "source": f"{source_rt}/{source_arch}",
            "target": f"{target_rt}/{target_arch}",
            "canonical_tree_sha256": dst_digest,
            "errors": errors,
        },
        source_entries,
        restored_entries,
        dst_digest,
    )


def validate_tamper_rejection(record: Any) -> dict[str, Any]:
    """Validate Fail-Closed rejection of tampered snapshot artifacts with before/after workspace digests."""
    errors: list[str] = []
    if not isinstance(record, dict):
        errors.append("tamper_rejection must be a JSON object")
        cases = None
    else:
        cases = record.get("cases")

    if not isinstance(cases, dict):
        errors.append("tamper_rejection.cases must be a mapping")
    else:
        for case_name in REQUIRED_TAMPER_CASES:
            outcome = cases.get(case_name)
            if not isinstance(outcome, dict):
                errors.append(f"missing tamper test case: {case_name}")
                continue
            if not is_strict_bool(outcome.get("rejected_fail_closed")) or outcome["rejected_fail_closed"] is not True:
                errors.append(f"tamper case {case_name} was not rejected Fail-Closed")
            if not is_strict_bool(outcome.get("workspace_mutated")) or outcome["workspace_mutated"] is not False:
                errors.append(f"tamper case {case_name} mutated target workspace")
            if not is_strict_int(outcome.get("exit_code")) or outcome["exit_code"] == 0:
                errors.append(f"tamper case {case_name} must record non-zero exit_code")
            if not isinstance(outcome.get("error_code"), str) or not outcome["error_code"].strip():
                errors.append(f"tamper case {case_name} missing error_code")
            before_sha = outcome.get("before_workspace_sha256")
            after_sha = outcome.get("after_workspace_sha256")
            if not is_valid_sha256(before_sha) or not is_valid_sha256(after_sha) or before_sha != after_sha:
                errors.append(f"tamper case {case_name} missing matching before/after workspace digests")
    return {
        "id": "tamper_rejection",
        "title": "Encrypted chunk & signed manifest Fail-Closed tamper rejection",
        "status": "passed" if not errors else "failed",
        "errors": errors,
    }


def validate_secrets_and_hygiene(
    record: Any,
    *,
    bound_source_entries: list[dict[str, Any]],
    bound_restored_entries: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate /run/sbx-secrets (TMPFS_MAGIC, 0711) and POSIX hygiene on the actual restored tree."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return {
            "id": "secrets_zero_leakage",
            "title": "/run/sbx-secrets zero-leakage & canonical file-tree hygiene",
            "status": "failed",
            "errors": ["secrets_and_hygiene must be a JSON object"],
        }

    root_path = record.get("root_path")
    if root_path != "/workspace":
        errors.append(f"snapshot root_path must be /workspace, got {root_path!r}")

    probe = record.get("secrets_tmpfs_probe")
    if not isinstance(probe, dict):
        errors.append("missing secrets_tmpfs_probe receipt for /run/sbx-secrets")
    else:
        if probe.get("path") != "/run/sbx-secrets":
            errors.append(f"secrets_tmpfs_probe path must be /run/sbx-secrets, got {probe.get('path')!r}")
        if str(probe.get("fs_magic", "")).lower() != TMPFS_MAGIC_HEX:
            errors.append(f"secrets_tmpfs_probe fs_magic must be {TMPFS_MAGIC_HEX}, got {probe.get('fs_magic')!r}")
        if probe.get("mode") != "0711":
            errors.append(f"secrets_tmpfs_probe mode must be '0711' (matching internal/guest/workload_linux.go), got {probe.get('mode')!r}")
        if probe.get("owner_uid") != 0 or not is_strict_int(probe.get("owner_uid")):
            errors.append("secrets_tmpfs_probe owner_uid must be 0")

    # Directly verify the actual source & restored trees from cross_platform_restore
    # (never allow a separate disconnected or empty entry list to pass).
    src_digest, src_errs = check_workspace_hygiene(
        bound_source_entries, root_path=root_path or "", require_non_empty=True
    )
    for err in src_errs:
        errors.append(f"source_tree: {err}")

    dst_digest, dst_errs = check_workspace_hygiene(
        bound_restored_entries, root_path=root_path or "", require_non_empty=True
    )
    for err in dst_errs:
        errors.append(f"restored_tree: {err}")

    if src_digest and dst_digest and src_digest != dst_digest:
        errors.append("bound source and restored tree digests diverge during hygiene check")

    return {
        "id": "secrets_zero_leakage",
        "title": "/run/sbx-secrets zero-leakage & canonical file-tree hygiene",
        "status": "passed" if not errors else "failed",
        "verified_tree_sha256": dst_digest,
        "errors": errors,
    }


def validate_hbx_four_platform_purity(
    repo_root: pathlib.Path,
    *,
    mode: str = "simulated",
    manifest_path: pathlib.Path | None = None,
    build_purity_receipt: Any = None,
    bin_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Check cmd/hbx static imports plus (in hardware mode) full 4-target transitive deps and real artifact hashes."""
    errors: list[str] = []
    hbx_dir = repo_root / "cmd" / "hbx"
    if not hbx_dir.is_dir():
        errors.append(f"cmd/hbx directory not found under {repo_root}")
    else:
        import_pattern = re.compile(rf'"{re.escape(HBX_MODULE)}/internal/([a-zA-Z0-9_-]+)(?:/[^"]*)?"')
        for go_file in sorted(hbx_dir.glob("*.go")):
            if go_file.name.endswith("_test.go"):
                continue
            text = go_file.read_text(encoding="utf-8")
            for match in import_pattern.finditer(text):
                pkg = match.group(1)
                if pkg in HBX_FORBIDDEN_INTERNAL:
                    errors.append(f"{go_file.name} imports forbidden internal/{pkg}")

    manifest_data: dict[str, Any] | None = None
    manifest_checked = False
    binaries_hashed = False
    transitive_checked = False

    if mode == "hardware" and manifest_path is None:
        errors.append("hardware mode requires --manifest pointing to bin/manifest.json")

    if manifest_path is not None:
        manifest_checked = True
        if not manifest_path.is_file():
            errors.append(f"manifest not found: {manifest_path}")
        else:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            commit = manifest_data.get("commit", "")
            if not isinstance(commit, str) or not GIT_SHA_RE.match(commit):
                errors.append(f"manifest missing valid 40-hex commit SHA: {commit!r}")
            files = manifest_data.get("files", {})
            artifact_root = bin_dir if bin_dir is not None else manifest_path.parent
            for artifact in EXPECTED_HBX_ARTIFACTS:
                meta = files.get(artifact)
                if not isinstance(meta, dict) or not is_valid_sha256(meta.get("sha256")) or not is_strict_int(meta.get("bytes")) or meta["bytes"] <= 0:
                    errors.append(f"missing or invalid 4-platform hbx manifest entry: {artifact}")
                    continue
                if mode == "hardware" or bin_dir is not None:
                    binaries_hashed = True
                    art_path = artifact_root / artifact
                    if not art_path.is_file():
                        errors.append(f"built hbx binary missing on disk: {art_path}")
                    else:
                        actual_size = art_path.stat().st_size
                        with art_path.open("rb") as f:
                            actual_sha = hashlib.file_digest(f, "sha256").hexdigest()
                        if actual_sha != meta["sha256"] or actual_size != meta["bytes"]:
                            errors.append(
                                f"hbx artifact mismatch for {artifact}: "
                                f"disk=({actual_sha[:12]},{actual_size}) != manifest=({meta['sha256'][:12]},{meta['bytes']})"
                            )

    if mode == "hardware" or build_purity_receipt is not None:
        transitive_checked = True
        if not isinstance(build_purity_receipt, dict):
            errors.append("hardware mode requires hbx_purity_receipt from 4-target go list -deps verification")
        else:
            receipt_commit = build_purity_receipt.get("commit", "")
            if not isinstance(receipt_commit, str) or not GIT_SHA_RE.match(receipt_commit):
                errors.append(f"hbx_purity_receipt missing valid 40-hex commit: {receipt_commit!r}")
            elif manifest_data is not None and receipt_commit != manifest_data.get("commit"):
                errors.append(
                    f"hbx_purity_receipt commit {receipt_commit} != manifest commit {manifest_data.get('commit')}"
                )
            targets = build_purity_receipt.get("targets")
            if not isinstance(targets, dict):
                errors.append("hbx_purity_receipt.targets must be a mapping")
            else:
                for target in EXPECTED_HBX_TARGETS:
                    trec = targets.get(target)
                    if not isinstance(trec, dict):
                        errors.append(f"hbx_purity_receipt missing target {target}")
                        continue
                    cmd = str(trec.get("command", ""))
                    if "go list" not in cmd or "-deps" not in cmd or "./cmd/hbx" not in cmd:
                        errors.append(f"target {target} receipt command must run go list -deps ./cmd/hbx")
                    if not is_strict_int(trec.get("exit_code")) or trec["exit_code"] != 0:
                        errors.append(f"target {target} dependency check exit_code != 0")
                    req = set(trec.get("required_packages_present", []))
                    missing_req = sorted(set(HBX_REQUIRED_PACKAGES) - req)
                    if missing_req:
                        errors.append(f"target {target} missing required packages: {', '.join(missing_req)}")
                    checked_forbidden = set(trec.get("forbidden_packages_checked", []))
                    missing_forb = sorted(set(HBX_FORBIDDEN_INTERNAL) - checked_forbidden)
                    if missing_forb:
                        errors.append(f"target {target} did not check all forbidden packages: {', '.join(missing_forb)}")
                    violations = trec.get("violations")
                    if not isinstance(violations, list) or len(violations) != 0:
                        errors.append(f"target {target} reported forbidden dependency violations: {violations!r}")

    return {
        "id": "hbx_four_platform_purity",
        "title": "4-platform hbx pure-client transitive dependency & artifact boundary",
        "status": "passed" if not errors else "failed",
        "manifest_checked": manifest_checked,
        "binaries_hashed": binaries_hashed,
        "transitive_deps_checked": transitive_checked,
        "expected_artifacts": list(EXPECTED_HBX_ARTIFACTS),
        "errors": errors,
    }


def build_simulated_evidence() -> dict[str, Any]:
    """Create deterministic simulated evidence with full structured receipt shapes."""
    digest_app = hashlib.sha256(b"print('hello hybridbox')\n").hexdigest()
    entries = [
        {"path": "app.py", "type": "file", "mode": 0o644, "size": 25, "mod_time_ns": 1734825600000000000, "chunk_digests": [digest_app]},
        {"path": "docs", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "docs/app.link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 1734825600000000000, "link_target": "../app.py"},
    ]
    tree_sha = canonical_tree_sha256(entries)
    snap_id = "snap-sim-001"
    return {
        "measurement_mode": "simulated",
        "is_hardware_measurement": False,
        "snapshot_cli_lifecycle": {
            "snapshot_id": snap_id,
            "executions": [
                {"command": "create", "argv": ["hbx", "snapshot", "create", "dev-mac", "--name", "sim", "--wait"], "exit_code": 0, "snapshot_id": snap_id, "operation_id": "op-sim-create"},
                {"command": "list", "argv": ["hbx", "snapshot", "list", "--json"], "exit_code": 0, "snapshot_id": snap_id},
                {"command": "get", "argv": ["hbx", "snapshot", "get", snap_id, "--json"], "exit_code": 0, "snapshot_id": snap_id},
                {"command": "delete", "argv": ["hbx", "snapshot", "delete", snap_id], "exit_code": 0, "snapshot_id": snap_id, "operation_id": "op-sim-delete"},
            ],
            "state_transitions": ["creating", "ready", "deleting", "deleted"],
            "viewer_denied_receipt": {"argv": ["hbx", "snapshot", "create", "dev-mac"], "exit_code": 1, "http_status": 403},
            "cross_project_denied_receipt": {"argv": ["hbx", "snapshot", "get", snap_id], "exit_code": 1, "http_status": 404},
        },
        "cross_platform_restore": {
            "create_receipt": {
                "argv": ["hbx", "create", "dev-linux-clone", "--node", "node-linux", "--runtime", "linux-firecracker", "--environment", "env.json", "--from-snapshot", snap_id, "--wait"],
                "exit_code": 0,
                "operation_id": "op-sim-restore",
                "target_sandbox_id": "sb-sim-linux",
            },
            "source_runtime": "mac-vz",
            "source_arch": "arm64",
            "target_runtime": "linux-firecracker",
            "target_arch": "amd64",
            "source_entries": entries,
            "restored_entries": list(entries),
            "reported_tree_sha256": tree_sha,
        },
        "tamper_rejection": {
            "cases": {
                name: {
                    "rejected_fail_closed": True,
                    "workspace_mutated": False,
                    "exit_code": 1,
                    "error_code": f"tamper_{name}",
                    "before_workspace_sha256": tree_sha,
                    "after_workspace_sha256": tree_sha,
                }
                for name in REQUIRED_TAMPER_CASES
            }
        },
        "secrets_and_hygiene": {
            "root_path": "/workspace",
            "secrets_tmpfs_probe": {
                "path": "/run/sbx-secrets",
                "fs_magic": TMPFS_MAGIC_HEX,
                "mode": "0711",
                "owner_uid": 0,
            },
        },
    }


def run_acceptance_checks(
    *,
    mode: str,
    evidence: dict[str, Any],
    repo_root: pathlib.Path = REPO_ROOT,
    manifest_path: pathlib.Path | None = None,
    bin_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    if mode not in ("simulated", "hardware"):
        raise ValueError(f"unsupported mode: {mode!r}")
    if not isinstance(evidence, dict):
        raise ValueError("evidence must be a JSON object")
    if mode == "hardware":
        if evidence.get("measurement_mode") != "hardware" or not (
            is_strict_bool(evidence.get("is_hardware_measurement"))
            and evidence["is_hardware_measurement"] is True
        ):
            raise ValueError(
                "hardware acceptance requires measurement_mode='hardware' and strict boolean is_hardware_measurement=true"
            )

    lifecycle_res, snap_id = validate_snapshot_cli_lifecycle(evidence.get("snapshot_cli_lifecycle"))
    restore_res, src_entries, dst_entries, _ = validate_cross_platform_restore(
        evidence.get("cross_platform_restore"),
        expected_snapshot_id=snap_id,
    )
    tamper_res = validate_tamper_rejection(evidence.get("tamper_rejection"))
    hygiene_res = validate_secrets_and_hygiene(
        evidence.get("secrets_and_hygiene"),
        bound_source_entries=src_entries,
        bound_restored_entries=dst_entries,
    )
    purity_res = validate_hbx_four_platform_purity(
        repo_root=repo_root,
        mode=mode,
        manifest_path=manifest_path,
        build_purity_receipt=evidence.get("hbx_purity_receipt"),
        bin_dir=bin_dir,
    )

    checks = [lifecycle_res, restore_res, tamper_res, hygiene_res, purity_res]
    overall_passed = all(c["status"] == "passed" for c in checks)

    return {
        "schema_version": 2,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurement_mode": mode,
        "is_hardware_measurement": mode == "hardware",
        "overall_passed": overall_passed,
        "checks": checks,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Hybridbox M2 Cross-Platform Snapshot Acceptance Checklist",
        "",
        f"- **Measurement Mode**: `{report['measurement_mode']}` "
        f"(`is_hardware_measurement={str(report['is_hardware_measurement']).lower()}`)",
        f"- **Generated At (UTC)**: `{report['generated_at']}`",
        f"- **Overall Result**: `{'PASS' if report['overall_passed'] else 'FAIL'}`",
        "",
    ]
    if not report["is_hardware_measurement"]:
        lines.extend([
            "> **WARNING (Simulated Verification)**: Executed in `simulated` mode to verify "
            "checklist logic and `cmd/hbx` static purity. Real KVM + Mac VZ cross-platform "
            "acceptance requires `--mode hardware --evidence <file.json> --manifest bin/manifest.json`.",
            "",
        ])
    lines.extend([
        "| Check ID | Requirement | Status | Details |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for check in report["checks"]:
        details = "ok" if not check["errors"] else "; ".join(check["errors"])
        lines.append(
            f"| `{check['id']}` | {check['title']} | `{check['status'].upper()}` | {details} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybridbox M2 cross-platform snapshot acceptance validator")
    parser.add_argument("--mode", choices=("simulated", "hardware"), default="simulated")
    parser.add_argument("--evidence", type=pathlib.Path, help="Hardware evidence JSON (required for --mode hardware)")
    parser.add_argument("--manifest", type=pathlib.Path, help="Path to bin/manifest.json (required for --mode hardware)")
    parser.add_argument("--bin-dir", type=pathlib.Path, help="Directory holding built platform binaries (defaults to manifest parent)")
    parser.add_argument("--repo-root", type=pathlib.Path, default=REPO_ROOT)
    parser.add_argument("--format", choices=("json", "markdown", "both"), default="json")
    parser.add_argument("--output-dir", type=pathlib.Path)
    args = parser.parse_args(argv)

    if args.mode == "hardware":
        if not args.evidence:
            parser.error("--evidence is required when --mode hardware is set")
        if not args.manifest:
            parser.error("--manifest is required when --mode hardware is set")
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    else:
        evidence = build_simulated_evidence()

    report = run_acceptance_checks(
        mode=args.mode,
        evidence=evidence,
        repo_root=args.repo_root,
        manifest_path=args.manifest,
        bin_dir=args.bin_dir,
    )
    json_text = json.dumps(report, indent=2) + "\n"
    md_text = render_markdown(report)

    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        if args.format in ("json", "both"):
            (args.output_dir / "m2-acceptance-report.json").write_text(json_text, encoding="utf-8")
        if args.format in ("markdown", "both"):
            (args.output_dir / "m2-acceptance-report.md").write_text(md_text, encoding="utf-8")
    else:
        if args.format == "json":
            sys.stdout.write(json_text)
        elif args.format == "markdown":
            sys.stdout.write(md_text)
        else:
            sys.stdout.write(json_text)
            sys.stdout.write("\n---\n\n")
            sys.stdout.write(md_text)

    return 0 if report["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
