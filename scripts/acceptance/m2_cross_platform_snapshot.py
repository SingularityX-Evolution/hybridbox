#!/usr/bin/env python3
"""Hybridbox M2 cross-platform Type A snapshot acceptance checklist & validator.

Validates:
  1. Bidirectional migrations (mac-vz/arm64 -> linux-firecracker/amd64 AND
     linux-firecracker/amd64 -> mac-vz/arm64), each independently binding:
     - CLI execution receipts (argv syntax, flags, exit_code, operation_id,
       stdout/stderr digests) for snapshot create/list/get/delete & RBAC
     - hbx create --from-snapshot receipt bound to node/runtime/env/snapshot_id
     - Non-empty source & restored canonical trees matching Go CanonicalTreeSHA256
     - /run/sbx-secrets (TMPFS_MAGIC, mode 0711) probe bound to target sandbox_id & boot_id
  2. Stage-bound Fail-Closed tamper rejection (ciphertext_bit_flip,
     plain_chunk_digest_mismatch, manifest_signature_invalid, chunk_aad_index_swap)
  3. 4-platform hbx transitive dependency purity recomputed directly from raw
     `go list -mod=readonly -deps ./cmd/hbx` outputs (matching scripts/build.sh)
     plus expected_commit and real on-disk binary SHA-256 verification.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_BENCH_DIR = REPO_ROOT / "scripts" / "benchmarks"
if str(_BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(_BENCH_DIR))

from canonical_snapshot import (
    REQUIRED_BIDIRECTIONAL_RESTORES,
    canonical_tree_sha256,
    check_workspace_hygiene,
    is_strict_bool,
    is_strict_int,
    is_valid_runtime_arch,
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
    ("darwin", "arm64", "darwin-arm64/hbx"),
    ("linux", "arm64", "linux-arm64/hbx"),
    ("linux", "amd64", "linux-amd64/hbx"),
    ("windows", "amd64", "windows-amd64/hbx.exe"),
)
EXPECTED_HBX_ARTIFACTS = tuple(t[2] for t in EXPECTED_HBX_TARGETS)

# Exact cryptographic stage and expected error codes for each tamper test case
# so generic infrastructure errors cannot masquerade as expected rejection.
TAMPER_CASE_CONTRACTS: dict[str, dict[str, Any]] = {
    "ciphertext_bit_flip": {
        "stage": "chunk_aead",
        "allowed_error_codes": frozenset({"chunk_aead_mismatch", "chunk_decrypt_failed", "cipher_sha256_mismatch"}),
    },
    "plain_chunk_digest_mismatch": {
        "stage": "chunk_digest",
        "allowed_error_codes": frozenset({"chunk_plain_sha256_mismatch", "chunk_digest_mismatch"}),
    },
    "manifest_signature_invalid": {
        "stage": "manifest_verify",
        "allowed_error_codes": frozenset({"manifest_signature_invalid", "invalid_manifest_signature"}),
    },
    "chunk_aad_index_swap": {
        "stage": "chunk_aead",
        "allowed_error_codes": frozenset({"chunk_aad_mismatch", "chunk_aead_mismatch", "chunk_decrypt_failed"}),
    },
}
REQUIRED_TAMPER_CASES = tuple(TAMPER_CASE_CONTRACTS.keys())

TMPFS_MAGIC_HEX = "0x01021994"
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
INTERNAL_ROOT_RE = re.compile(rf"^({re.escape(HBX_MODULE)}/internal/[^/]+)(?:/.*)?\Z")


def _valid_cli_argv(argv: Any) -> bool:
    if not isinstance(argv, list) or len(argv) < 2 or not all(isinstance(a, str) and a for a in argv):
        return False
    prog = pathlib.Path(argv[0]).name
    return prog in ("hbx", "hbx.exe", "sbx")


def _extract_flag_value(argv: list[str], flag_name: str) -> str | None:
    """Parse --flag VALUE or --flag=VALUE from a CLI argv list."""
    prefix = flag_name + "="
    for idx, token in enumerate(argv):
        if token == flag_name:
            if idx + 1 < len(argv):
                return argv[idx + 1]
            return None
        if token.startswith(prefix):
            return token[len(prefix):]
    return None


def _positional_after_subcommand(argv: list[str], subcmd: str, value_flags: set[str]) -> list[str]:
    """Return positional args appearing after subcmd, skipping known value-taking flags."""
    if subcmd not in argv:
        return []
    pos: list[str] = []
    i = argv.index(subcmd) + 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok.startswith("-"):
            if "=" not in tok and tok in value_flags:
                i += 2
            else:
                i += 1
            continue
        pos.append(tok)
        i += 1
    return pos


def recompute_hbx_dep_purity(deps_output: list[str]) -> tuple[list[str], list[str]]:
    """Recompute scripts/build.sh:62-95 hbx dependency purity directly from go list -deps output.

    Returns (missing_required_packages, forbidden_root_violations).
    """
    if not isinstance(deps_output, list) or not all(isinstance(line, str) for line in deps_output):
        return list(HBX_REQUIRED_PACKAGES), ["invalid_deps_output"]

    dep_set = {line.strip() for line in deps_output if line.strip()}
    missing_required = [pkg for pkg in HBX_REQUIRED_PACKAGES if pkg not in dep_set]

    roots: set[str] = set()
    for line in dep_set:
        m = INTERNAL_ROOT_RE.match(line)
        if m:
            roots.add(m.group(1))

    violations = [
        f"{HBX_MODULE}/internal/{pkg}"
        for pkg in HBX_FORBIDDEN_INTERNAL
        if f"{HBX_MODULE}/internal/{pkg}" in roots
    ]
    return missing_required, violations


def collect_hbx_purity_receipt(
    repo_root: pathlib.Path,
    expected_commit: str,
    go_bin: str = "scripts/go",
) -> dict[str, Any]:
    """Execute 4-target `go list -mod=readonly -deps ./cmd/hbx` and record raw outputs.

    Intended to be invoked on a build/acceptance host (never MBP) to produce a
    verifiable hbx_purity_receipt without modifying frozen scripts/build.sh.
    """
    go_exec = str((repo_root / go_bin).resolve()) if not os.path.isabs(go_bin) else go_bin
    targets: list[dict[str, Any]] = []
    for goos, goarch, artifact_rel in EXPECTED_HBX_TARGETS:
        env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0", GOFLAGS="-mod=readonly")
        argv = [go_exec, "list", "-mod=readonly", "-deps", "./cmd/hbx"]
        proc = subprocess.run(
            argv,
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        targets.append({
            "target": f"{goos}/{goarch}",
            "env": {"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"},
            "command": " ".join(["go", "list", "-mod=readonly", "-deps", "./cmd/hbx"]),
            "exit_code": proc.returncode,
            "artifact_path": artifact_rel,
            "deps_output": lines,
        })
    return {
        "commit": expected_commit,
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "targets": targets,
    }


def _validate_single_migration(migration: Any, index: int) -> tuple[dict[str, Any], tuple[str, str, str, str] | None, str]:
    """Validate one full migration direction (lifecycle, restore, canonical trees, tmpfs-0711 probe)."""
    errors: list[str] = []
    if not isinstance(migration, dict):
        return {"index": index, "status": "failed", "errors": ["migration entry must be an object"]}, None, ""

    src_rt = migration.get("source_runtime", "")
    src_arch = migration.get("source_arch", "")
    dst_rt = migration.get("target_runtime", "")
    dst_arch = migration.get("target_arch", "")
    if not is_valid_runtime_arch(src_rt, src_arch):
        errors.append(f"invalid source (runtime, arch): ({src_rt!r}, {src_arch!r})")
    if not is_valid_runtime_arch(dst_rt, dst_arch):
        errors.append(f"invalid target (runtime, arch): ({dst_rt!r}, {dst_arch!r})")
    if src_rt == dst_rt or src_arch == dst_arch:
        errors.append(f"migration must cross both runtime and arch: {src_rt}/{src_arch} -> {dst_rt}/{dst_arch}")

    src_sb = migration.get("source_sandbox_id", "")
    dst_sb = migration.get("target_sandbox_id", "")
    dst_node = migration.get("target_node_id", "")
    dst_boot = migration.get("target_boot_id", "")
    for field_name, val in (
        ("source_sandbox_id", src_sb),
        ("target_sandbox_id", dst_sb),
        ("target_node_id", dst_node),
        ("target_boot_id", dst_boot),
    ):
        if not isinstance(val, str) or not val.strip():
            errors.append(f"migration missing {field_name}")

    # 1. Lifecycle CLI receipts bound to source_sandbox_id and snapshot_id.
    lifecycle = migration.get("snapshot_cli_lifecycle")
    bound_snap_id = ""
    if not isinstance(lifecycle, dict):
        errors.append("missing snapshot_cli_lifecycle")
    else:
        snap_id = lifecycle.get("snapshot_id")
        if not isinstance(snap_id, str) or not snap_id.strip():
            errors.append("snapshot_cli_lifecycle missing snapshot_id")
        else:
            bound_snap_id = snap_id

        executions = lifecycle.get("executions")
        if not isinstance(executions, list) or not executions:
            errors.append("snapshot_cli_lifecycle missing executions receipts")
        else:
            seen_cmds: set[str] = set()
            for rec in executions:
                if not isinstance(rec, dict):
                    errors.append("execution receipt must be an object")
                    continue
                cmd = rec.get("command")
                argv = rec.get("argv")
                if cmd not in ("create", "list", "get", "delete"):
                    errors.append(f"unexpected snapshot command: {cmd!r}")
                    continue
                seen_cmds.add(cmd)
                if not _valid_cli_argv(argv) or "snapshot" not in argv or cmd not in argv:
                    errors.append(f"invalid argv for snapshot {cmd}: {argv!r}")
                else:
                    pos = _positional_after_subcommand(
                        argv, cmd, {"--name", "--parent", "--idempotency-key", "--sandbox", "--config"}
                    )
                    if cmd == "create":
                        if not pos or (src_sb and pos[0] != src_sb):
                            errors.append(f"snapshot create positional sandbox {pos!r} != {src_sb!r}")
                    elif cmd in ("get", "delete"):
                        if not pos or (bound_snap_id and pos[0] != bound_snap_id):
                            errors.append(f"snapshot {cmd} positional ID {pos!r} != {bound_snap_id!r}")
                if not is_strict_int(rec.get("exit_code")) or rec["exit_code"] != 0:
                    errors.append(f"snapshot {cmd} exit_code != 0")
                if bound_snap_id and rec.get("snapshot_id") != bound_snap_id:
                    errors.append(f"snapshot {cmd} receipt snapshot_id mismatch")
                if not is_valid_sha256(rec.get("stdout_sha256")):
                    errors.append(f"snapshot {cmd} receipt missing valid stdout_sha256")
                if cmd in ("create", "delete"):
                    if not isinstance(rec.get("operation_id"), str) or not rec["operation_id"].strip():
                        errors.append(f"snapshot {cmd} receipt missing operation_id")
                    if rec.get("operation_state") != "succeeded":
                        errors.append(f"snapshot {cmd} receipt operation_state must be 'succeeded'")
            missing_cmds = sorted({"create", "list", "get", "delete"} - seen_cmds)
            if missing_cmds:
                errors.append(f"missing snapshot CLI receipts: {', '.join(missing_cmds)}")

        transitions = lifecycle.get("state_transitions")
        if not isinstance(transitions, list) or transitions[:2] != ["creating", "ready"]:
            errors.append(f"expected creating->ready state transition, got {transitions!r}")
        elif "deleting" not in transitions and "deleted" not in transitions:
            errors.append("missing deleting/deleted terminal transition")

        viewer = lifecycle.get("viewer_denied_receipt")
        if not isinstance(viewer, dict):
            errors.append("missing viewer_denied_receipt")
        else:
            v_argv = viewer.get("argv")
            v_pos = _positional_after_subcommand(v_argv, "create", {"--name", "--parent", "--idempotency-key", "--config"}) if isinstance(v_argv, list) else []
            if (
                not _valid_cli_argv(v_argv)
                or "snapshot" not in v_argv
                or "create" not in v_argv
                or not v_pos
                or (src_sb and v_pos[0] != src_sb)
                or not is_strict_int(viewer.get("exit_code"))
                or viewer["exit_code"] == 0
                or viewer.get("http_status") != 403
                or viewer.get("error_code") != "forbidden"
                or not is_valid_sha256(viewer.get("stderr_sha256"))
            ):
                errors.append("viewer_denied_receipt invalid (must bind snapshot create <src_sb>, exit!=0, HTTP 403, forbidden, stderr_sha256)")

        cross_proj = lifecycle.get("cross_project_denied_receipt")
        if not isinstance(cross_proj, dict):
            errors.append("missing cross_project_denied_receipt")
        else:
            c_argv = cross_proj.get("argv")
            c_cmd = "get" if isinstance(c_argv, list) and "get" in c_argv else ("delete" if isinstance(c_argv, list) and "delete" in c_argv else "")
            c_pos = _positional_after_subcommand(c_argv, c_cmd, {"--config"}) if c_cmd else []
            if (
                not _valid_cli_argv(c_argv)
                or "snapshot" not in c_argv
                or not c_cmd
                or not c_pos
                or (bound_snap_id and c_pos[0] != bound_snap_id)
                or not is_strict_int(cross_proj.get("exit_code"))
                or cross_proj["exit_code"] == 0
                or cross_proj.get("http_status") not in (403, 404)
                or not is_valid_sha256(cross_proj.get("stderr_sha256"))
            ):
                errors.append("cross_project_denied_receipt invalid (must bind snapshot get/delete <snapshot_id>, exit!=0, HTTP 403/404, stderr_sha256)")

    # 2. Restore create --from-snapshot receipt (aligned with cmd/hbx/operations.go).
    restore = migration.get("restore_receipt")
    if not isinstance(restore, dict):
        errors.append("missing restore_receipt")
    else:
        r_argv = restore.get("argv")
        if not _valid_cli_argv(r_argv) or "create" not in r_argv:
            errors.append(f"invalid restore_receipt argv: {r_argv!r}")
        else:
            arg_node = _extract_flag_value(r_argv, "--node")
            arg_rt = _extract_flag_value(r_argv, "--runtime")
            arg_env = _extract_flag_value(r_argv, "--environment")
            arg_snap = _extract_flag_value(r_argv, "--from-snapshot")
            r_pos = _positional_after_subcommand(
                r_argv, "create", {"--node", "--runtime", "--environment", "--from-snapshot", "--cpu", "--memory", "--disk", "--idempotency-key", "--config"}
            )
            if not r_pos:
                errors.append("restore_receipt missing positional sandbox name")
            if not arg_node or (dst_node and arg_node != dst_node):
                errors.append(f"restore_receipt --node {arg_node!r} != {dst_node!r}")
            if not arg_rt or arg_rt != dst_rt:
                errors.append(f"restore_receipt --runtime {arg_rt!r} != {dst_rt!r}")
            if not arg_env:
                errors.append("restore_receipt missing --environment")
            if not arg_snap or (bound_snap_id and arg_snap != bound_snap_id):
                errors.append(f"restore_receipt --from-snapshot {arg_snap!r} != {bound_snap_id!r}")
        if not is_strict_int(restore.get("exit_code")) or restore["exit_code"] != 0:
            errors.append("restore_receipt exit_code != 0")
        if not isinstance(restore.get("operation_id"), str) or not restore["operation_id"].strip():
            errors.append("restore_receipt missing operation_id")
        if restore.get("operation_state") != "succeeded":
            errors.append("restore_receipt operation_state must be 'succeeded'")
        if restore.get("target_sandbox_id") != dst_sb:
            errors.append("restore_receipt target_sandbox_id mismatch")
        if restore.get("target_boot_id") != dst_boot:
            errors.append("restore_receipt target_boot_id mismatch")
        if not is_valid_sha256(restore.get("stdout_sha256")):
            errors.append("restore_receipt missing valid stdout_sha256")

    # 3. Canonical tree & workspace hygiene directly on source and restored trees.
    src_entries = migration.get("source_entries")
    dst_entries = migration.get("restored_entries")
    reported_sha = migration.get("reported_tree_sha256")
    included_mounts = migration.get("included_mounts")

    src_digest, src_errs = check_workspace_hygiene(
        src_entries, root_path="/workspace", require_non_empty=True, included_mounts=included_mounts
    )
    for err in src_errs:
        errors.append(f"source_entries: {err}")

    dst_digest, dst_errs = check_workspace_hygiene(
        dst_entries, root_path="/workspace", require_non_empty=True, included_mounts=included_mounts
    )
    for err in dst_errs:
        errors.append(f"restored_entries: {err}")

    if src_digest and dst_digest and src_digest != dst_digest:
        errors.append(f"canonical tree digest mismatch: {src_digest} != {dst_digest}")
    if not is_valid_sha256(reported_sha):
        errors.append("migration missing required valid reported_tree_sha256")
    elif dst_digest and reported_sha != dst_digest:
        errors.append(f"reported_tree_sha256 {reported_sha} != recomputed {dst_digest}")

    # 4. /run/sbx-secrets tmpfs-0711 probe bound to target_sandbox_id and target_boot_id.
    probe = migration.get("secrets_tmpfs_probe")
    if not isinstance(probe, dict):
        errors.append("migration missing secrets_tmpfs_probe")
    else:
        if probe.get("sandbox_id") != dst_sb:
            errors.append(f"secrets_tmpfs_probe sandbox_id {probe.get('sandbox_id')!r} != {dst_sb!r}")
        if probe.get("boot_id") != dst_boot:
            errors.append(f"secrets_tmpfs_probe boot_id {probe.get('boot_id')!r} != {dst_boot!r}")
        if probe.get("path") != "/run/sbx-secrets":
            errors.append("secrets_tmpfs_probe path must be /run/sbx-secrets")
        if str(probe.get("fs_magic", "")).lower() != TMPFS_MAGIC_HEX:
            errors.append(f"secrets_tmpfs_probe fs_magic must be {TMPFS_MAGIC_HEX}")
        if probe.get("mode") != "0711":
            errors.append("secrets_tmpfs_probe mode must be '0711'")
        if not is_strict_int(probe.get("owner_uid")) or probe["owner_uid"] != 0:
            errors.append("secrets_tmpfs_probe owner_uid must be 0")
        if not is_valid_sha256(probe.get("stdout_sha256")):
            errors.append("secrets_tmpfs_probe missing valid stdout_sha256")

    direction = (src_rt, src_arch, dst_rt, dst_arch) if is_valid_runtime_arch(src_rt, src_arch) and is_valid_runtime_arch(dst_rt, dst_arch) else None
    return (
        {
            "index": index,
            "direction": f"{src_rt}/{src_arch} -> {dst_rt}/{dst_arch}",
            "snapshot_id": bound_snap_id,
            "target_sandbox_id": dst_sb,
            "target_boot_id": dst_boot,
            "canonical_tree_sha256": dst_digest,
            "status": "passed" if not errors else "failed",
            "errors": errors,
        },
        direction,
        bound_snap_id,
    )


def validate_bidirectional_migrations(migrations: Any) -> tuple[dict[str, Any], set[str]]:
    """Require exact bidirectional mac-vz/arm64 <-> linux-firecracker/amd64 migrations with no duplicates."""
    errors: list[str] = []
    snap_ids: set[str] = set()
    details: list[dict[str, Any]] = []

    if not isinstance(migrations, list) or not migrations:
        return {
            "id": "bidirectional_cross_platform_migrations",
            "title": "Bidirectional mac-vz/arm64 <-> linux-firecracker/amd64 lifecycle, restore & tmpfs-0711 hygiene",
            "status": "failed",
            "migrations": [],
            "errors": ["migrations must be a non-empty list covering both required directions"],
        }, snap_ids

    directions_seen: list[tuple[str, str, str, str]] = []
    for idx, item in enumerate(migrations):
        res, direction, snap_id = _validate_single_migration(item, idx)
        details.append(res)
        if snap_id:
            snap_ids.add(snap_id)
        if direction is not None:
            if direction in directions_seen:
                errors.append(f"duplicate migration direction: {direction}")
            directions_seen.append(direction)
        if res["status"] != "passed":
            errors.extend(f"migration[{idx}]: {e}" for e in res["errors"])

    seen_set = set(directions_seen)
    missing_dirs = sorted(REQUIRED_BIDIRECTIONAL_RESTORES - seen_set)
    if missing_dirs:
        errors.append(f"missing required bidirectional migration direction(s): {missing_dirs}")

    return {
        "id": "bidirectional_cross_platform_migrations",
        "title": "Bidirectional mac-vz/arm64 <-> linux-firecracker/amd64 lifecycle, restore & tmpfs-0711 hygiene",
        "status": "passed" if not errors else "failed",
        "migrations": details,
        "errors": errors,
    }, snap_ids


def validate_tamper_rejection(record: Any, *, known_snapshot_ids: set[str] | None = None) -> dict[str, Any]:
    """Validate stage-bound Fail-Closed rejection for all 4 cryptographic tamper cases."""
    errors: list[str] = []
    if not isinstance(record, dict):
        errors.append("tamper_rejection must be a JSON object")
        cases = None
    else:
        cases = record.get("cases")

    if not isinstance(cases, dict):
        errors.append("tamper_rejection.cases must be a mapping")
    else:
        for case_name, contract in TAMPER_CASE_CONTRACTS.items():
            outcome = cases.get(case_name)
            if not isinstance(outcome, dict):
                errors.append(f"missing tamper test case: {case_name}")
                continue
            snap_id = outcome.get("snapshot_id")
            if not isinstance(snap_id, str) or not snap_id.strip():
                errors.append(f"tamper case {case_name} missing snapshot_id")
            elif known_snapshot_ids and snap_id not in known_snapshot_ids:
                errors.append(f"tamper case {case_name} snapshot_id {snap_id!r} not bound to verified migration")
            if not isinstance(outcome.get("target_sandbox_id"), str) or not outcome["target_sandbox_id"].strip():
                errors.append(f"tamper case {case_name} missing target_sandbox_id")
            argv = outcome.get("argv")
            if not _valid_cli_argv(argv) or "create" not in argv or _extract_flag_value(argv, "--from-snapshot") != snap_id:
                errors.append(f"tamper case {case_name} argv must invoke create --from-snapshot <snapshot_id>")
            if not is_strict_bool(outcome.get("rejected_fail_closed")) or outcome["rejected_fail_closed"] is not True:
                errors.append(f"tamper case {case_name} was not rejected Fail-Closed")
            if not is_strict_bool(outcome.get("workspace_mutated")) or outcome["workspace_mutated"] is not False:
                errors.append(f"tamper case {case_name} mutated target workspace")
            if not is_strict_int(outcome.get("exit_code")) or outcome["exit_code"] == 0:
                errors.append(f"tamper case {case_name} must record non-zero exit_code")
            if outcome.get("failed_stage") != contract["stage"]:
                errors.append(
                    f"tamper case {case_name} failed_stage {outcome.get('failed_stage')!r} != expected {contract['stage']!r}"
                )
            if outcome.get("error_code") not in contract["allowed_error_codes"]:
                errors.append(
                    f"tamper case {case_name} error_code {outcome.get('error_code')!r} not in expected set {sorted(contract['allowed_error_codes'])}"
                )
            if not is_valid_sha256(outcome.get("stderr_sha256")):
                errors.append(f"tamper case {case_name} missing valid stderr_sha256")
            before_sha = outcome.get("before_workspace_sha256")
            after_sha = outcome.get("after_workspace_sha256")
            if not is_valid_sha256(before_sha) or not is_valid_sha256(after_sha) or before_sha != after_sha:
                errors.append(f"tamper case {case_name} missing matching before/after workspace digests")
    return {
        "id": "tamper_rejection",
        "title": "Stage-bound encrypted chunk & signed manifest Fail-Closed tamper rejection",
        "status": "passed" if not errors else "failed",
        "errors": errors,
    }


def validate_collector_provenance(record: Any, *, mode: str) -> dict[str, Any]:
    """Verify real hardware collector provenance; clearly separate schema pass from hardware pass."""
    if mode == "simulated":
        return {
            "id": "collector_provenance",
            "title": "Hardware collector provenance & anti-simulation guard",
            "status": "passed",
            "verdict": "NOT_APPLICABLE_SIMULATED",
            "errors": [],
        }

    errors: list[str] = []
    if not isinstance(record, dict):
        errors.append("hardware mode requires collector provenance object")
    else:
        for field in ("collector_version", "collected_at", "source_host_id", "target_host_id"):
            val = record.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"collector missing {field}")
        if not is_strict_bool(record.get("simulated_fixture")) or record["simulated_fixture"] is not False:
            errors.append("collector.simulated_fixture must be strict boolean false for hardware acceptance")
        if not is_valid_sha256(record.get("transcript_sha256")):
            errors.append("collector missing valid transcript_sha256")

    return {
        "id": "collector_provenance",
        "title": "Hardware collector provenance & anti-simulation guard",
        "status": "passed" if not errors else "failed",
        "verdict": "HARDWARE_PROVENANCE_VERIFIED" if not errors else "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED",
        "errors": errors,
    }


def validate_hbx_four_platform_purity(
    repo_root: pathlib.Path,
    *,
    mode: str = "simulated",
    manifest_path: pathlib.Path | None = None,
    build_purity_receipt: Any = None,
    expected_commit: str | None = None,
    bin_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Check cmd/hbx static imports plus (in hardware mode) recomputed 4-target transitive deps & disk hashes."""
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
    transitive_recomputed = False

    if mode == "hardware":
        if manifest_path is None:
            errors.append("hardware mode requires --manifest pointing to bin/manifest.json")
        if not isinstance(expected_commit, str) or not GIT_SHA_RE.match(expected_commit):
            errors.append("hardware mode requires valid 40-hex --expected-commit")

    if manifest_path is not None:
        manifest_checked = True
        if not manifest_path.is_file():
            errors.append(f"manifest not found: {manifest_path}")
        else:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            commit = manifest_data.get("commit", "")
            if not isinstance(commit, str) or not GIT_SHA_RE.match(commit):
                errors.append(f"manifest missing valid 40-hex commit SHA: {commit!r}")
            elif expected_commit and commit != expected_commit:
                errors.append(f"manifest commit {commit} != expected_commit {expected_commit}")
            files = manifest_data.get("files", {})
            artifact_root = bin_dir if bin_dir is not None else manifest_path.parent
            for _, _, artifact in EXPECTED_HBX_ARTIFACTS_WITH_TARGETS():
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
        transitive_recomputed = True
        if not isinstance(build_purity_receipt, dict):
            errors.append("hardware mode requires hbx_purity_receipt with raw 4-target go list -deps outputs")
        else:
            receipt_commit = build_purity_receipt.get("commit", "")
            if not isinstance(receipt_commit, str) or not GIT_SHA_RE.match(receipt_commit):
                errors.append(f"hbx_purity_receipt missing valid 40-hex commit: {receipt_commit!r}")
            else:
                if expected_commit and receipt_commit != expected_commit:
                    errors.append(f"hbx_purity_receipt commit {receipt_commit} != expected_commit {expected_commit}")
                if manifest_data is not None and receipt_commit != manifest_data.get("commit"):
                    errors.append(
                        f"hbx_purity_receipt commit {receipt_commit} != manifest commit {manifest_data.get('commit')}"
                    )

            targets_raw = build_purity_receipt.get("targets")
            if not isinstance(targets_raw, list):
                errors.append("hbx_purity_receipt.targets must be a list of 4 per-target receipt objects")
            else:
                expected_map = {f"{os_name}/{arch}": (os_name, arch, art) for os_name, arch, art in EXPECTED_HBX_TARGETS}
                seen_targets: set[str] = set()
                for trec in targets_raw:
                    if not isinstance(trec, dict):
                        errors.append("each target receipt must be an object")
                        continue
                    tkey = trec.get("target")
                    if tkey not in expected_map:
                        errors.append(f"unexpected target in hbx_purity_receipt: {tkey!r}")
                        continue
                    if tkey in seen_targets:
                        errors.append(f"duplicate target receipt in hbx_purity_receipt: {tkey}")
                        continue
                    seen_targets.add(tkey)
                    exp_os, exp_arch, exp_art = expected_map[tkey]

                    env_obj = trec.get("env")
                    if (
                        not isinstance(env_obj, dict)
                        or env_obj.get("GOOS") != exp_os
                        or env_obj.get("GOARCH") != exp_arch
                        or str(env_obj.get("CGO_ENABLED")) != "0"
                    ):
                        errors.append(
                            f"target {tkey} env mismatch: expected GOOS={exp_os} GOARCH={exp_arch} CGO_ENABLED=0, got {env_obj!r}"
                        )
                    cmd = str(trec.get("command", ""))
                    if "go list" not in cmd or "-deps" not in cmd or "./cmd/hbx" not in cmd:
                        errors.append(f"target {tkey} receipt command must run go list -deps ./cmd/hbx")
                    if not is_strict_int(trec.get("exit_code")) or trec["exit_code"] != 0:
                        errors.append(f"target {tkey} dependency check exit_code != 0")
                    if trec.get("artifact_path") != exp_art:
                        errors.append(f"target {tkey} artifact_path {trec.get('artifact_path')!r} != {exp_art!r}")

                    # Recompute purity directly from raw deps_output (never trust self-reported violations).
                    deps_output = trec.get("deps_output")
                    if not isinstance(deps_output, list) or not deps_output:
                        errors.append(f"target {tkey} missing raw deps_output list from go list -deps")
                    else:
                        missing_req, violations = recompute_hbx_dep_purity(deps_output)
                        if missing_req:
                            errors.append(f"target {tkey} missing required packages in deps_output: {', '.join(missing_req)}")
                        if violations:
                            errors.append(f"target {tkey} transitive dependency violations recomputed from deps_output: {', '.join(violations)}")

                missing_targets = sorted(set(expected_map) - seen_targets)
                if missing_targets:
                    errors.append(f"hbx_purity_receipt missing target(s): {', '.join(missing_targets)}")

    return {
        "id": "hbx_four_platform_purity",
        "title": "4-platform hbx pure-client recomputed transitive dependency & artifact boundary",
        "status": "passed" if not errors else "failed",
        "manifest_checked": manifest_checked,
        "binaries_hashed": binaries_hashed,
        "transitive_deps_recomputed": transitive_recomputed,
        "expected_artifacts": list(EXPECTED_HBX_ARTIFACTS),
        "errors": errors,
    }


def EXPECTED_HBX_ARTIFACTS_WITH_TARGETS() -> tuple[tuple[str, str, str], ...]:
    return EXPECTED_HBX_TARGETS


def _make_migration_fixture(
    *,
    src_rt: str,
    src_arch: str,
    dst_rt: str,
    dst_arch: str,
    snap_id: str,
    src_sb: str,
    dst_sb: str,
    dst_node: str,
    dst_boot: str,
    entries: list[dict[str, Any]],
) -> dict[str, Any]:
    tree_sha = canonical_tree_sha256(entries)
    out_sha = hashlib.sha256(f"stdout:{snap_id}".encode("utf-8")).hexdigest()
    err_sha = hashlib.sha256(f"stderr:{snap_id}".encode("utf-8")).hexdigest()
    return {
        "source_runtime": src_rt,
        "source_arch": src_arch,
        "target_runtime": dst_rt,
        "target_arch": dst_arch,
        "source_sandbox_id": src_sb,
        "target_sandbox_id": dst_sb,
        "target_node_id": dst_node,
        "target_boot_id": dst_boot,
        "included_mounts": ["/workspace"],
        "snapshot_cli_lifecycle": {
            "snapshot_id": snap_id,
            "executions": [
                {"command": "create", "argv": ["hbx", "snapshot", "create", src_sb, "--name", "m2-check", "--wait"], "exit_code": 0, "snapshot_id": snap_id, "operation_id": f"op-create-{snap_id}", "operation_state": "succeeded", "stdout_sha256": out_sha},
                {"command": "list", "argv": ["hbx", "snapshot", "list", "--json"], "exit_code": 0, "snapshot_id": snap_id, "stdout_sha256": out_sha},
                {"command": "get", "argv": ["hbx", "snapshot", "get", snap_id, "--json"], "exit_code": 0, "snapshot_id": snap_id, "stdout_sha256": out_sha},
                {"command": "delete", "argv": ["hbx", "snapshot", "delete", snap_id], "exit_code": 0, "snapshot_id": snap_id, "operation_id": f"op-delete-{snap_id}", "operation_state": "succeeded", "stdout_sha256": out_sha},
            ],
            "state_transitions": ["creating", "ready", "deleting", "deleted"],
            "viewer_denied_receipt": {"argv": ["hbx", "snapshot", "create", src_sb], "exit_code": 1, "http_status": 403, "error_code": "forbidden", "stderr_sha256": err_sha},
            "cross_project_denied_receipt": {"argv": ["hbx", "snapshot", "get", snap_id], "exit_code": 1, "http_status": 404, "stderr_sha256": err_sha},
        },
        "restore_receipt": {
            "argv": ["hbx", "create", f"clone-{dst_sb}", "--node", dst_node, "--runtime", dst_rt, "--environment", "/etc/hybridbox/env.json", "--from-snapshot", snap_id, "--wait"],
            "exit_code": 0,
            "operation_id": f"op-restore-{snap_id}",
            "operation_state": "succeeded",
            "target_sandbox_id": dst_sb,
            "target_boot_id": dst_boot,
            "stdout_sha256": out_sha,
        },
        "source_entries": entries,
        "restored_entries": list(entries),
        "reported_tree_sha256": tree_sha,
        "secrets_tmpfs_probe": {
            "sandbox_id": dst_sb,
            "boot_id": dst_boot,
            "path": "/run/sbx-secrets",
            "fs_magic": TMPFS_MAGIC_HEX,
            "mode": "0711",
            "owner_uid": 0,
            "stdout_sha256": out_sha,
        },
    }


def build_simulated_evidence() -> dict[str, Any]:
    """Create deterministic bidirectional simulated evidence for validator testing."""
    digest_app = hashlib.sha256(b"print('hello hybridbox')\n").hexdigest()
    digest_data = hashlib.sha256(b"col1,col2\n1,2\n").hexdigest()
    entries = [
        {"path": "app.py", "type": "file", "mode": 0o644, "size": 25, "mod_time_ns": 1734825600000000000, "chunk_digests": [digest_app]},
        {"path": "data", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "data/report.csv", "type": "file", "mode": 0o644, "size": 14, "mod_time_ns": 1734825600000000000, "chunk_digests": [digest_data]},
        {"path": "docs", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "docs/app.link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 1734825600000000000, "link_target": "../app.py"},
    ]
    tree_sha = canonical_tree_sha256(entries)
    err_sha = hashlib.sha256(b"tamper-rejected").hexdigest()

    mig_mac_to_linux = _make_migration_fixture(
        src_rt="mac-vz", src_arch="arm64", dst_rt="linux-firecracker", dst_arch="amd64",
        snap_id="snap-sim-mac2linux", src_sb="sb-sim-mac-1", dst_sb="sb-sim-linux-1",
        dst_node="node-linux-01", dst_boot="boot-linux-01", entries=entries,
    )
    mig_linux_to_mac = _make_migration_fixture(
        src_rt="linux-firecracker", src_arch="amd64", dst_rt="mac-vz", dst_arch="arm64",
        snap_id="snap-sim-linux2mac", src_sb="sb-sim-linux-2", dst_sb="sb-sim-mac-2",
        dst_node="node-mac-01", dst_boot="boot-mac-01", entries=entries,
    )

    tamper_cases = {
        "ciphertext_bit_flip": {
            "snapshot_id": "snap-sim-mac2linux",
            "target_sandbox_id": "sb-tamper-1",
            "argv": ["hbx", "create", "t1", "--node", "node-linux-01", "--runtime", "linux-firecracker", "--environment", "env.json", "--from-snapshot", "snap-sim-mac2linux"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "chunk_aead",
            "error_code": "chunk_aead_mismatch",
            "stderr_sha256": err_sha,
            "before_workspace_sha256": tree_sha,
            "after_workspace_sha256": tree_sha,
        },
        "plain_chunk_digest_mismatch": {
            "snapshot_id": "snap-sim-mac2linux",
            "target_sandbox_id": "sb-tamper-2",
            "argv": ["hbx", "create", "t2", "--node", "node-linux-01", "--runtime", "linux-firecracker", "--environment", "env.json", "--from-snapshot", "snap-sim-mac2linux"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "chunk_digest",
            "error_code": "chunk_plain_sha256_mismatch",
            "stderr_sha256": err_sha,
            "before_workspace_sha256": tree_sha,
            "after_workspace_sha256": tree_sha,
        },
        "manifest_signature_invalid": {
            "snapshot_id": "snap-sim-linux2mac",
            "target_sandbox_id": "sb-tamper-3",
            "argv": ["hbx", "create", "t3", "--node", "node-mac-01", "--runtime", "mac-vz", "--environment", "env.json", "--from-snapshot", "snap-sim-linux2mac"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "manifest_verify",
            "error_code": "manifest_signature_invalid",
            "stderr_sha256": err_sha,
            "before_workspace_sha256": tree_sha,
            "after_workspace_sha256": tree_sha,
        },
        "chunk_aad_index_swap": {
            "snapshot_id": "snap-sim-linux2mac",
            "target_sandbox_id": "sb-tamper-4",
            "argv": ["hbx", "create", "t4", "--node", "node-mac-01", "--runtime", "mac-vz", "--environment", "env.json", "--from-snapshot", "snap-sim-linux2mac"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "chunk_aead",
            "error_code": "chunk_aad_mismatch",
            "stderr_sha256": err_sha,
            "before_workspace_sha256": tree_sha,
            "after_workspace_sha256": tree_sha,
        },
    }

    return {
        "measurement_mode": "simulated",
        "is_hardware_measurement": False,
        "migrations": [mig_mac_to_linux, mig_linux_to_mac],
        "tamper_rejection": {"cases": tamper_cases},
    }


def run_acceptance_checks(
    *,
    mode: str,
    evidence: dict[str, Any],
    repo_root: pathlib.Path = REPO_ROOT,
    manifest_path: pathlib.Path | None = None,
    expected_commit: str | None = None,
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

    mig_res, known_snaps = validate_bidirectional_migrations(evidence.get("migrations"))
    tamper_res = validate_tamper_rejection(evidence.get("tamper_rejection"), known_snapshot_ids=known_snaps)
    purity_res = validate_hbx_four_platform_purity(
        repo_root=repo_root,
        mode=mode,
        manifest_path=manifest_path,
        build_purity_receipt=evidence.get("hbx_purity_receipt"),
        expected_commit=expected_commit,
        bin_dir=bin_dir,
    )
    prov_res = validate_collector_provenance(evidence.get("collector"), mode=mode)

    checks = [mig_res, tamper_res, purity_res, prov_res]
    schema_checks_passed = all(c["status"] == "passed" for c in (mig_res, tamper_res, purity_res))
    overall_passed = all(c["status"] == "passed" for c in checks)

    if mode == "simulated":
        verdict = "SIMULATED_SCHEMA_CHECK_ONLY" if overall_passed else "SIMULATED_FAILED"
    elif overall_passed:
        verdict = "HARDWARE_ACCEPTANCE_PASSED"
    elif schema_checks_passed and prov_res["status"] != "passed":
        verdict = "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED"
    else:
        verdict = "HARDWARE_ACCEPTANCE_FAILED"

    return {
        "schema_version": 3,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurement_mode": mode,
        "is_hardware_measurement": mode == "hardware",
        "schema_validation_passed": schema_checks_passed,
        "hardware_acceptance_verdict": verdict,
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
        f"- **Verdict**: `{report['hardware_acceptance_verdict']}`",
        f"- **Overall Result**: `{'PASS' if report['overall_passed'] else 'FAIL'}`",
        "",
    ]
    if not report["is_hardware_measurement"]:
        lines.extend([
            "> **WARNING (Simulated Verification)**: Executed in `simulated` mode to verify "
            "checklist logic and `cmd/hbx` static purity. Real KVM + Mac VZ cross-platform "
            "acceptance requires `--mode hardware --evidence <file.json> --manifest bin/manifest.json --expected-commit <40-hex-sha>`.",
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
    parser.add_argument("--expected-commit", help="Expected 40-hex Git commit SHA (required for --mode hardware)")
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
        if not args.expected_commit:
            parser.error("--expected-commit is required when --mode hardware is set")
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    else:
        evidence = build_simulated_evidence()

    report = run_acceptance_checks(
        mode=args.mode,
        evidence=evidence,
        repo_root=args.repo_root,
        manifest_path=args.manifest,
        expected_commit=args.expected_commit,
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
