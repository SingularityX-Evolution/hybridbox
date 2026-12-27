#!/usr/bin/env python3
"""Hybridbox M2 cross-platform Type A snapshot acceptance checklist & validator.

Validates:
  1. Bidirectional migrations (mac-vz/arm64 -> linux-firecracker/amd64 AND
     linux-firecracker/amd64 -> mac-vz/arm64) with swapped hosts, each binding:
     - Strict CLI argv parsing (matching cmd/hbx/main.go, operations.go, and
       protocol.ValidID) for snapshot create/list/get/delete, get_after_delete
       (404), RBAC, and create --from-snapshot (+ --wait or paired operations --wait)
     - Frozen snapshot state enum (creating, ready, deleting, failed)
     - Globally unique operation_id across all migrations and tamper attempts
     - Non-empty source & restored canonical trees matching Go CanonicalTreeSHA256
     - /run/sbx-secrets (TMPFS_MAGIC, mode 0711) probe bound to target sandbox_id & boot_id
  2. Stage-bound Fail-Closed tamper rejection distinguishing async_operation
     (--wait or paired `hbx operations <id> --wait`) vs sync_reject
  3. Sanitized collector transcript file verification in hardware mode:
     recomputed SHA-256, non-empty event list, unique non-conflicting event
     slots, causal sequence ordering (create < restore < tree/probe < delete < 404),
     swapped host IDs, and exact matched-event accounting
  4. Client dependency graphs from `go list -deps` (hbx_client_only on Linux
     and macOS, default on Windows). Check release hashes separately on a
     real clean Git checkout (`source_kind == "git"`), bound to HEAD before and
     after collection, structured argv, and on-disk binary SHA-256 verification.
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
from typing import Any, Callable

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
    f"{HBX_MODULE}/internal/egress",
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
HBX_FORBIDDEN_EXTERNAL = ("modernc.org/sqlite", "github.com/jackc/pgx", "github.com/firecracker-microvm/firecracker-go-sdk")
EXPECTED_HBX_TARGETS = (
    ("darwin", "arm64", "darwin-arm64/hbx"),
    ("linux", "arm64", "linux-arm64/hbx"),
    ("linux", "amd64", "linux-amd64/hbx"),
    ("windows", "amd64", "windows-amd64/hbx.exe"),
)
EXPECTED_HBX_ARTIFACTS = tuple(t[2] for t in EXPECTED_HBX_TARGETS)

# Frozen protocol.Snapshot states (internal/protocol/snapshot.go:20-24).
FROZEN_SNAPSHOT_STATES = frozenset({"creating", "ready", "deleting", "failed"})

# Exact protocol.ValidID regex (internal/protocol/types.go:15-17).
VALID_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}\Z")
POS_INT_RE = re.compile(r"^[1-9][0-9]*\Z")
MAX_GO_INT32 = (1 << 31) - 1

# Exact resource bounds matching internal/protocol/types.go:127 (Sandbox.Validate)
# and safe Go int32 upper limits.
RESOURCE_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "--cpu": (1, MAX_GO_INT32),
    "--memory": (256, MAX_GO_INT32),
    "--disk": (1, MAX_GO_INT32),
}

# Mutually exclusive tamper execution/rejection modes.
TAMPER_REJECTION_MODES = frozenset({"inline_wait", "paired_wait", "sync_reject"})

# Exact cryptographic stage and expected error codes for each tamper test case.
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

# Strict CLI flag grammars matching cmd/hbx/main.go & cmd/hbx/operations.go.
# Deliberate acceptance subset: --mount and --writable are excluded because
# Type A snapshot acceptance verifies pure /workspace restores with no external
# /data/* mounts attached. --cpu, --memory, and --disk are strictly positive
# base-10 integers; --from-snapshot and --node must satisfy protocol.ValidID.
GLOBAL_FLAGS: dict[str, str] = {
    "--config": "str",
    "--json": "bool",
}
CREATE_FLAGS: dict[str, str] = {
    "--no-wait": "bool",
    "--node": "id",
    "--runtime": "str",
    "--environment": "str",
    "--from-snapshot": "id",
    "--egress": "id",
    "--egress-node": "id",
    "--egress-profile": "id",
    "--cpu": "posint",
    "--memory": "posint",
    "--disk": "posint",
    "--idempotency-key": "str",
    "--trusted-lab": "bool",
    "--wait": "bool",
}
OPERATIONS_WAIT_FLAGS: dict[str, str] = {
    "--wait": "bool",
}
SNAPSHOT_CREATE_FLAGS: dict[str, str] = {
    "--json": "bool",
    "--name": "str",
    "--parent": "id",
    "--idempotency-key": "str",
    "--wait": "bool",
}
SNAPSHOT_LIST_FLAGS: dict[str, str] = {
    "--json": "bool",
    "--sandbox": "id",
}
SNAPSHOT_GET_FLAGS: dict[str, str] = {"--json": "bool"}
SNAPSHOT_DELETE_FLAGS: dict[str, str] = {
    "--yes": "bool",
    "--json": "bool",
    "--wait": "bool",
}


def is_valid_protocol_id(value: Any) -> bool:
    return isinstance(value, str) and bool(VALID_ID_RE.match(value))


def parse_strict_cli_argv(
    argv: Any,
    *,
    command_tokens: tuple[str, ...],
    allowed_flags: dict[str, str],
    required_flags: set[str],
    expected_positionals: int,
    positional_kinds: tuple[str, ...] | None = None,
) -> tuple[list[str], dict[str, Any], list[str]]:
    """Strictly parse hbx argv matching cmd/hbx/main.go, operations.go & protocol.Sandbox.Validate."""
    errors: list[str] = []
    if not isinstance(argv, list) or len(argv) < 1 + len(command_tokens):
        return [], {}, [f"invalid CLI argv length: {argv!r}"]
    if not all(isinstance(tok, str) and tok != "" for tok in argv):
        return [], {}, [f"CLI argv contains empty or non-string token: {argv!r}"]

    prog = pathlib.Path(argv[0]).name
    if prog not in ("hbx", "hbx.exe"):
        return [], {}, [f"unexpected CLI binary {argv[0]!r}"]

    idx = 1
    global_seen: dict[str, Any] = {}
    while idx < len(argv) and argv[idx].startswith("-"):
        tok = argv[idx]
        if tok == "--":
            return [], {}, ["unexpected '--' before command"]
        name, has_eq, val = tok.partition("=")
        kind = GLOBAL_FLAGS.get(name)
        if kind is None:
            return [], {}, [f"unknown global flag {name!r} before command"]
        if name in global_seen:
            return [], {}, [f"duplicate global flag {name!r}"]
        if kind == "bool":
            if has_eq:
                if val not in ("true", "false"):
                    return [], {}, [f"invalid bool value for {name}: {val!r}"]
                global_seen[name] = val == "true"
            else:
                global_seen[name] = True
            idx += 1
        else:
            if has_eq:
                if not val:
                    return [], {}, [f"empty value for global flag {name}"]
                global_seen[name] = val
                idx += 1
            else:
                if idx + 1 >= len(argv) or not argv[idx + 1]:
                    return [], {}, [f"missing value for global flag {name}"]
                global_seen[name] = argv[idx + 1]
                idx += 2

    if tuple(argv[idx : idx + len(command_tokens)]) != command_tokens:
        return [], {}, [
            f"expected command {list(command_tokens)!r} at index {idx}, got {argv[idx:idx+len(command_tokens)]!r}"
        ]
    idx += len(command_tokens)

    flags: dict[str, Any] = dict(global_seen)
    positionals: list[str] = []
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--":
            errors.append("unexpected '--' delimiter in command argv")
            break
        if tok.startswith("-") and tok != "-":
            name, has_eq, val = tok.partition("=")
            kind = allowed_flags.get(name)
            if kind is None:
                errors.append(f"unknown flag {name!r} for {' '.join(command_tokens)}")
                idx += 1
                continue
            if name in flags:
                errors.append(f"duplicate flag {name!r} in {' '.join(command_tokens)}")
            if kind == "bool":
                if has_eq:
                    if val not in ("true", "false"):
                        errors.append(f"invalid bool value for {name}: {val!r}")
                    else:
                        flags[name] = val == "true"
                else:
                    flags[name] = True
                idx += 1
            else:
                raw_val: str | None = None
                if has_eq:
                    if not val:
                        errors.append(f"empty value for flag {name}")
                    else:
                        raw_val = val
                    idx += 1
                else:
                    if idx + 1 >= len(argv) or not argv[idx + 1] or argv[idx + 1].startswith("-"):
                        errors.append(f"missing value for flag {name}")
                        idx += 1
                    else:
                        raw_val = argv[idx + 1]
                        idx += 2
                if raw_val is not None:
                    if kind == "posint":
                        if not POS_INT_RE.match(raw_val):
                            errors.append(f"flag {name} requires positive integer, got {raw_val!r}")
                        else:
                            parsed_int = int(raw_val)
                            min_v, max_v = RESOURCE_INT_BOUNDS.get(name, (1, MAX_GO_INT32))
                            if parsed_int < min_v or parsed_int > max_v:
                                errors.append(
                                    f"flag {name} out of valid range [{min_v}, {max_v}], got {parsed_int}"
                                )
                            else:
                                flags[name] = parsed_int
                    elif kind == "id":
                        if not is_valid_protocol_id(raw_val):
                            errors.append(f"flag {name} requires valid protocol ID, got {raw_val!r}")
                        else:
                            flags[name] = raw_val
                    else:
                        flags[name] = raw_val
        else:
            positionals.append(tok)
            idx += 1

    if len(positionals) != expected_positionals:
        errors.append(
            f"{' '.join(command_tokens)} requires exactly {expected_positionals} positional argument(s), got {len(positionals)}: {positionals!r}"
        )
    elif positional_kinds is not None:
        for p_idx, (pval, pkind) in enumerate(zip(positionals, positional_kinds)):
            if pkind == "id" and not is_valid_protocol_id(pval):
                errors.append(
                    f"{' '.join(command_tokens)} positional[{p_idx}] requires valid protocol ID, got {pval!r}"
                )
    for req in sorted(required_flags):
        if req not in flags or flags[req] in ("", None, False):
            errors.append(f"{' '.join(command_tokens)} missing required flag {req}")

    return positionals, flags, errors


def client_list_args(goos: str) -> list[str]:
    tags = [] if goos == "windows" else ["-tags", "hbx_client_only"]
    return ["list", "-mod=readonly", *tags, "-deps", "./cmd/hbx"]


def recompute_hbx_dep_purity(deps_output: list[str]) -> tuple[list[str], list[str]]:
    """Recompute client dependency purity directly from go list -deps output."""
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
    for module in HBX_FORBIDDEN_EXTERNAL:
        if any(dep == module or dep.startswith(module + "/") for dep in dep_set):
            violations.append(module)
    return missing_required, violations


def _read_git_source_state(repo_root: pathlib.Path) -> tuple[str, bool]:
    """Read actual Git HEAD and dirty status strictly from a real Git checkout.

    Unverified non-Git exported directories are rejected to prevent mismatched
    external manifests from mislabeling the source tree being inspected.
    """
    if not (repo_root / ".git").exists():
        raise ValueError(
            "collect_hbx_purity_receipt requires a real Git checkout (.git not found); "
            "unverified non-Git exported directories are rejected"
        )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    ).stdout.strip()
    return head, bool(status)


def collect_hbx_purity_receipt(
    repo_root: pathlib.Path,
    expected_commit: str,
    go_bin: str = "scripts/go",
) -> dict[str, Any]:
    """Execute four client-only dependency checks bound to a clean Git checkout.

    Intended to be invoked on a dedicated build host in a real clean Git
    checkout to produce a verifiable hbx_purity_receipt without modifying
    frozen scripts/build.sh. Dirty working trees before or after collection are
    unconditionally rejected.
    """
    commit_before, dirty_before = _read_git_source_state(repo_root)
    if commit_before != expected_commit:
        raise ValueError(
            f"source HEAD before collection ({commit_before}) != expected_commit ({expected_commit})"
        )
    if dirty_before:
        raise ValueError("refusing to collect purity receipt from a dirty working tree")

    go_exec = str((repo_root / go_bin).resolve()) if not os.path.isabs(go_bin) else go_bin
    targets: list[dict[str, Any]] = []
    for goos, goarch, artifact_rel in EXPECTED_HBX_TARGETS:
        env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0", GOFLAGS="-mod=readonly")
        argv = [go_exec, *client_list_args(goos)]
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
            "argv": argv,
            "exit_code": proc.returncode,
            "artifact_path": artifact_rel,
            "deps_output": lines,
        })

    commit_after, dirty_after = _read_git_source_state(repo_root)
    if commit_after != commit_before:
        raise ValueError(
            f"source HEAD changed during collection: before={commit_before}, after={commit_after}"
        )
    if dirty_after:
        raise ValueError("working tree became dirty during purity collection")

    return {
        "source_kind": "git",
        "commit": commit_before,
        "source_commit_before": commit_before,
        "source_commit_after": commit_after,
        "working_tree_dirty": False,
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "targets": targets,
    }


def _register_operation_id(op_id: Any, label: str, seen_ops: dict[str, str], errors: list[str]) -> str:
    if not isinstance(op_id, str) or not op_id.strip():
        errors.append(f"{label} missing operation_id")
        return ""
    if op_id in seen_ops:
        errors.append(f"{label} reuses operation_id {op_id!r} already bound to {seen_ops[op_id]}")
        return op_id
    seen_ops[op_id] = label
    return op_id


def _validate_single_migration(
    migration: Any,
    index: int,
    seen_ops: dict[str, str],
) -> tuple[dict[str, Any], tuple[str, str, str, str] | None, tuple[str, str] | None, str]:
    """Validate one full migration direction (strict CLI, async wait, frozen states, trees, tmpfs-0711 probe)."""
    errors: list[str] = []
    if not isinstance(migration, dict):
        return {"index": index, "status": "failed", "errors": ["migration entry must be an object"]}, None, None, ""

    mig_id = migration.get("migration_id", "")
    if not isinstance(mig_id, str) or not mig_id.strip():
        errors.append("migration missing migration_id")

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
    src_host = migration.get("source_host_id", "")
    dst_host = migration.get("target_host_id", "")
    for field_name, val in (
        ("source_sandbox_id", src_sb),
        ("target_sandbox_id", dst_sb),
        ("target_node_id", dst_node),
        ("target_boot_id", dst_boot),
        ("source_host_id", src_host),
        ("target_host_id", dst_host),
    ):
        if not isinstance(val, str) or not val.strip():
            errors.append(f"migration missing {field_name}")
    if dst_node and not is_valid_protocol_id(dst_node):
        errors.append(f"migration target_node_id is not a valid protocol ID: {dst_node!r}")
    if src_host and dst_host and src_host == dst_host:
        errors.append("migration source_host_id and target_host_id must be distinct hosts")

    # 1. Lifecycle CLI receipts bound to source_sandbox_id and snapshot_id.
    lifecycle = migration.get("snapshot_cli_lifecycle")
    bound_snap_id = ""
    if not isinstance(lifecycle, dict):
        errors.append("missing snapshot_cli_lifecycle")
    else:
        snap_id = lifecycle.get("snapshot_id")
        if not is_valid_protocol_id(snap_id):
            errors.append(f"snapshot_cli_lifecycle snapshot_id must be a valid protocol ID: {snap_id!r}")
        else:
            bound_snap_id = snap_id

        executions = lifecycle.get("executions")
        if not isinstance(executions, list) or not executions:
            errors.append("snapshot_cli_lifecycle missing executions receipts")
        else:
            seen_cmds: set[str] = set()
            cmd_specs = {
                "create": (SNAPSHOT_CREATE_FLAGS, 1),
                "list": (SNAPSHOT_LIST_FLAGS, 0),
                "get": (SNAPSHOT_GET_FLAGS, 1),
                "delete": (SNAPSHOT_DELETE_FLAGS, 1),
            }
            for rec in executions:
                if not isinstance(rec, dict):
                    errors.append("execution receipt must be an object")
                    continue
                cmd = rec.get("command")
                if cmd not in cmd_specs:
                    errors.append(f"unexpected snapshot command: {cmd!r}")
                    continue
                if cmd in seen_cmds:
                    errors.append(f"duplicate snapshot {cmd} receipt")
                    continue
                seen_cmds.add(cmd)
                allowed_flags, exp_pos = cmd_specs[cmd]
                pos, _, parse_errs = parse_strict_cli_argv(
                    rec.get("argv"),
                    command_tokens=("snapshot", cmd),
                    allowed_flags=allowed_flags,
                    required_flags=set(),
                    expected_positionals=exp_pos,
                )
                for perr in parse_errs:
                    errors.append(f"snapshot {cmd}: {perr}")
                if not parse_errs:
                    if cmd == "create" and src_sb and pos[0] != src_sb:
                        errors.append(f"snapshot create positional {pos[0]!r} != {src_sb!r}")
                    elif cmd in ("get", "delete") and bound_snap_id and pos[0] != bound_snap_id:
                        errors.append(f"snapshot {cmd} positional {pos[0]!r} != {bound_snap_id!r}")
                if not is_strict_int(rec.get("exit_code")) or rec["exit_code"] != 0:
                    errors.append(f"snapshot {cmd} exit_code != 0")
                if bound_snap_id and rec.get("snapshot_id") != bound_snap_id:
                    errors.append(f"snapshot {cmd} receipt snapshot_id mismatch")
                if not is_valid_sha256(rec.get("stdout_sha256")):
                    errors.append(f"snapshot {cmd} receipt missing valid stdout_sha256")
                if cmd in ("create", "delete"):
                    _register_operation_id(rec.get("operation_id"), f"migration[{index}].snapshot_{cmd}", seen_ops, errors)
                    if rec.get("operation_state") != "succeeded":
                        errors.append(f"snapshot {cmd} receipt operation_state must be 'succeeded'")
            missing_cmds = sorted({"create", "list", "get", "delete"} - seen_cmds)
            if missing_cmds:
                errors.append(f"missing snapshot CLI receipts: {', '.join(missing_cmds)}")

        transitions = lifecycle.get("state_transitions")
        if not isinstance(transitions, list) or not transitions:
            errors.append("missing state_transitions")
        else:
            invalid_states = [st for st in transitions if st not in FROZEN_SNAPSHOT_STATES]
            if invalid_states:
                errors.append(
                    f"state_transitions contains non-protocol snapshot state(s) {invalid_states!r}; "
                    f"allowed={sorted(FROZEN_SNAPSHOT_STATES)}"
                )
            elif transitions != ["creating", "ready", "deleting"]:
                errors.append(f"expected frozen state sequence ['creating', 'ready', 'deleting'], got {transitions!r}")

        post_del = lifecycle.get("get_after_delete_receipt")
        if not isinstance(post_del, dict):
            errors.append("missing get_after_delete_receipt confirming 404 after delete")
        else:
            pd_pos, _, pd_errs = parse_strict_cli_argv(
                post_del.get("argv"),
                command_tokens=("snapshot", "get"),
                allowed_flags=SNAPSHOT_GET_FLAGS,
                required_flags=set(),
                expected_positionals=1,
            )
            for perr in pd_errs:
                errors.append(f"get_after_delete_receipt: {perr}")
            if not pd_errs and bound_snap_id and pd_pos[0] != bound_snap_id:
                errors.append(f"get_after_delete_receipt positional {pd_pos[0]!r} != {bound_snap_id!r}")
            if (
                not is_strict_int(post_del.get("exit_code"))
                or post_del["exit_code"] == 0
                or post_del.get("http_status") != 404
                or post_del.get("error_code") != "not_found"
                or not is_valid_sha256(post_del.get("stderr_sha256"))
            ):
                errors.append("get_after_delete_receipt must record exit!=0, HTTP 404, error_code='not_found', and stderr_sha256")

        viewer = lifecycle.get("viewer_denied_receipt")
        if not isinstance(viewer, dict):
            errors.append("missing viewer_denied_receipt")
        else:
            v_pos, _, v_errs = parse_strict_cli_argv(
                viewer.get("argv"),
                command_tokens=("snapshot", "create"),
                allowed_flags=SNAPSHOT_CREATE_FLAGS,
                required_flags=set(),
                expected_positionals=1,
            )
            for perr in v_errs:
                errors.append(f"viewer_denied_receipt: {perr}")
            if not v_errs and src_sb and v_pos[0] != src_sb:
                errors.append(f"viewer_denied_receipt positional {v_pos[0]!r} != {src_sb!r}")
            if (
                not is_strict_int(viewer.get("exit_code"))
                or viewer["exit_code"] == 0
                or viewer.get("http_status") != 403
                or viewer.get("error_code") != "forbidden"
                or not is_valid_sha256(viewer.get("stderr_sha256"))
            ):
                errors.append("viewer_denied_receipt must record exit!=0, HTTP 403, forbidden, stderr_sha256")

        cross_proj = lifecycle.get("cross_project_denied_receipt")
        if not isinstance(cross_proj, dict):
            errors.append("missing cross_project_denied_receipt")
        else:
            c_argv = cross_proj.get("argv")
            c_action = "delete" if isinstance(c_argv, list) and "delete" in c_argv else "get"
            c_pos, _, c_errs = parse_strict_cli_argv(
                c_argv,
                command_tokens=("snapshot", c_action),
                allowed_flags=SNAPSHOT_DELETE_FLAGS if c_action == "delete" else SNAPSHOT_GET_FLAGS,
                required_flags=set(),
                expected_positionals=1,
            )
            for perr in c_errs:
                errors.append(f"cross_project_denied_receipt: {perr}")
            if not c_errs and bound_snap_id and c_pos[0] != bound_snap_id:
                errors.append(f"cross_project_denied_receipt positional {c_pos[0]!r} != {bound_snap_id!r}")
            if (
                not is_strict_int(cross_proj.get("exit_code"))
                or cross_proj["exit_code"] == 0
                or cross_proj.get("http_status") not in (403, 404)
                or not isinstance(cross_proj.get("error_code"), str)
                or not cross_proj["error_code"].strip()
                or not is_valid_sha256(cross_proj.get("stderr_sha256"))
            ):
                errors.append("cross_project_denied_receipt must record exit!=0, HTTP 403/404, error_code, stderr_sha256")

    # 2. Restore create --from-snapshot receipt + mutually exclusive inline_wait vs paired_wait.
    restore = migration.get("restore_receipt")
    restore_wait = migration.get("restore_wait_receipt")
    if not isinstance(restore, dict):
        errors.append("missing restore_receipt")
    else:
        _, r_flags, r_errs = parse_strict_cli_argv(
            restore.get("argv"),
            command_tokens=("create",),
            allowed_flags=CREATE_FLAGS,
            required_flags={"--node", "--runtime", "--environment", "--from-snapshot"},
            expected_positionals=1,
            positional_kinds=("id",),
        )
        for perr in r_errs:
            errors.append(f"restore_receipt: {perr}")
        if not r_errs:
            if dst_node and r_flags["--node"] != dst_node:
                errors.append(f"restore_receipt --node {r_flags['--node']!r} != {dst_node!r}")
            if r_flags["--runtime"] != dst_rt:
                errors.append(f"restore_receipt --runtime {r_flags['--runtime']!r} != {dst_rt!r}")
            if bound_snap_id and r_flags["--from-snapshot"] != bound_snap_id:
                errors.append(f"restore_receipt --from-snapshot {r_flags['--from-snapshot']!r} != {bound_snap_id!r}")
        if not is_strict_int(restore.get("exit_code")) or restore["exit_code"] != 0:
            errors.append("restore_receipt exit_code != 0")
        op_id = _register_operation_id(restore.get("operation_id"), f"migration[{index}].restore", seen_ops, errors)
        if restore.get("operation_action") != "create":
            errors.append("restore_receipt operation_action must be 'create'")
        if restore.get("target_node_id") != dst_node:
            errors.append("restore_receipt target_node_id mismatch")
        if restore.get("target_sandbox_id") != dst_sb:
            errors.append("restore_receipt target_sandbox_id mismatch")
        if restore.get("target_boot_id") != dst_boot:
            errors.append("restore_receipt target_boot_id mismatch")
        if not is_valid_sha256(restore.get("stdout_sha256")):
            errors.append("restore_receipt missing valid stdout_sha256")

        waited_inline = bool(r_flags.get("--wait"))
        if waited_inline:
            if restore.get("operation_state") != "succeeded":
                errors.append("restore_receipt with --wait (inline_wait) must record operation_state='succeeded'")
            if restore_wait is not None:
                errors.append("restore with --wait (inline_wait) must not include extra restore_wait_receipt")
        else:
            if restore.get("operation_state") != "pending":
                errors.append(
                    f"restore_receipt without --wait (paired_wait) must record operation_state='pending', got {restore.get('operation_state')!r}"
                )
            if not is_strict_int(restore.get("http_status")) or restore["http_status"] != 202:
                errors.append(
                    f"restore_receipt without --wait (paired_wait) must record http_status=202, got {restore.get('http_status')!r}"
                )
            if not isinstance(restore_wait, dict):
                errors.append(
                    "restore_receipt without --wait must include a paired restore_wait_receipt running 'hbx operations <id> --wait'"
                )
            else:
                w_pos, _, w_errs = parse_strict_cli_argv(
                    restore_wait.get("argv"),
                    command_tokens=("operations",),
                    allowed_flags=OPERATIONS_WAIT_FLAGS,
                    required_flags={"--wait"},
                    expected_positionals=1,
                )
                for perr in w_errs:
                    errors.append(f"restore_wait_receipt: {perr}")
                if not w_errs and op_id and w_pos[0] != op_id:
                    errors.append(f"restore_wait_receipt positional {w_pos[0]!r} != {op_id!r}")
                if not is_strict_int(restore_wait.get("exit_code")) or restore_wait["exit_code"] != 0:
                    errors.append("restore_wait_receipt exit_code != 0")
                if restore_wait.get("operation_id") != op_id or restore_wait.get("operation_state") != "succeeded":
                    errors.append("restore_wait_receipt must confirm operation_id and operation_state='succeeded'")
                if not is_valid_sha256(restore_wait.get("stdout_sha256")):
                    errors.append("restore_wait_receipt missing valid stdout_sha256")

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

    direction = (
        (src_rt, src_arch, dst_rt, dst_arch)
        if is_valid_runtime_arch(src_rt, src_arch) and is_valid_runtime_arch(dst_rt, dst_arch)
        else None
    )
    host_pair = (src_host, dst_host) if src_host and dst_host else None
    return (
        {
            "index": index,
            "migration_id": mig_id,
            "direction": f"{src_rt}/{src_arch} -> {dst_rt}/{dst_arch}",
            "source_host_id": src_host,
            "target_host_id": dst_host,
            "snapshot_id": bound_snap_id,
            "target_sandbox_id": dst_sb,
            "target_boot_id": dst_boot,
            "canonical_tree_sha256": dst_digest,
            "status": "passed" if not errors else "failed",
            "errors": errors,
        },
        direction,
        host_pair,
        bound_snap_id,
    )


def validate_bidirectional_migrations(
    migrations: Any,
    seen_ops: dict[str, str],
) -> tuple[dict[str, Any], set[str]]:
    """Require exact bidirectional migrations with swapped host IDs and unique migration/operation IDs."""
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
    host_pairs: dict[tuple[str, str, str, str], tuple[str, str]] = {}
    seen_mig_ids: set[str] = set()

    for idx, item in enumerate(migrations):
        res, direction, host_pair, snap_id = _validate_single_migration(item, idx, seen_ops)
        details.append(res)
        mig_id = res.get("migration_id", "")
        if isinstance(mig_id, str) and mig_id:
            if mig_id in seen_mig_ids:
                errors.append(f"duplicate migration_id: {mig_id!r}")
            seen_mig_ids.add(mig_id)
        if snap_id:
            if snap_id in snap_ids:
                errors.append(f"duplicate snapshot_id across migrations: {snap_id!r}")
            snap_ids.add(snap_id)
        if direction is not None:
            if direction in directions_seen:
                errors.append(f"duplicate migration direction: {direction}")
            directions_seen.append(direction)
            if host_pair is not None:
                host_pairs[direction] = host_pair
        if res["status"] != "passed":
            errors.extend(f"migration[{idx}]: {e}" for e in res["errors"])

    seen_set = set(directions_seen)
    missing_dirs = sorted(REQUIRED_BIDIRECTIONAL_RESTORES - seen_set)
    if missing_dirs:
        errors.append(f"missing required bidirectional migration direction(s): {missing_dirs}")
    else:
        fwd = ("mac-vz", "arm64", "linux-firecracker", "amd64")
        rev = ("linux-firecracker", "amd64", "mac-vz", "arm64")
        p_fwd = host_pairs.get(fwd)
        p_rev = host_pairs.get(rev)
        if p_fwd and p_rev:
            if p_fwd[0] == p_fwd[1] or p_rev[0] != p_fwd[1] or p_rev[1] != p_fwd[0]:
                errors.append(
                    f"bidirectional migrations must swap hosts: forward={p_fwd}, reverse={p_rev}"
                )

    return {
        "id": "bidirectional_cross_platform_migrations",
        "title": "Bidirectional mac-vz/arm64 <-> linux-firecracker/amd64 lifecycle, restore & tmpfs-0711 hygiene",
        "status": "passed" if not errors else "failed",
        "migrations": details,
        "errors": errors,
    }, snap_ids


def validate_tamper_rejection(
    record: Any,
    *,
    seen_ops: dict[str, str],
    known_snapshot_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Validate stage-bound Fail-Closed tamper rejection with mutually exclusive inline_wait / paired_wait / sync_reject."""
    errors: list[str] = []
    if not isinstance(record, dict):
        errors.append("tamper_rejection must be a JSON object")
        cases = None
    else:
        cases = record.get("cases")

    seen_attempts: set[str] = set()
    if not isinstance(cases, dict):
        errors.append("tamper_rejection.cases must be a mapping")
    else:
        for case_name, contract in TAMPER_CASE_CONTRACTS.items():
            outcome = cases.get(case_name)
            if not isinstance(outcome, dict):
                errors.append(f"missing tamper test case: {case_name}")
                continue
            attempt_id = outcome.get("attempt_id")
            if not isinstance(attempt_id, str) or not attempt_id.strip():
                errors.append(f"tamper case {case_name} missing attempt_id")
            elif attempt_id in seen_attempts:
                errors.append(f"tamper case {case_name} reuses duplicate attempt_id {attempt_id!r}")
            else:
                seen_attempts.add(attempt_id)

            rejection_mode = outcome.get("rejection_mode")
            if rejection_mode not in TAMPER_REJECTION_MODES:
                errors.append(
                    f"tamper case {case_name} invalid rejection_mode {rejection_mode!r} "
                    f"(must be one of {sorted(TAMPER_REJECTION_MODES)})"
                )
                continue

            snap_id = outcome.get("snapshot_id")
            if not is_valid_protocol_id(snap_id):
                errors.append(f"tamper case {case_name} invalid snapshot_id {snap_id!r}")
            elif known_snapshot_ids and snap_id not in known_snapshot_ids:
                errors.append(f"tamper case {case_name} snapshot_id {snap_id!r} not bound to verified migration")

            dst_sb = outcome.get("target_sandbox_id")
            dst_node = outcome.get("target_node_id")
            dst_rt = outcome.get("target_runtime")
            if not isinstance(dst_sb, str) or not dst_sb.strip():
                errors.append(f"tamper case {case_name} missing target_sandbox_id")
            if not is_valid_protocol_id(dst_node):
                errors.append(f"tamper case {case_name} invalid target_node_id {dst_node!r}")
            if dst_rt not in ("linux-firecracker", "mac-vz"):
                errors.append(f"tamper case {case_name} invalid target_runtime {dst_rt!r}")

            _, t_flags, t_errs = parse_strict_cli_argv(
                outcome.get("argv"),
                command_tokens=("create",),
                allowed_flags=CREATE_FLAGS,
                required_flags={"--node", "--runtime", "--environment", "--from-snapshot"},
                expected_positionals=1,
                positional_kinds=("id",),
            )
            for perr in t_errs:
                errors.append(f"tamper case {case_name}: {perr}")
            if not t_errs:
                if dst_node and t_flags["--node"] != dst_node:
                    errors.append(f"tamper case {case_name} --node {t_flags['--node']!r} != {dst_node!r}")
                if dst_rt and t_flags["--runtime"] != dst_rt:
                    errors.append(f"tamper case {case_name} --runtime {t_flags['--runtime']!r} != {dst_rt!r}")
                if snap_id and t_flags["--from-snapshot"] != snap_id:
                    errors.append(f"tamper case {case_name} --from-snapshot {t_flags['--from-snapshot']!r} != {snap_id!r}")

            waited_inline = bool(t_flags.get("--wait"))
            before_sha = outcome.get("before_workspace_sha256")
            terminal_obj: dict[str, Any] = outcome

            if rejection_mode == "inline_wait":
                if not waited_inline:
                    errors.append(f"tamper case {case_name} inline_wait requires --wait in argv")
                if outcome.get("wait_receipt") is not None:
                    errors.append(f"tamper case {case_name} inline_wait must not include extra wait_receipt")
                _register_operation_id(outcome.get("operation_id"), f"tamper.{case_name}", seen_ops, errors)
                if outcome.get("operation_action") != "create":
                    errors.append(f"tamper case {case_name} operation_action must be 'create'")
                if outcome.get("operation_state") != "failed":
                    errors.append(
                        f"tamper case {case_name} inline_wait operation_state must be 'failed', got {outcome.get('operation_state')!r}"
                    )
                if not is_strict_int(outcome.get("exit_code")) or outcome["exit_code"] == 0:
                    errors.append(f"tamper case {case_name} inline_wait must record non-zero exit_code")
                if not is_valid_sha256(outcome.get("stderr_sha256")):
                    errors.append(f"tamper case {case_name} inline_wait missing valid stderr_sha256")

            elif rejection_mode == "paired_wait":
                if waited_inline:
                    errors.append(f"tamper case {case_name} paired_wait must not pass --wait on create argv")
                op_id = _register_operation_id(outcome.get("operation_id"), f"tamper.{case_name}", seen_ops, errors)
                if outcome.get("operation_action") != "create":
                    errors.append(f"tamper case {case_name} operation_action must be 'create'")
                if outcome.get("operation_state") != "pending":
                    errors.append(
                        f"tamper case {case_name} paired_wait submit must record operation_state='pending', got {outcome.get('operation_state')!r}"
                    )
                if not is_strict_int(outcome.get("exit_code")) or outcome["exit_code"] != 0:
                    errors.append(f"tamper case {case_name} paired_wait submit must exit 0 (202 queued)")
                if not is_strict_int(outcome.get("http_status")) or outcome["http_status"] != 202:
                    errors.append(
                        f"tamper case {case_name} paired_wait submit must record http_status=202, got {outcome.get('http_status')!r}"
                    )
                if not is_valid_sha256(outcome.get("stdout_sha256")):
                    errors.append(f"tamper case {case_name} paired_wait submit missing valid stdout_sha256")
                for forbidden_submit_key in ("failed_stage", "error_code", "stderr_sha256", "after_workspace_sha256"):
                    if outcome.get(forbidden_submit_key) is not None:
                        errors.append(
                            f"tamper case {case_name} paired_wait submit must not pre-populate terminal field {forbidden_submit_key!r}"
                        )
                wait_rec = outcome.get("wait_receipt")
                if not isinstance(wait_rec, dict):
                    errors.append(
                        f"tamper case {case_name} paired_wait must include a paired wait_receipt running 'hbx operations <id> --wait'"
                    )
                    terminal_obj = {}
                else:
                    terminal_obj = wait_rec
                    w_pos, _, w_errs = parse_strict_cli_argv(
                        wait_rec.get("argv"),
                        command_tokens=("operations",),
                        allowed_flags=OPERATIONS_WAIT_FLAGS,
                        required_flags={"--wait"},
                        expected_positionals=1,
                    )
                    for perr in w_errs:
                        errors.append(f"tamper case {case_name} wait_receipt: {perr}")
                    if not w_errs and op_id and w_pos[0] != op_id:
                        errors.append(f"tamper case {case_name} wait_receipt positional {w_pos[0]!r} != {op_id!r}")
                    if not is_strict_int(wait_rec.get("exit_code")) or wait_rec["exit_code"] == 0:
                        errors.append(f"tamper case {case_name} wait_receipt must exit non-zero")
                    if wait_rec.get("operation_id") != op_id or wait_rec.get("operation_state") != "failed":
                        errors.append(f"tamper case {case_name} wait_receipt must record operation_state='failed'")
                    if not is_valid_sha256(wait_rec.get("stderr_sha256")):
                        errors.append(f"tamper case {case_name} wait_receipt missing valid stderr_sha256")

            else:
                # sync_reject: synchronous control-plane rejection with no queued operation or wait receipt.
                if outcome.get("operation_id") is not None:
                    errors.append(f"tamper case {case_name} sync_reject must not invent an operation_id")
                if outcome.get("operation_state") is not None:
                    errors.append(f"tamper case {case_name} sync_reject must not include operation_state")
                if outcome.get("wait_receipt") is not None:
                    errors.append(f"tamper case {case_name} sync_reject must not include wait_receipt")
                if not is_strict_int(outcome.get("exit_code")) or outcome["exit_code"] == 0:
                    errors.append(f"tamper case {case_name} sync_reject must record non-zero exit_code")
                if outcome.get("http_status") not in (400, 403, 409, 422):
                    errors.append(f"tamper case {case_name} sync_reject invalid http_status {outcome.get('http_status')!r}")
                if not is_valid_sha256(outcome.get("stderr_sha256")):
                    errors.append(f"tamper case {case_name} sync_reject missing valid stderr_sha256")

            if not is_strict_bool(outcome.get("rejected_fail_closed")) or outcome["rejected_fail_closed"] is not True:
                errors.append(f"tamper case {case_name} was not rejected Fail-Closed")
            if not is_strict_bool(outcome.get("workspace_mutated")) or outcome["workspace_mutated"] is not False:
                errors.append(f"tamper case {case_name} mutated target workspace")
            if terminal_obj.get("failed_stage") != contract["stage"]:
                errors.append(
                    f"tamper case {case_name} failed_stage {terminal_obj.get('failed_stage')!r} != expected {contract['stage']!r}"
                )
            if terminal_obj.get("error_code") not in contract["allowed_error_codes"]:
                errors.append(
                    f"tamper case {case_name} error_code {terminal_obj.get('error_code')!r} not in expected set {sorted(contract['allowed_error_codes'])}"
                )
            after_sha = terminal_obj.get("after_workspace_sha256")
            if not is_valid_sha256(before_sha) or not is_valid_sha256(after_sha) or before_sha != after_sha:
                errors.append(f"tamper case {case_name} missing matching before/after workspace digests")
    return {
        "id": "tamper_rejection",
        "title": "Stage-bound encrypted chunk & signed manifest Fail-Closed tamper rejection",
        "status": "passed" if not errors else "failed",
        "errors": errors,
    }


def _load_transcript_events(transcript_path: pathlib.Path) -> tuple[str, list[dict[str, Any]]]:
    """Read sanitized collector transcript (JSON array or JSONL), compute SHA-256, and reject empty lists."""
    raw_bytes = transcript_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8").strip()
    if not text:
        raise ValueError("transcript file is empty")
    if text.startswith("["):
        parsed = json.loads(text)
        if not isinstance(parsed, list) or not all(isinstance(x, dict) for x in parsed):
            raise ValueError("JSON transcript must be a list of event objects")
        events = parsed
    else:
        events = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("each JSONL transcript line must be a JSON object")
            events.append(item)
    if len(events) == 0:
        raise ValueError("transcript contains zero events")
    return actual_sha, events


def _match_unique_event(
    events: list[dict[str, Any]],
    slot_pred: Callable[[dict[str, Any]], bool],
    full_pred: Callable[[dict[str, Any]], bool],
    label: str,
    matched_seqs: set[int],
    errors: list[str],
) -> int | None:
    """Locate a unique non-conflicting transcript event for a logical slot and return its seq."""
    slot_matches = [ev for ev in events if slot_pred(ev)]
    if len(slot_matches) == 0:
        errors.append(f"transcript missing required event for {label}")
        return None
    if len(slot_matches) > 1:
        errors.append(f"transcript has conflicting duplicate events ({len(slot_matches)}) for {label}")
        return None
    ev = slot_matches[0]
    if not full_pred(ev):
        errors.append(f"transcript event fields diverge from receipt for {label}")
        return None
    seq = ev["seq"]
    matched_seqs.add(seq)
    return seq


def _extract_argv_referenced_ids(
    argv: Any,
    known_snapshot_ids: set[str],
    known_operation_ids: set[str],
) -> tuple[set[str], set[str]]:
    """Inspect CLI argv tokens for any reference to known run snapshot or operation IDs."""
    found_snaps: set[str] = set()
    found_ops: set[str] = set()
    if not isinstance(argv, list):
        return found_snaps, found_ops
    str_tokens = [tok for tok in argv if isinstance(tok, str)]
    for idx, tok in enumerate(str_tokens):
        candidates = [tok]
        if "=" in tok:
            _, _, rhs = tok.partition("=")
            if rhs:
                candidates.append(rhs)
        for cand in candidates:
            if cand in known_snapshot_ids:
                found_snaps.add(cand)
            if cand in known_operation_ids:
                found_ops.add(cand)
        if tok in ("--from-snapshot", "--parent") and idx + 1 < len(str_tokens):
            nxt = str_tokens[idx + 1]
            if nxt in known_snapshot_ids:
                found_snaps.add(nxt)
        if tok == "operations" and idx + 1 < len(str_tokens):
            nxt = str_tokens[idx + 1]
            if nxt in known_operation_ids:
                found_ops.add(nxt)
    return found_snaps, found_ops


def validate_collector_transcript_and_provenance(
    evidence: dict[str, Any],
    *,
    mode: str,
    evidence_base_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Verify real hardware collector transcript file, SHA-256, host swap, causal seq order, and every event."""
    if mode == "simulated":
        return {
            "id": "collector_provenance",
            "title": "Hardware collector transcript verification & anti-simulation guard",
            "status": "passed",
            "verdict": "NOT_APPLICABLE_SIMULATED",
            "events_verified": 0,
            "errors": [],
        }

    errors: list[str] = []
    matched_seqs: set[int] = set()
    collector = evidence.get("collector")
    if not isinstance(collector, dict):
        return {
            "id": "collector_provenance",
            "title": "Hardware collector transcript verification & anti-simulation guard",
            "status": "failed",
            "verdict": "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED",
            "events_verified": 0,
            "errors": ["hardware mode requires collector object with readable transcript_path"],
        }

    for field in ("collector_version", "collected_at", "source_host_id", "target_host_id", "transcript_path"):
        val = collector.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"collector missing {field}")
    if collector.get("source_host_id") and collector.get("source_host_id") == collector.get("target_host_id"):
        errors.append("collector source_host_id and target_host_id must be distinct")
    if not is_strict_bool(collector.get("simulated_fixture")) or collector["simulated_fixture"] is not False:
        errors.append("collector.simulated_fixture must be strict boolean false for hardware acceptance")
    expected_sha = collector.get("transcript_sha256")
    if not is_valid_sha256(expected_sha):
        errors.append("collector missing valid transcript_sha256")

    t_path_raw = collector.get("transcript_path")
    events: list[dict[str, Any]] = []
    if isinstance(t_path_raw, str) and t_path_raw.strip():
        t_path = pathlib.Path(t_path_raw)
        if not t_path.is_absolute() and evidence_base_dir is not None:
            t_path = evidence_base_dir / t_path
        if not t_path.is_file():
            errors.append(f"collector transcript file not found: {t_path}")
        else:
            try:
                actual_sha, events = _load_transcript_events(t_path)
            except Exception as exc:
                errors.append(f"cannot parse collector transcript {t_path}: {exc}")
            else:
                if is_valid_sha256(expected_sha) and actual_sha != expected_sha:
                    errors.append(
                        f"collector transcript SHA-256 mismatch: disk={actual_sha} != claimed={expected_sha}"
                    )

    # Validate strictly increasing positive integer seq in file order.
    if not errors:
        if len(events) == 0:
            errors.append("collector transcript contains zero events")
        else:
            prev_seq = 0
            for idx_ev, ev in enumerate(events):
                for field, value in ev.items():
                    if field.endswith("_id") and value is not None and not isinstance(value, str):
                        errors.append(f"transcript event[{idx_ev}] {field} must be a string")
                seq = ev.get("seq")
                if not is_strict_int(seq) or seq < 1:
                    errors.append(f"transcript event[{idx_ev}] missing positive integer seq")
                elif seq <= prev_seq:
                    errors.append(
                        f"transcript file order seq violation at index {idx_ev}: seq {seq} must be strictly greater than previous seq {prev_seq}"
                    )
                else:
                    prev_seq = seq

    if not errors:
        collector_hosts = {collector["source_host_id"], collector["target_host_id"]}
        migrations = evidence.get("migrations") or []
        if len(migrations) < 2:
            errors.append("cannot verify bidirectional hardware transcript with fewer than 2 migrations")
        dir_host_pairs: dict[tuple[str, str, str, str], tuple[str, str]] = {}
        snap_lifecycle_seqs: dict[str, tuple[int | None, int | None]] = {}
        for idx, mig in enumerate(migrations):
            if not isinstance(mig, dict):
                continue
            mig_id = mig.get("migration_id", "")
            src_host = mig.get("source_host_id", "")
            dst_host = mig.get("target_host_id", "")
            if not isinstance(src_host, str) or not isinstance(dst_host, str):
                errors.append(f"migration[{idx}] host IDs must be strings")
                continue
            if {src_host, dst_host} != collector_hosts or src_host == dst_host:
                errors.append(f"migration[{idx}] hosts ({src_host}, {dst_host}) do not match distinct collector hosts")
            dir_key = (
                str(mig.get("source_runtime", "")),
                str(mig.get("source_arch", "")),
                str(mig.get("target_runtime", "")),
                str(mig.get("target_arch", "")),
            )
            dir_host_pairs[dir_key] = (src_host, dst_host)

            lc = mig.get("snapshot_cli_lifecycle") or {}
            snap_id = lc.get("snapshot_id", "")
            by_cmd = {
                r.get("command"): r
                for r in (lc.get("executions") or [])
                if isinstance(r, dict) and isinstance(r.get("command"), str)
            }
            exec_seqs: dict[str, int | None] = {}
            for cmd in ("create", "list", "get", "delete"):
                rec = by_cmd.get(cmd)
                if rec is None:
                    errors.append(f"migration[{idx}] missing snapshot_{cmd} execution receipt for transcript matching")
                    exec_seqs[cmd] = None
                    continue
                exec_seqs[cmd] = _match_unique_event(
                    events,
                    slot_pred=lambda ev, m=mig_id, c=cmd: (
                        ev.get("event_type") == "cli_execution"
                        and ev.get("migration_id") == m
                        and ev.get("kind") == f"snapshot_{c}"
                    ),
                    full_pred=lambda ev, r=rec, s=snap_id, sh=src_host, dh=dst_host, c=cmd: (
                        ev.get("snapshot_id") == s
                        and ev.get("source_host_id") == sh
                        and ev.get("target_host_id") == dh
                        and ev.get("argv") == r.get("argv")
                        and ev.get("exit_code") == r.get("exit_code")
                        and ev.get("stdout_sha256") == r.get("stdout_sha256")
                        and (
                            c not in ("create", "delete")
                            or (
                                ev.get("operation_id") == r.get("operation_id")
                                and ev.get("operation_state") == r.get("operation_state")
                            )
                        )
                    ),
                    label=f"migration[{idx}].snapshot_{cmd}",
                    matched_seqs=matched_seqs,
                    errors=errors,
                )

            post_del_seq: int | None = None
            cross_proj_seq: int | None = None
            for kind_key, receipt_key in (
                ("snapshot_get_after_delete", "get_after_delete_receipt"),
                ("snapshot_viewer_denied", "viewer_denied_receipt"),
                ("snapshot_cross_project_denied", "cross_project_denied_receipt"),
            ):
                rec = lc.get(receipt_key) or {}
                seq = _match_unique_event(
                    events,
                    slot_pred=lambda ev, m=mig_id, k=kind_key: (
                        ev.get("event_type") == "cli_execution"
                        and ev.get("migration_id") == m
                        and ev.get("kind") == k
                    ),
                    full_pred=lambda ev, r=rec, sh=src_host, dh=dst_host: (
                        ev.get("source_host_id") == sh
                        and ev.get("target_host_id") == dh
                        and ev.get("argv") == r.get("argv")
                        and ev.get("exit_code") == r.get("exit_code")
                        and ev.get("http_status") == r.get("http_status")
                        and ev.get("error_code") == r.get("error_code")
                        and ev.get("stderr_sha256") == r.get("stderr_sha256")
                    ),
                    label=f"migration[{idx}].{kind_key}",
                    matched_seqs=matched_seqs,
                    errors=errors,
                )
                if kind_key == "snapshot_get_after_delete":
                    post_del_seq = seq
                elif kind_key == "snapshot_cross_project_denied":
                    cross_proj_seq = seq

            restore = mig.get("restore_receipt") or {}
            restore_argv = restore.get("argv") if isinstance(restore.get("argv"), list) else []
            restore_inline_wait = any(
                tok == "--wait" or tok == "--wait=true" for tok in restore_argv if isinstance(tok, str)
            )
            restore_seq = _match_unique_event(
                events,
                slot_pred=lambda ev, m=mig_id: (
                    ev.get("event_type") == "cli_execution"
                    and ev.get("migration_id") == m
                    and ev.get("kind") == "restore_create"
                ),
                full_pred=lambda ev, r=restore, s=snap_id, sh=src_host, dh=dst_host, sb=mig.get("target_sandbox_id"), bt=mig.get("target_boot_id"), inl=restore_inline_wait: (
                    ev.get("snapshot_id") == s
                    and ev.get("source_host_id") == sh
                    and ev.get("target_host_id") == dh
                    and ev.get("argv") == r.get("argv")
                    and ev.get("exit_code") == r.get("exit_code")
                    and ev.get("operation_id") == r.get("operation_id")
                    and ev.get("operation_state") == r.get("operation_state")
                    and ev.get("target_sandbox_id") == sb
                    and ev.get("target_boot_id") == bt
                    and ev.get("stdout_sha256") == r.get("stdout_sha256")
                    and (inl or ev.get("http_status") == 202)
                ),
                label=f"migration[{idx}].restore_create",
                matched_seqs=matched_seqs,
                errors=errors,
            )

            restore_done_seq = restore_seq
            restore_wait = mig.get("restore_wait_receipt")
            if restore_inline_wait:
                extra_wait_evs = [
                    ev for ev in events
                    if ev.get("event_type") == "cli_execution"
                    and ev.get("migration_id") == mig_id
                    and ev.get("kind") == "restore_wait"
                ]
                if extra_wait_evs or restore_wait is not None:
                    errors.append(
                        f"migration[{idx}] inline_wait restore must not carry extra restore_wait receipt or transcript event"
                    )
            else:
                if not isinstance(restore_wait, dict):
                    errors.append(f"migration[{idx}] paired_wait restore missing restore_wait_receipt for transcript matching")
                else:
                    wait_seq = _match_unique_event(
                        events,
                        slot_pred=lambda ev, m=mig_id: (
                            ev.get("event_type") == "cli_execution"
                            and ev.get("migration_id") == m
                            and ev.get("kind") == "restore_wait"
                        ),
                        full_pred=lambda ev, r=restore_wait, sh=src_host, dh=dst_host: (
                            ev.get("source_host_id") == sh
                            and ev.get("target_host_id") == dh
                            and ev.get("argv") == r.get("argv")
                            and ev.get("exit_code") == r.get("exit_code")
                            and ev.get("operation_id") == r.get("operation_id")
                            and ev.get("operation_state") == r.get("operation_state")
                            and ev.get("stdout_sha256") == r.get("stdout_sha256")
                        ),
                        label=f"migration[{idx}].restore_wait",
                        matched_seqs=matched_seqs,
                        errors=errors,
                    )
                    if restore_seq is not None and wait_seq is not None and not (restore_seq < wait_seq):
                        errors.append(f"migration[{idx}] causal violation: restore_create ({restore_seq}) must precede restore_wait ({wait_seq})")
                    restore_done_seq = wait_seq

            probe = mig.get("secrets_tmpfs_probe") or {}
            probe_seq = _match_unique_event(
                events,
                slot_pred=lambda ev, m=mig_id: (
                    ev.get("event_type") == "tmpfs_probe" and ev.get("migration_id") == m
                ),
                full_pred=lambda ev, p=probe, sh=src_host, dh=dst_host, sb=mig.get("target_sandbox_id"), bt=mig.get("target_boot_id"): (
                    ev.get("source_host_id") == sh
                    and ev.get("target_host_id") == dh
                    and ev.get("sandbox_id") == sb
                    and ev.get("boot_id") == bt
                    and ev.get("path") == "/run/sbx-secrets"
                    and str(ev.get("fs_magic", "")).lower() == TMPFS_MAGIC_HEX
                    and ev.get("mode") == "0711"
                    and ev.get("owner_uid") == 0
                    and ev.get("stdout_sha256") == p.get("stdout_sha256")
                ),
                label=f"migration[{idx}].tmpfs_probe",
                matched_seqs=matched_seqs,
                errors=errors,
            )

            tree_seq = _match_unique_event(
                events,
                slot_pred=lambda ev, m=mig_id: (
                    ev.get("event_type") == "tree_digest" and ev.get("migration_id") == m
                ),
                full_pred=lambda ev, s=snap_id, sh=src_host, dh=dst_host, sb=mig.get("target_sandbox_id"), bt=mig.get("target_boot_id"), sha=mig.get("reported_tree_sha256"): (
                    ev.get("snapshot_id") == s
                    and ev.get("source_host_id") == sh
                    and ev.get("target_host_id") == dh
                    and ev.get("target_sandbox_id") == sb
                    and ev.get("boot_id") == bt
                    and ev.get("canonical_tree_sha256") == sha
                ),
                label=f"migration[{idx}].tree_digest",
                matched_seqs=matched_seqs,
                errors=errors,
            )

            # Enforce strict grouped causal ordering:
            # create < min(list, get, restore_create)
            # max(list, get, restore_done) < min(tree_digest, tmpfs_probe)
            # max(tree_digest, tmpfs_probe) < delete < get_after_delete
            create_seq = exec_seqs.get("create")
            list_seq = exec_seqs.get("list")
            get_seq = exec_seqs.get("get")
            delete_seq = exec_seqs.get("delete")
            if is_valid_protocol_id(snap_id):
                if snap_id in snap_lifecycle_seqs:
                    errors.append(f"transcript duplicate snapshot_id across migrations: {snap_id!r}")
                else:
                    snap_lifecycle_seqs[snap_id] = (create_seq, delete_seq)

            if create_seq is not None:
                for lbl, sq in (("snapshot_list", list_seq), ("snapshot_get", get_seq), ("restore_create", restore_seq)):
                    if sq is not None and not (create_seq < sq):
                        errors.append(f"migration[{idx}] causal violation: snapshot_create ({create_seq}) must precede {lbl} ({sq})")
                if cross_proj_seq is not None and not (create_seq < cross_proj_seq):
                    errors.append(f"migration[{idx}] causal violation: snapshot_create ({create_seq}) must precede cross_project_denied ({cross_proj_seq})")

            pre_verify_pairs = [(lbl, sq) for lbl, sq in (("snapshot_list", list_seq), ("snapshot_get", get_seq), ("restore", restore_done_seq)) if sq is not None]
            verify_pairs = [(lbl, sq) for lbl, sq in (("tree_digest", tree_seq), ("tmpfs_probe", probe_seq)) if sq is not None]
            for p_lbl, p_sq in pre_verify_pairs:
                for v_lbl, v_sq in verify_pairs:
                    if not (p_sq < v_sq):
                        errors.append(
                            f"migration[{idx}] causal violation: {p_lbl} ({p_sq}) must precede {v_lbl} ({v_sq})"
                        )
            if delete_seq is not None:
                for v_lbl, v_sq in verify_pairs:
                    if not (v_sq < delete_seq):
                        errors.append(f"migration[{idx}] causal violation: {v_lbl} ({v_sq}) must precede snapshot_delete ({delete_seq})")
                if cross_proj_seq is not None and not (cross_proj_seq < delete_seq):
                    errors.append(f"migration[{idx}] causal violation: cross_project_denied ({cross_proj_seq}) must precede snapshot_delete ({delete_seq})")
                if post_del_seq is not None and not (delete_seq < post_del_seq):
                    errors.append(f"migration[{idx}] causal violation: snapshot_delete ({delete_seq}) must precede get_after_delete ({post_del_seq})")

        fwd_key = ("mac-vz", "arm64", "linux-firecracker", "amd64")
        rev_key = ("linux-firecracker", "amd64", "mac-vz", "arm64")
        if fwd_key in dir_host_pairs and rev_key in dir_host_pairs:
            p_fwd, p_rev = dir_host_pairs[fwd_key], dir_host_pairs[rev_key]
            if p_rev[0] != p_fwd[1] or p_rev[1] != p_fwd[0]:
                errors.append(f"transcript bidirectional host swap failed: forward={p_fwd}, reverse={p_rev}")

        tamper_cases = (evidence.get("tamper_rejection") or {}).get("cases") or {}
        for case_name in REQUIRED_TAMPER_CASES:
            outcome = tamper_cases.get(case_name)
            if not isinstance(outcome, dict):
                errors.append(f"transcript verification missing tamper case {case_name}")
                continue
            att_id = outcome.get("attempt_id", "")
            rmode = outcome.get("rejection_mode")
            t_snap_id = outcome.get("snapshot_id", "")

            if rmode == "inline_wait":
                t_seq = _match_unique_event(
                    events,
                    slot_pred=lambda ev, a=att_id: (
                        ev.get("event_type") == "tamper_attempt" and ev.get("attempt_id") == a
                    ),
                    full_pred=lambda ev, c=case_name, o=outcome: (
                        ev.get("case") == c
                        and ev.get("rejection_mode") == "inline_wait"
                        and ev.get("operation_id") == o.get("operation_id")
                        and ev.get("operation_state") == "failed"
                        and ev.get("snapshot_id") == o.get("snapshot_id")
                        and ev.get("target_sandbox_id") == o.get("target_sandbox_id")
                        and ev.get("argv") == o.get("argv")
                        and ev.get("exit_code") == o.get("exit_code")
                        and ev.get("failed_stage") == o.get("failed_stage")
                        and ev.get("error_code") == o.get("error_code")
                        and ev.get("stderr_sha256") == o.get("stderr_sha256")
                        and ev.get("before_workspace_sha256") == o.get("before_workspace_sha256")
                        and ev.get("after_workspace_sha256") == o.get("after_workspace_sha256")
                    ),
                    label=f"tamper.{case_name}",
                    matched_seqs=matched_seqs,
                    errors=errors,
                )
                extra_tw = [ev for ev in events if ev.get("event_type") == "tamper_wait" and ev.get("attempt_id") == att_id]
                if extra_tw or outcome.get("wait_receipt") is not None:
                    errors.append(f"tamper.{case_name} inline_wait must not have tamper_wait event or wait_receipt")
                t_done_seq = t_seq

            elif rmode == "paired_wait":
                t_seq = _match_unique_event(
                    events,
                    slot_pred=lambda ev, a=att_id: (
                        ev.get("event_type") == "tamper_attempt" and ev.get("attempt_id") == a
                    ),
                    full_pred=lambda ev, c=case_name, o=outcome: (
                        ev.get("case") == c
                        and ev.get("rejection_mode") == "paired_wait"
                        and ev.get("operation_id") == o.get("operation_id")
                        and ev.get("operation_state") == "pending"
                        and ev.get("http_status") == 202
                        and ev.get("snapshot_id") == o.get("snapshot_id")
                        and ev.get("target_sandbox_id") == o.get("target_sandbox_id")
                        and ev.get("argv") == o.get("argv")
                        and ev.get("exit_code") == 0
                        and ev.get("stdout_sha256") == o.get("stdout_sha256")
                        and ev.get("before_workspace_sha256") == o.get("before_workspace_sha256")
                        and ev.get("failed_stage") is None
                        and ev.get("error_code") is None
                        and ev.get("stderr_sha256") is None
                        and ev.get("after_workspace_sha256") is None
                    ),
                    label=f"tamper.{case_name}",
                    matched_seqs=matched_seqs,
                    errors=errors,
                )
                wait_rec = outcome.get("wait_receipt")
                tw_seq: int | None = None
                if not isinstance(wait_rec, dict):
                    errors.append(f"tamper.{case_name} paired_wait missing wait_receipt for transcript matching")
                else:
                    tw_seq = _match_unique_event(
                        events,
                        slot_pred=lambda ev, a=att_id: (
                            ev.get("event_type") == "tamper_wait" and ev.get("attempt_id") == a
                        ),
                        full_pred=lambda ev, c=case_name, w=wait_rec: (
                            ev.get("case") == c
                            and ev.get("argv") == w.get("argv")
                            and ev.get("exit_code") == w.get("exit_code")
                            and ev.get("operation_id") == w.get("operation_id")
                            and ev.get("operation_state") == "failed"
                            and ev.get("failed_stage") == w.get("failed_stage")
                            and ev.get("error_code") == w.get("error_code")
                            and ev.get("stderr_sha256") == w.get("stderr_sha256")
                            and ev.get("after_workspace_sha256") == w.get("after_workspace_sha256")
                        ),
                        label=f"tamper.{case_name}.wait",
                        matched_seqs=matched_seqs,
                        errors=errors,
                    )
                    if t_seq is not None and tw_seq is not None and not (t_seq < tw_seq):
                        errors.append(f"tamper.{case_name} causal violation: submit ({t_seq}) must precede wait ({tw_seq})")
                t_done_seq = tw_seq

            elif rmode == "sync_reject":
                t_seq = _match_unique_event(
                    events,
                    slot_pred=lambda ev, a=att_id: (
                        ev.get("event_type") == "tamper_attempt" and ev.get("attempt_id") == a
                    ),
                    full_pred=lambda ev, c=case_name, o=outcome: (
                        ev.get("case") == c
                        and ev.get("rejection_mode") == "sync_reject"
                        and ev.get("operation_id") is None
                        and ev.get("operation_state") is None
                        and ev.get("snapshot_id") == o.get("snapshot_id")
                        and ev.get("target_sandbox_id") == o.get("target_sandbox_id")
                        and ev.get("argv") == o.get("argv")
                        and ev.get("exit_code") == o.get("exit_code")
                        and ev.get("http_status") == o.get("http_status")
                        and ev.get("failed_stage") == o.get("failed_stage")
                        and ev.get("error_code") == o.get("error_code")
                        and ev.get("stderr_sha256") == o.get("stderr_sha256")
                        and ev.get("before_workspace_sha256") == o.get("before_workspace_sha256")
                        and ev.get("after_workspace_sha256") == o.get("after_workspace_sha256")
                    ),
                    label=f"tamper.{case_name}",
                    matched_seqs=matched_seqs,
                    errors=errors,
                )
                extra_tw = [ev for ev in events if ev.get("event_type") == "tamper_wait" and ev.get("attempt_id") == att_id]
                if extra_tw or outcome.get("wait_receipt") is not None:
                    errors.append(f"tamper.{case_name} sync_reject must not have tamper_wait event or wait_receipt")
                t_done_seq = t_seq
            else:
                errors.append(f"tamper.{case_name} invalid rejection_mode {rmode!r} for transcript matching")
                t_seq = None
                t_done_seq = None

            # Every tamper attempt referencing snapshot S must execute strictly after create(S) and complete before delete(S).
            if is_valid_protocol_id(t_snap_id) and t_snap_id in snap_lifecycle_seqs:
                s_create, s_delete = snap_lifecycle_seqs[t_snap_id]
                if s_create is not None and t_seq is not None and not (s_create < t_seq):
                    errors.append(
                        f"tamper.{case_name} causal violation: snapshot_create ({s_create}) must precede tamper submit ({t_seq}) for {t_snap_id}"
                    )
                if s_delete is not None and t_done_seq is not None and not (t_done_seq < s_delete):
                    errors.append(
                        f"tamper.{case_name} causal violation: tamper completion ({t_done_seq}) must precede snapshot_delete ({s_delete}) for {t_snap_id}"
                    )

        # Reverse sweep: reject any unmatched transcript event referencing this run's
        # snapshot, operation, migration, or attempt identifiers (neutral unrelated
        # collector logs that reference none of these identifiers are permitted).
        run_snapshot_ids: set[str] = set()
        run_operation_ids: set[str] = set()
        run_migration_ids: set[str] = set()
        run_attempt_ids: set[str] = set()
        for mig in migrations:
            if not isinstance(mig, dict):
                continue
            if isinstance(mig.get("migration_id"), str) and mig["migration_id"]:
                run_migration_ids.add(mig["migration_id"])
            lc = mig.get("snapshot_cli_lifecycle") or {}
            if isinstance(lc.get("snapshot_id"), str) and lc["snapshot_id"]:
                run_snapshot_ids.add(lc["snapshot_id"])
            for rec in lc.get("executions") or []:
                if isinstance(rec, dict) and isinstance(rec.get("operation_id"), str) and rec["operation_id"]:
                    run_operation_ids.add(rec["operation_id"])
            for rkey in ("restore_receipt", "restore_wait_receipt"):
                rec = mig.get(rkey)
                if isinstance(rec, dict) and isinstance(rec.get("operation_id"), str) and rec["operation_id"]:
                    run_operation_ids.add(rec["operation_id"])
        for outcome in tamper_cases.values():
            if not isinstance(outcome, dict):
                continue
            if isinstance(outcome.get("attempt_id"), str) and outcome["attempt_id"]:
                run_attempt_ids.add(outcome["attempt_id"])
            if isinstance(outcome.get("snapshot_id"), str) and outcome["snapshot_id"]:
                run_snapshot_ids.add(outcome["snapshot_id"])
            if isinstance(outcome.get("operation_id"), str) and outcome["operation_id"]:
                run_operation_ids.add(outcome["operation_id"])
            wrec = outcome.get("wait_receipt")
            if isinstance(wrec, dict) and isinstance(wrec.get("operation_id"), str) and wrec["operation_id"]:
                run_operation_ids.add(wrec["operation_id"])

        for ev in events:
            seq = ev.get("seq")
            if seq in matched_seqs:
                continue
            refs: list[str] = []
            if ev.get("snapshot_id") in run_snapshot_ids:
                refs.append(f"snapshot_id={ev['snapshot_id']!r}")
            if ev.get("operation_id") in run_operation_ids:
                refs.append(f"operation_id={ev['operation_id']!r}")
            if ev.get("migration_id") in run_migration_ids:
                refs.append(f"migration_id={ev['migration_id']!r}")
            if ev.get("attempt_id") in run_attempt_ids:
                refs.append(f"attempt_id={ev['attempt_id']!r}")
            argv_snaps, argv_ops = _extract_argv_referenced_ids(
                ev.get("argv"), run_snapshot_ids, run_operation_ids
            )
            for s in sorted(argv_snaps):
                refs.append(f"argv.snapshot_id={s!r}")
            for o in sorted(argv_ops):
                refs.append(f"argv.operation_id={o!r}")
            if refs:
                errors.append(
                    f"unmatched transcript event seq={seq} (event_type={ev.get('event_type')!r}, "
                    f"kind={ev.get('kind')!r}) references run identifier(s): {', '.join(refs)}"
                )

    return {
        "id": "collector_provenance",
        "title": "Hardware collector transcript verification & anti-simulation guard",
        "status": "passed" if not errors else "failed",
        "verdict": "HARDWARE_PROVENANCE_VERIFIED" if not errors else "SCHEMA_ONLY_NOT_HARDWARE_VERIFIED",
        "events_verified": len(matched_seqs),
        "errors": errors,
    }


def _is_host_only_go_file(text: str) -> bool:
    """True when the //go:build constraint before `package` is a pure conjunction requiring !windows and !hbx_client_only."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("package "):
            break
        if not stripped.startswith("//go:build "):
            continue
        expr = stripped[len("//go:build "):]
        if "||" in expr:
            return False
        terms = {term.strip().strip("()").strip() for term in expr.split("&&")}
        return {"!windows", "!hbx_client_only"} <= terms
    return False


def validate_hbx_four_platform_purity(
    repo_root: pathlib.Path,
    *,
    mode: str = "simulated",
    manifest_path: pathlib.Path | None = None,
    build_purity_receipt: Any = None,
    expected_commit: str | None = None,
    bin_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Check cmd/hbx static imports plus (in hardware mode) recomputed 4-target transitive deps, clean Git HEAD & disk hashes."""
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
            if _is_host_only_go_file(text):
                continue
            for module in HBX_FORBIDDEN_EXTERNAL:
                if f'"{module}"' in text or f'"{module}/' in text:
                    errors.append(f"{go_file.name} imports forbidden {module}")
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
            if mode == "hardware":
                dirty_flag = manifest_data.get("working_tree_dirty")
                if not is_strict_bool(dirty_flag) or dirty_flag is not False:
                    errors.append(f"manifest working_tree_dirty must be false for hardware acceptance, got {dirty_flag!r}")
            files = manifest_data.get("files", {})
            artifact_root = bin_dir if bin_dir is not None else manifest_path.parent
            for _, _, artifact in EXPECTED_HBX_TARGETS:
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
            if build_purity_receipt.get("source_kind") != "git":
                errors.append(
                    f"hbx_purity_receipt source_kind must be 'git', got {build_purity_receipt.get('source_kind')!r}"
                )
            receipt_commit = build_purity_receipt.get("commit", "")
            before_commit = build_purity_receipt.get("source_commit_before", "")
            after_commit = build_purity_receipt.get("source_commit_after", "")
            receipt_dirty = build_purity_receipt.get("working_tree_dirty")

            for label, val in (
                ("commit", receipt_commit),
                ("source_commit_before", before_commit),
                ("source_commit_after", after_commit),
            ):
                if not isinstance(val, str) or not GIT_SHA_RE.match(val):
                    errors.append(f"hbx_purity_receipt missing valid 40-hex {label}: {val!r}")
            if before_commit and after_commit and before_commit != after_commit:
                errors.append(f"source HEAD changed during purity collection: before={before_commit} != after={after_commit}")
            if before_commit and receipt_commit and before_commit != receipt_commit:
                errors.append(f"hbx_purity_receipt commit {receipt_commit} != source_commit_before {before_commit}")
            if expected_commit and before_commit and before_commit != expected_commit:
                errors.append(f"hbx_purity_receipt source_commit_before {before_commit} != expected_commit {expected_commit}")
            if manifest_data is not None and before_commit and before_commit != manifest_data.get("commit"):
                errors.append(f"hbx_purity_receipt source_commit_before {before_commit} != manifest commit {manifest_data.get('commit')}")
            if not is_strict_bool(receipt_dirty) or receipt_dirty is not False:
                errors.append(f"hbx_purity_receipt working_tree_dirty must be false, got {receipt_dirty!r}")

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
                    argv = trec.get("argv")
                    if (
                        not isinstance(argv, list)
                        or len(argv) < 5
                        or not all(isinstance(a, str) and a for a in argv)
                        or pathlib.Path(argv[0]).name != "go"
                        or argv[1:] != client_list_args(exp_os)
                    ):
                        errors.append(
                            f"target {tkey} argv must run go {client_list_args(exp_os)!r}, got {argv!r}"
                        )
                    if not is_strict_int(trec.get("exit_code")) or trec["exit_code"] != 0:
                        errors.append(f"target {tkey} dependency check exit_code != 0")
                    if trec.get("artifact_path") != exp_art:
                        errors.append(f"target {tkey} artifact_path {trec.get('artifact_path')!r} != {exp_art!r}")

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
        "title": "Four client dependency graphs and release artifact checksums",
        "status": "passed" if not errors else "failed",
        "manifest_checked": manifest_checked,
        "binaries_hashed": binaries_hashed,
        "transitive_deps_recomputed": transitive_recomputed,
        "expected_artifacts": list(EXPECTED_HBX_ARTIFACTS),
        "errors": errors,
    }


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_migration_fixture(
    *,
    mig_id: str,
    src_rt: str,
    src_arch: str,
    dst_rt: str,
    dst_arch: str,
    src_host: str,
    dst_host: str,
    snap_id: str,
    src_sb: str,
    dst_sb: str,
    dst_node: str,
    dst_boot: str,
    entries: list[dict[str, Any]],
) -> dict[str, Any]:
    tree_sha = canonical_tree_sha256(entries)
    return {
        "migration_id": mig_id,
        "source_runtime": src_rt,
        "source_arch": src_arch,
        "target_runtime": dst_rt,
        "target_arch": dst_arch,
        "source_host_id": src_host,
        "target_host_id": dst_host,
        "source_sandbox_id": src_sb,
        "target_sandbox_id": dst_sb,
        "target_node_id": dst_node,
        "target_boot_id": dst_boot,
        "included_mounts": ["/workspace"],
        "snapshot_cli_lifecycle": {
            "snapshot_id": snap_id,
            "executions": [
                {"command": "create", "argv": ["hbx", "snapshot", "create", src_sb, "--name", "m2-check", "--wait"], "exit_code": 0, "snapshot_id": snap_id, "operation_id": f"op-create-{snap_id}", "operation_state": "succeeded", "stdout_sha256": _digest(f"out:create:{snap_id}")},
                {"command": "list", "argv": ["hbx", "--json", "snapshot", "list"], "exit_code": 0, "snapshot_id": snap_id, "stdout_sha256": _digest(f"out:list:{snap_id}")},
                {"command": "get", "argv": ["hbx", "--json", "snapshot", "get", snap_id], "exit_code": 0, "snapshot_id": snap_id, "stdout_sha256": _digest(f"out:get:{snap_id}")},
                {"command": "delete", "argv": ["hbx", "snapshot", "delete", snap_id, "--yes"], "exit_code": 0, "snapshot_id": snap_id, "operation_id": f"op-delete-{snap_id}", "operation_state": "succeeded", "stdout_sha256": _digest(f"out:delete:{snap_id}")},
            ],
            "state_transitions": ["creating", "ready", "deleting"],
            "get_after_delete_receipt": {"argv": ["hbx", "snapshot", "get", snap_id], "exit_code": 1, "http_status": 404, "error_code": "not_found", "stderr_sha256": _digest(f"err:after-del:{snap_id}")},
            "viewer_denied_receipt": {"argv": ["hbx", "snapshot", "create", src_sb], "exit_code": 1, "http_status": 403, "error_code": "forbidden", "stderr_sha256": _digest(f"err:viewer:{snap_id}")},
            "cross_project_denied_receipt": {"argv": ["hbx", "snapshot", "get", snap_id], "exit_code": 1, "http_status": 404, "error_code": "not_found", "stderr_sha256": _digest(f"err:xproj:{snap_id}")},
        },
        "restore_receipt": {
            "argv": ["hbx", "create", f"clone-{dst_sb}", "--node", dst_node, "--runtime", dst_rt, "--environment", "/etc/hybridbox/env.json", "--egress", "offline", "--from-snapshot", snap_id, "--cpu", "2", "--memory", "2048", "--disk", "4", "--wait"],
            "exit_code": 0,
            "operation_id": f"op-restore-{snap_id}",
            "operation_action": "create",
            "operation_state": "succeeded",
            "target_node_id": dst_node,
            "target_sandbox_id": dst_sb,
            "target_boot_id": dst_boot,
            "stdout_sha256": _digest(f"out:restore:{snap_id}"),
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
            "stdout_sha256": _digest(f"out:probe:{dst_sb}:{dst_boot}"),
        },
    }


def _emit_tamper_transcript_events(
    emit: Callable[[dict[str, Any]], None],
    case_name: str,
    outcome: dict[str, Any],
) -> None:
    rmode = outcome.get("rejection_mode")
    if rmode == "inline_wait":
        emit({
            "event_type": "tamper_attempt",
            "case": case_name,
            "rejection_mode": "inline_wait",
            "attempt_id": outcome["attempt_id"],
            "operation_id": outcome.get("operation_id"),
            "operation_state": outcome.get("operation_state"),
            "snapshot_id": outcome["snapshot_id"],
            "target_sandbox_id": outcome["target_sandbox_id"],
            "argv": outcome["argv"],
            "exit_code": outcome["exit_code"],
            "failed_stage": outcome["failed_stage"],
            "error_code": outcome["error_code"],
            "stderr_sha256": outcome.get("stderr_sha256"),
            "before_workspace_sha256": outcome["before_workspace_sha256"],
            "after_workspace_sha256": outcome["after_workspace_sha256"],
        })
    elif rmode == "paired_wait":
        emit({
            "event_type": "tamper_attempt",
            "case": case_name,
            "rejection_mode": "paired_wait",
            "attempt_id": outcome["attempt_id"],
            "operation_id": outcome.get("operation_id"),
            "operation_state": outcome.get("operation_state"),
            "http_status": outcome.get("http_status"),
            "snapshot_id": outcome["snapshot_id"],
            "target_sandbox_id": outcome["target_sandbox_id"],
            "argv": outcome["argv"],
            "exit_code": outcome["exit_code"],
            "stdout_sha256": outcome.get("stdout_sha256"),
            "before_workspace_sha256": outcome["before_workspace_sha256"],
        })
        if isinstance(outcome.get("wait_receipt"), dict):
            w = outcome["wait_receipt"]
            emit({
                "event_type": "tamper_wait",
                "case": case_name,
                "attempt_id": outcome["attempt_id"],
                "argv": w["argv"],
                "exit_code": w["exit_code"],
                "operation_id": w["operation_id"],
                "operation_state": w["operation_state"],
                "failed_stage": w["failed_stage"],
                "error_code": w["error_code"],
                "stderr_sha256": w["stderr_sha256"],
                "after_workspace_sha256": w["after_workspace_sha256"],
            })
    elif rmode == "sync_reject":
        emit({
            "event_type": "tamper_attempt",
            "case": case_name,
            "rejection_mode": "sync_reject",
            "attempt_id": outcome["attempt_id"],
            "snapshot_id": outcome["snapshot_id"],
            "target_sandbox_id": outcome["target_sandbox_id"],
            "argv": outcome["argv"],
            "exit_code": outcome["exit_code"],
            "http_status": outcome.get("http_status"),
            "failed_stage": outcome["failed_stage"],
            "error_code": outcome["error_code"],
            "stderr_sha256": outcome.get("stderr_sha256"),
            "before_workspace_sha256": outcome["before_workspace_sha256"],
            "after_workspace_sha256": outcome["after_workspace_sha256"],
        })


def build_transcript_events_from_evidence(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    """Test-fixture helper: synthesize causally ordered transcript events from evidence.

    Intended strictly for unit-test fixtures; real hardware acceptance runs must
    supply the actual sanitized transcript captured by the collector during execution.
    For each snapshot S, events are emitted in strict lifecycle order:
      create -> list/get/denials -> restore (+ restore_wait) -> tree_digest & tmpfs_probe
      -> tamper attempts referencing S (+ tamper_wait) -> snapshot_delete -> get_after_delete 404.
    """
    events: list[dict[str, Any]] = []
    seq = 0

    def emit(obj: dict[str, Any]) -> None:
        nonlocal seq
        seq += 1
        events.append({"seq": seq, **obj})

    tamper_cases = evidence.get("tamper_rejection", {}).get("cases", {})
    emitted_tampers: set[str] = set()

    for mig in evidence.get("migrations", []):
        mig_id = mig["migration_id"]
        sh = mig["source_host_id"]
        dh = mig["target_host_id"]
        lc = mig["snapshot_cli_lifecycle"]
        snap_id = lc["snapshot_id"]
        by_cmd = {r["command"]: r for r in lc["executions"]}

        # 1. Create, list, get, RBAC denials.
        for cmd in ("create", "list", "get"):
            rec = by_cmd[cmd]
            ev: dict[str, Any] = {
                "event_type": "cli_execution",
                "migration_id": mig_id,
                "source_host_id": sh,
                "target_host_id": dh,
                "kind": f"snapshot_{cmd}",
                "snapshot_id": snap_id,
                "argv": rec["argv"],
                "exit_code": rec["exit_code"],
                "stdout_sha256": rec["stdout_sha256"],
            }
            if "operation_id" in rec:
                ev["operation_id"] = rec["operation_id"]
                ev["operation_state"] = rec["operation_state"]
            emit(ev)

        for kind_key, rkey in (
            ("snapshot_viewer_denied", "viewer_denied_receipt"),
            ("snapshot_cross_project_denied", "cross_project_denied_receipt"),
        ):
            rec = lc[rkey]
            emit({
                "event_type": "cli_execution",
                "migration_id": mig_id,
                "source_host_id": sh,
                "target_host_id": dh,
                "kind": kind_key,
                "argv": rec["argv"],
                "exit_code": rec["exit_code"],
                "http_status": rec["http_status"],
                "error_code": rec["error_code"],
                "stderr_sha256": rec["stderr_sha256"],
            })

        # 2. Restore (+ paired wait when present), then tree verification & tmpfs probe.
        restore = mig["restore_receipt"]
        restore_ev: dict[str, Any] = {
            "event_type": "cli_execution",
            "migration_id": mig_id,
            "source_host_id": sh,
            "target_host_id": dh,
            "kind": "restore_create",
            "snapshot_id": snap_id,
            "argv": restore["argv"],
            "exit_code": restore["exit_code"],
            "operation_id": restore["operation_id"],
            "operation_state": restore["operation_state"],
            "target_sandbox_id": mig["target_sandbox_id"],
            "target_boot_id": mig["target_boot_id"],
            "stdout_sha256": restore["stdout_sha256"],
        }
        if "http_status" in restore:
            restore_ev["http_status"] = restore["http_status"]
        emit(restore_ev)

        if isinstance(mig.get("restore_wait_receipt"), dict):
            w = mig["restore_wait_receipt"]
            emit({
                "event_type": "cli_execution",
                "migration_id": mig_id,
                "source_host_id": sh,
                "target_host_id": dh,
                "kind": "restore_wait",
                "argv": w["argv"],
                "exit_code": w["exit_code"],
                "operation_id": w["operation_id"],
                "operation_state": w["operation_state"],
                "stdout_sha256": w["stdout_sha256"],
            })

        emit({
            "event_type": "tree_digest",
            "migration_id": mig_id,
            "source_host_id": sh,
            "target_host_id": dh,
            "snapshot_id": snap_id,
            "target_sandbox_id": mig["target_sandbox_id"],
            "boot_id": mig["target_boot_id"],
            "canonical_tree_sha256": mig["reported_tree_sha256"],
        })
        probe = mig["secrets_tmpfs_probe"]
        emit({
            "event_type": "tmpfs_probe",
            "migration_id": mig_id,
            "source_host_id": sh,
            "target_host_id": dh,
            "sandbox_id": probe["sandbox_id"],
            "boot_id": probe["boot_id"],
            "path": probe["path"],
            "fs_magic": probe["fs_magic"],
            "mode": probe["mode"],
            "owner_uid": probe["owner_uid"],
            "stdout_sha256": probe["stdout_sha256"],
        })

        # 3. All tamper attempts referencing this ready snapshot BEFORE snapshot_delete.
        for case_name, outcome in tamper_cases.items():
            if case_name in emitted_tampers:
                continue
            if outcome.get("snapshot_id") == snap_id:
                _emit_tamper_transcript_events(emit, case_name, outcome)
                emitted_tampers.add(case_name)

        # 4. Cleanup: snapshot_delete followed by get_after_delete 404.
        del_rec = by_cmd["delete"]
        emit({
            "event_type": "cli_execution",
            "migration_id": mig_id,
            "source_host_id": sh,
            "target_host_id": dh,
            "kind": "snapshot_delete",
            "snapshot_id": snap_id,
            "argv": del_rec["argv"],
            "exit_code": del_rec["exit_code"],
            "operation_id": del_rec["operation_id"],
            "operation_state": del_rec["operation_state"],
            "stdout_sha256": del_rec["stdout_sha256"],
        })
        pd = lc["get_after_delete_receipt"]
        emit({
            "event_type": "cli_execution",
            "migration_id": mig_id,
            "source_host_id": sh,
            "target_host_id": dh,
            "kind": "snapshot_get_after_delete",
            "argv": pd["argv"],
            "exit_code": pd["exit_code"],
            "http_status": pd["http_status"],
            "error_code": pd["error_code"],
            "stderr_sha256": pd["stderr_sha256"],
        })

    # Emit any leftover tamper cases not attached to a migration snapshot (for negative-test fixtures).
    for case_name, outcome in tamper_cases.items():
        if case_name not in emitted_tampers:
            _emit_tamper_transcript_events(emit, case_name, outcome)
    return events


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

    mig_mac_to_linux = _make_migration_fixture(
        mig_id="mig-mac-to-linux",
        src_rt="mac-vz", src_arch="arm64", dst_rt="linux-firecracker", dst_arch="amd64",
        src_host="host-mac-arm64-01", dst_host="host-kvm-amd64-01",
        snap_id="snap-sim-mac2linux", src_sb="sb-sim-mac-1", dst_sb="sb-sim-linux-1",
        dst_node="node-linux-01", dst_boot="boot-linux-01", entries=entries,
    )
    mig_linux_to_mac = _make_migration_fixture(
        mig_id="mig-linux-to-mac",
        src_rt="linux-firecracker", src_arch="amd64", dst_rt="mac-vz", dst_arch="arm64",
        src_host="host-kvm-amd64-01", dst_host="host-mac-arm64-01",
        snap_id="snap-sim-linux2mac", src_sb="sb-sim-linux-2", dst_sb="sb-sim-mac-2",
        dst_node="node-mac-01", dst_boot="boot-mac-01", entries=entries,
    )

    tamper_cases = {
        "ciphertext_bit_flip": {
            "attempt_id": "att-tamper-1",
            "rejection_mode": "inline_wait",
            "operation_id": "op-tamper-1",
            "operation_action": "create",
            "operation_state": "failed",
            "snapshot_id": "snap-sim-mac2linux",
            "target_sandbox_id": "sb-tamper-1",
            "target_node_id": "node-linux-01",
            "target_runtime": "linux-firecracker",
            "argv": ["hbx", "create", "t1", "--node", "node-linux-01", "--runtime", "linux-firecracker", "--environment", "/etc/hybridbox/env.json", "--egress", "offline", "--from-snapshot", "snap-sim-mac2linux", "--wait"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "chunk_aead",
            "error_code": "chunk_aead_mismatch",
            "stderr_sha256": _digest("err:tamper:1"),
            "before_workspace_sha256": tree_sha,
            "after_workspace_sha256": tree_sha,
        },
        "plain_chunk_digest_mismatch": {
            "attempt_id": "att-tamper-2",
            "rejection_mode": "inline_wait",
            "operation_id": "op-tamper-2",
            "operation_action": "create",
            "operation_state": "failed",
            "snapshot_id": "snap-sim-mac2linux",
            "target_sandbox_id": "sb-tamper-2",
            "target_node_id": "node-linux-01",
            "target_runtime": "linux-firecracker",
            "argv": ["hbx", "create", "t2", "--node", "node-linux-01", "--runtime", "linux-firecracker", "--environment", "/etc/hybridbox/env.json", "--egress", "offline", "--from-snapshot", "snap-sim-mac2linux", "--wait"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "chunk_digest",
            "error_code": "chunk_plain_sha256_mismatch",
            "stderr_sha256": _digest("err:tamper:2"),
            "before_workspace_sha256": tree_sha,
            "after_workspace_sha256": tree_sha,
        },
        "manifest_signature_invalid": {
            "attempt_id": "att-tamper-3",
            "rejection_mode": "paired_wait",
            "operation_id": "op-tamper-3",
            "operation_action": "create",
            "operation_state": "pending",
            "http_status": 202,
            "snapshot_id": "snap-sim-linux2mac",
            "target_sandbox_id": "sb-tamper-3",
            "target_node_id": "node-mac-01",
            "target_runtime": "mac-vz",
            "argv": ["hbx", "create", "t3", "--no-wait", "--node", "node-mac-01", "--runtime", "mac-vz", "--environment", "/etc/hybridbox/env.json", "--egress", "offline", "--from-snapshot", "snap-sim-linux2mac"],
            "exit_code": 0,
            "stdout_sha256": _digest("out:tamper:3:submit"),
            "before_workspace_sha256": tree_sha,
            "wait_receipt": {
                "argv": ["hbx", "operations", "op-tamper-3", "--wait"],
                "exit_code": 1,
                "operation_id": "op-tamper-3",
                "operation_state": "failed",
                "failed_stage": "manifest_verify",
                "error_code": "manifest_signature_invalid",
                "stderr_sha256": _digest("err:tamper:3:wait"),
                "after_workspace_sha256": tree_sha,
            },
            "rejected_fail_closed": True,
            "workspace_mutated": False,
        },
        "chunk_aad_index_swap": {
            "attempt_id": "att-tamper-4",
            "rejection_mode": "inline_wait",
            "operation_id": "op-tamper-4",
            "operation_action": "create",
            "operation_state": "failed",
            "snapshot_id": "snap-sim-linux2mac",
            "target_sandbox_id": "sb-tamper-4",
            "target_node_id": "node-mac-01",
            "target_runtime": "mac-vz",
            "argv": ["hbx", "create", "t4", "--node", "node-mac-01", "--runtime", "mac-vz", "--environment", "/etc/hybridbox/env.json", "--egress", "offline", "--from-snapshot", "snap-sim-linux2mac", "--wait"],
            "rejected_fail_closed": True,
            "workspace_mutated": False,
            "exit_code": 1,
            "failed_stage": "chunk_aead",
            "error_code": "chunk_aad_mismatch",
            "stderr_sha256": _digest("err:tamper:4"),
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
    evidence_base_dir: pathlib.Path | None = None,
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

    seen_ops: dict[str, str] = {}
    mig_res, known_snaps = validate_bidirectional_migrations(evidence.get("migrations"), seen_ops)
    tamper_res = validate_tamper_rejection(
        evidence.get("tamper_rejection"),
        seen_ops=seen_ops,
        known_snapshot_ids=known_snaps,
    )
    purity_res = validate_hbx_four_platform_purity(
        repo_root=repo_root,
        mode=mode,
        manifest_path=manifest_path,
        build_purity_receipt=evidence.get("hbx_purity_receipt"),
        expected_commit=expected_commit,
        bin_dir=bin_dir,
    )
    prov_res = validate_collector_transcript_and_provenance(
        evidence, mode=mode, evidence_base_dir=evidence_base_dir
    )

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
        "schema_version": 5,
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
            "checklist logic and `cmd/hbx` static direct-import hygiene (not 4-target transitive "
            "dependency collection). Real KVM + Mac VZ cross-platform acceptance requires "
            '`--mode hardware --evidence "$EVIDENCE" --manifest bin/manifest.json --expected-commit "$EXPECTED_COMMIT"`.',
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

    evidence_base_dir: pathlib.Path | None = None
    if args.mode == "hardware":
        if not args.evidence:
            parser.error("--evidence is required when --mode hardware is set")
        if not args.manifest:
            parser.error("--manifest is required when --mode hardware is set")
        if not args.expected_commit:
            parser.error("--expected-commit is required when --mode hardware is set")
        evidence_base_dir = args.evidence.resolve().parent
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
        evidence_base_dir=evidence_base_dir,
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
