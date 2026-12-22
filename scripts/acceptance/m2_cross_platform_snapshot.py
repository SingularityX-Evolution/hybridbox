#!/usr/bin/env python3
"""Hybridbox M2 cross-platform Type A snapshot acceptance checklist & validator.

Validates:
  1. hbx snapshot create/list/get/delete lifecycle & authorization evidence
  2. hbx create --from-snapshot cross-platform / cross-arch restore integrity
  3. Fail-Closed tamper rejection (ciphertext, chunk digest, manifest, signature)
  4. /run/sbx-secrets (TMPFS_MAGIC) zero-leakage & POSIX tree hygiene
  5. 4-platform hbx dependency purity (darwin/linux/windows, zero internal/guest)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import posixpath
import re
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
HBX_MODULE = "github.com/SingularityX-Evolution/hybridbox"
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
EXPECTED_HBX_ARTIFACTS = (
    "darwin-arm64/hbx",
    "linux-arm64/hbx",
    "linux-amd64/hbx",
    "windows-amd64/hbx.exe",
)
FORBIDDEN_SNAPSHOT_PREFIXES = (
    "/run/sbx-secrets",
    "run/sbx-secrets",
    "/run/sbx-mounts",
    "run/sbx-mounts",
    "/etc/hybridbox",
    "etc/hybridbox",
    "/data/",
    "data/",
)
ALLOWED_ENTRY_TYPES = ("file", "dir", "symlink")
REQUIRED_TAMPER_CASES = (
    "ciphertext_bit_flip",
    "plain_chunk_digest_mismatch",
    "manifest_signature_invalid",
    "chunk_aad_index_swap",
)


def _is_valid_sha256(digest: str) -> bool:
    if len(digest) != 64 or digest != digest.lower():
        return False
    try:
        bytes.fromhex(digest)
    except ValueError:
        return False
    return True


def canonical_manifest_digest(entries: list[dict[str, Any]]) -> str:
    ordered = sorted(entries, key=lambda item: str(item["path"]).encode("utf-8"))
    raw = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_snapshot_cli_lifecycle(record: dict[str, Any]) -> dict[str, Any]:
    """Validate hbx snapshot create/list/get/delete lifecycle evidence."""
    errors: list[str] = []
    commands = set(record.get("commands_verified", []))
    required_cmds = {"create", "list", "get", "delete"}
    missing = sorted(required_cmds - commands)
    if missing:
        errors.append(f"missing verified CLI commands: {', '.join(missing)}")

    transitions = list(record.get("state_transitions", []))
    if transitions[:2] != ["creating", "ready"]:
        errors.append(f"expected creating->ready transition, got {transitions!r}")
    if "deleting" not in transitions and "deleted" not in transitions:
        errors.append("missing delete terminal transition")

    if not record.get("viewer_create_denied_403", False):
        errors.append("viewer role create denial (403) not verified")
    if not record.get("cross_project_isolated", False):
        errors.append("cross-project snapshot isolation not verified")

    return {
        "id": "snapshot_cli_lifecycle",
        "title": "hbx snapshot create/list/get/delete lifecycle & RBAC",
        "status": "passed" if not errors else "failed",
        "errors": errors,
    }


def validate_cross_platform_restore(record: dict[str, Any]) -> dict[str, Any]:
    """Validate hbx create --from-snapshot across platforms and architectures."""
    errors: list[str] = []
    if not record.get("from_snapshot_flag_used", False):
        errors.append("hbx create --from-snapshot invocation not recorded")
    source_rt = record.get("source_runtime", "")
    target_rt = record.get("target_runtime", "")
    source_arch = record.get("source_arch", "")
    target_arch = record.get("target_arch", "")
    if not source_rt or not target_rt or source_rt == target_rt:
        errors.append(f"expected distinct cross-platform runtimes, got {source_rt!r} -> {target_rt!r}")
    if source_arch not in ("amd64", "arm64") or target_arch not in ("amd64", "arm64"):
        errors.append(f"invalid architectures: {source_arch!r} -> {target_arch!r}")

    source_entries = list(record.get("source_entries", []))
    restored_entries = list(record.get("restored_entries", []))
    if not source_entries or not restored_entries:
        errors.append("source_entries and restored_entries must be non-empty")
    else:
        src_digest = canonical_manifest_digest(source_entries)
        dst_digest = canonical_manifest_digest(restored_entries)
        if src_digest != dst_digest:
            errors.append(f"canonical tree digest mismatch: {src_digest} != {dst_digest}")

    return {
        "id": "cross_platform_restore",
        "title": "hbx create --from-snapshot cross-platform & cross-arch restore",
        "status": "passed" if not errors else "failed",
        "source": f"{source_rt}/{source_arch}",
        "target": f"{target_rt}/{target_arch}",
        "errors": errors,
    }


def validate_tamper_rejection(record: dict[str, Any]) -> dict[str, Any]:
    """Validate Fail-Closed rejection of tampered snapshot artifacts."""
    errors: list[str] = []
    cases = record.get("cases", {})
    if not isinstance(cases, dict):
        errors.append("tamper cases must be a mapping")
    else:
        for case_name in REQUIRED_TAMPER_CASES:
            outcome = cases.get(case_name)
            if not isinstance(outcome, dict):
                errors.append(f"missing tamper test case: {case_name}")
                continue
            if outcome.get("rejected_fail_closed") is not True:
                errors.append(f"tamper case {case_name} was not rejected Fail-Closed")
            if outcome.get("workspace_mutated") is not False:
                errors.append(f"tamper case {case_name} mutated target workspace")
    return {
        "id": "tamper_rejection",
        "title": "Encrypted chunk & signed manifest Fail-Closed tamper rejection",
        "status": "passed" if not errors else "failed",
        "errors": errors,
    }


def validate_secrets_and_hygiene(record: dict[str, Any]) -> dict[str, Any]:
    """Validate /run/sbx-secrets zero-leakage and POSIX snapshot entry hygiene."""
    errors: list[str] = []
    if record.get("root_path") != "/workspace":
        errors.append(f"snapshot root_path must be /workspace, got {record.get('root_path')!r}")
    if not record.get("secrets_tmpfs_verified", False):
        errors.append("/run/sbx-secrets TMPFS_MAGIC isolation not verified")

    entries = list(record.get("entries", []))
    for entry in entries:
        rel = str(entry.get("path", ""))
        etype = str(entry.get("type", ""))
        mode = int(entry.get("mode", 0))
        link_target = str(entry.get("link_target", ""))

        for forbidden in FORBIDDEN_SNAPSHOT_PREFIXES:
            if rel == forbidden.rstrip("/") or rel.startswith(forbidden) or f"/{rel}".startswith(forbidden):
                errors.append(f"forbidden secret or external path leaked in manifest: {rel!r}")
        if not rel or rel.startswith("/") or ".." in rel.split("/") or any(c in rel for c in ("\\", ":", "\x00")):
            errors.append(f"unsafe manifest path: {rel!r}")
        if etype not in ALLOWED_ENTRY_TYPES:
            errors.append(f"disallowed special file type {etype!r} at {rel!r}")
        if (mode & ~0o1777) != 0:
            errors.append(f"disallowed setuid/setgid or file-type mode bits {oct(mode)} at {rel!r}")
        if etype == "file":
            for digest in entry.get("chunk_digests", []):
                if not _is_valid_sha256(str(digest)):
                    errors.append(f"invalid chunk digest at {rel!r}")
        if etype == "symlink":
            if not link_target or link_target.startswith("/"):
                errors.append(f"absolute or empty symlink target at {rel!r}: {link_target!r}")
            else:
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), link_target))
                if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
                    errors.append(f"escaping symlink at {rel!r} -> {link_target!r}")

    return {
        "id": "secrets_zero_leakage",
        "title": "/run/sbx-secrets zero-leakage & canonical file-tree hygiene",
        "status": "passed" if not errors else "failed",
        "errors": errors,
    }


def validate_hbx_four_platform_purity(
    repo_root: pathlib.Path,
    manifest_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Inspect cmd/hbx Go source imports and optional bin/manifest.json for 4-platform purity."""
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

    manifest_checked = False
    if manifest_path is not None:
        manifest_checked = True
        if not manifest_path.is_file():
            errors.append(f"manifest not found: {manifest_path}")
        else:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            files = data.get("files", {})
            for artifact in EXPECTED_HBX_ARTIFACTS:
                meta = files.get(artifact)
                if not isinstance(meta, dict) or not _is_valid_sha256(str(meta.get("sha256", ""))):
                    errors.append(f"missing or unhashed 4-platform hbx artifact: {artifact}")

    return {
        "id": "hbx_four_platform_purity",
        "title": "4-platform hbx pure-client dependency boundary",
        "status": "passed" if not errors else "failed",
        "manifest_checked": manifest_checked,
        "expected_artifacts": list(EXPECTED_HBX_ARTIFACTS),
        "errors": errors,
    }


def build_simulated_evidence() -> dict[str, Any]:
    """Create deterministic simulated evidence for acceptance validator testing."""
    digest_app = hashlib.sha256(b"print('hello hybridbox')\n").hexdigest()
    entries = [
        {"path": "app.py", "type": "file", "mode": 0o644, "size": 25, "mod_time_ns": 1734825600000000000, "chunk_digests": [digest_app]},
        {"path": "docs", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "docs/app.link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 1734825600000000000, "link_target": "../app.py"},
    ]
    return {
        "measurement_mode": "simulated",
        "is_hardware_measurement": False,
        "snapshot_cli_lifecycle": {
            "commands_verified": ["create", "list", "get", "delete"],
            "state_transitions": ["creating", "ready", "deleting", "deleted"],
            "viewer_create_denied_403": True,
            "cross_project_isolated": True,
        },
        "cross_platform_restore": {
            "from_snapshot_flag_used": True,
            "source_runtime": "mac-vz",
            "source_arch": "arm64",
            "target_runtime": "linux-firecracker",
            "target_arch": "amd64",
            "source_entries": entries,
            "restored_entries": list(entries),
        },
        "tamper_rejection": {
            "cases": {
                name: {"rejected_fail_closed": True, "workspace_mutated": False}
                for name in REQUIRED_TAMPER_CASES
            }
        },
        "secrets_and_hygiene": {
            "root_path": "/workspace",
            "secrets_tmpfs_verified": True,
            "entries": entries,
        },
    }


def run_acceptance_checks(
    *,
    mode: str,
    evidence: dict[str, Any],
    repo_root: pathlib.Path = REPO_ROOT,
    manifest_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    if mode not in ("simulated", "hardware"):
        raise ValueError(f"unsupported mode: {mode!r}")
    if mode == "hardware":
        if evidence.get("measurement_mode") != "hardware" or evidence.get("is_hardware_measurement") is not True:
            raise ValueError(
                "hardware acceptance requires measurement_mode='hardware' and is_hardware_measurement=true"
            )

    checks = [
        validate_snapshot_cli_lifecycle(evidence.get("snapshot_cli_lifecycle", {})),
        validate_cross_platform_restore(evidence.get("cross_platform_restore", {})),
        validate_tamper_rejection(evidence.get("tamper_rejection", {})),
        validate_secrets_and_hygiene(evidence.get("secrets_and_hygiene", {})),
        validate_hbx_four_platform_purity(repo_root=repo_root, manifest_path=manifest_path),
    ]
    overall_passed = all(c["status"] == "passed" for c in checks)

    return {
        "schema_version": 1,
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
            "acceptance requires `--mode hardware --evidence <file.json>`.",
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
    parser.add_argument("--manifest", type=pathlib.Path, help="Optional bin/manifest.json for 4-platform artifact check")
    parser.add_argument("--repo-root", type=pathlib.Path, default=REPO_ROOT)
    parser.add_argument("--format", choices=("json", "markdown", "both"), default="json")
    parser.add_argument("--output-dir", type=pathlib.Path)
    args = parser.parse_args(argv)

    if args.mode == "hardware":
        if not args.evidence:
            parser.error("--evidence is required when --mode hardware is set")
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    else:
        evidence = build_simulated_evidence()

    report = run_acceptance_checks(
        mode=args.mode,
        evidence=evidence,
        repo_root=args.repo_root,
        manifest_path=args.manifest,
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
