#!/usr/bin/env python3
"""Hybridbox M2 benchmark harness and report generator.

Cleanly separates local simulated/stub verification ("simulated") from real
Firecracker/KVM or Mac VZ measurements ("hardware"). Simulated data is never
labeled as hardware evidence.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime as dt
import hashlib
import json
import math
import pathlib
import posixpath
import statistics
import sys
from typing import Any

SCHEMA_VERSION = 1
MEASUREMENT_MODES = ("simulated", "hardware")

# M2 Definition-of-Done quantitative thresholds.
DOD_COW_REDUCTION_MIN_PCT = 50.0
DOD_WARM_POOL_P95_MAX_MS = 1500.0
DOD_WARM_POOL_FIRECRACKER_TARGET_MS = 500.0
DOD_INCREMENTAL_UPLOAD_MAX_PCT = 15.0

# Deterministic Gear hash table for pure-stdlib FastCDC-style content chunking.
_GEAR_TABLE = [
    int.from_bytes(hashlib.sha256(f"hybridbox-cdc-{i}".encode("ascii")).digest()[:8], "little")
    for i in range(256)
]


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile on a non-empty list of floats."""
    if not values:
        raise ValueError("cannot compute percentile of empty sample list")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return ordered[lower]
    weight = rank - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def summarize_latencies(samples_ms: list[float]) -> dict[str, Any]:
    if not samples_ms:
        raise ValueError("latency sample list must not be empty")
    vals = [float(x) for x in samples_ms]
    if any(v < 0 or math.isnan(v) or math.isinf(v) for v in vals):
        raise ValueError("latency samples must be finite non-negative numbers")
    return {
        "count": len(vals),
        "min_ms": round(min(vals), 2),
        "mean_ms": round(statistics.fmean(vals), 2),
        "p50_ms": round(percentile(vals, 50.0), 2),
        "p95_ms": round(percentile(vals, 95.0), 2),
        "max_ms": round(max(vals), 2),
    }


def evaluate_startup_comparison(
    cold_copy_ms: list[float],
    cow_cold_ms: list[float],
    warm_pool_claim_ms: list[float],
    runtime: str = "linux-firecracker",
) -> dict[str, Any]:
    """Compare cold full-copy vs CoW cold start vs Warm Pool claim latency."""
    cold = summarize_latencies(cold_copy_ms)
    cow = summarize_latencies(cow_cold_ms)
    warm = summarize_latencies(warm_pool_claim_ms)

    reduction_pct = 0.0
    if cold["p50_ms"] > 0:
        reduction_pct = round(((cold["p50_ms"] - cow["p50_ms"]) / cold["p50_ms"]) * 100.0, 2)

    warm_target_ms = (
        DOD_WARM_POOL_FIRECRACKER_TARGET_MS
        if runtime == "linux-firecracker"
        else DOD_WARM_POOL_P95_MAX_MS
    )
    cow_gate_passed = reduction_pct >= DOD_COW_REDUCTION_MIN_PCT
    warm_gate_passed = warm["p95_ms"] < DOD_WARM_POOL_P95_MAX_MS
    warm_stretch_passed = warm["p95_ms"] < warm_target_ms

    return {
        "runtime": runtime,
        "cold_full_copy": cold,
        "cow_cold_start": cow,
        "warm_pool_claim": warm,
        "cow_vs_full_copy_p50_reduction_pct": reduction_pct,
        "gates": {
            "cow_reduction_min_pct": DOD_COW_REDUCTION_MIN_PCT,
            "cow_reduction_passed": cow_gate_passed,
            "warm_pool_p95_max_ms": DOD_WARM_POOL_P95_MAX_MS,
            "warm_pool_p95_passed": warm_gate_passed,
            "runtime_target_ms": warm_target_ms,
            "runtime_target_passed": warm_stretch_passed,
        },
        "passed": cow_gate_passed and warm_gate_passed,
    }


def fastcdc_chunk(
    data: bytes,
    min_size: int = 8192,
    avg_size: int = 32768,
    max_size: int = 131072,
) -> list[bytes]:
    """Deterministic content-defined chunking (FastCDC-style rolling hash)."""
    if min_size <= 0 or avg_size < min_size or max_size < avg_size:
        raise ValueError("invalid chunk size bounds")
    n = len(data)
    if n == 0:
        return []
    if n <= min_size:
        return [data]

    bits = max(1, int(round(math.log2(avg_size))))
    mask_s = (1 << min(bits + 1, 31)) - 1
    mask_l = (1 << max(bits - 1, 1)) - 1

    chunks: list[bytes] = []
    offset = 0
    while offset < n:
        remaining = n - offset
        if remaining <= min_size:
            chunks.append(data[offset:])
            break
        limit = min(max_size, remaining)
        normal = min(avg_size, limit)
        fp = 0
        cut = limit
        i = min_size
        while i < normal:
            fp = ((fp << 1) + _GEAR_TABLE[data[offset + i]]) & 0xFFFFFFFFFFFFFFFF
            if (fp & mask_s) == 0:
                cut = i + 1
                break
            i += 1
        if cut == limit:
            while i < limit:
                fp = ((fp << 1) + _GEAR_TABLE[data[offset + i]]) & 0xFFFFFFFFFFFFFFFF
                if (fp & mask_l) == 0:
                    cut = i + 1
                    break
                i += 1
        chunks.append(data[offset : offset + cut])
        offset += cut
    return chunks


def _deterministic_payload(seed: str, size: int) -> bytes:
    """Generate high-entropy deterministic bytes without external randomness."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(f"{seed}:{counter}".encode("ascii")).digest())
        counter += 1
    return bytes(out[:size])


def run_simulated_snapshot_dedup(
    file_count: int = 20,
    file_size_bytes: int = 131072,
    mutation_fraction: float = 0.05,
) -> dict[str, Any]:
    """Build a synthetic workspace, take full + 5%-mutated incremental snapshots."""
    if file_count < 1 or file_size_bytes < 1024:
        raise ValueError("invalid synthetic workspace dimensions")
    if not (0.0 <= mutation_fraction <= 1.0):
        raise ValueError("mutation_fraction must be between 0.0 and 1.0")

    base_files = {
        f"src/module_{i:02d}.bin": _deterministic_payload(f"base-file-{i}", file_size_bytes)
        for i in range(file_count)
    }

    full_chunks: dict[str, int] = {}
    full_logical = 0
    for payload in base_files.values():
        full_logical += len(payload)
        for chunk in fastcdc_chunk(payload):
            digest = hashlib.sha256(chunk).hexdigest()
            full_chunks[digest] = len(chunk)

    mutated_files = dict(base_files)
    mutated_count = max(1, int(round(file_count * mutation_fraction)))
    for i in range(mutated_count):
        key = f"src/module_{i:02d}.bin"
        mutated_files[key] = _deterministic_payload(f"mutated-file-{i}", file_size_bytes)

    inc_chunks: dict[str, int] = {}
    inc_logical = 0
    for payload in mutated_files.values():
        inc_logical += len(payload)
        for chunk in fastcdc_chunk(payload):
            digest = hashlib.sha256(chunk).hexdigest()
            inc_chunks[digest] = len(chunk)

    reused_keys = set(inc_chunks) & set(full_chunks)
    new_keys = set(inc_chunks) - set(full_chunks)
    new_uploaded_bytes = sum(inc_chunks[k] for k in new_keys)
    reused_bytes = sum(inc_chunks[k] for k in reused_keys)

    return evaluate_snapshot_dedup(
        full_logical_bytes=full_logical,
        full_uploaded_bytes=sum(full_chunks.values()),
        full_chunk_count=len(full_chunks),
        incremental_logical_bytes=inc_logical,
        incremental_uploaded_bytes=new_uploaded_bytes,
        incremental_reused_bytes=reused_bytes,
        reused_chunk_count=len(reused_keys),
        new_chunk_count=len(new_keys),
        mutation_ratio_pct=round((mutated_count / file_count) * 100.0, 2),
    )


def evaluate_snapshot_dedup(
    *,
    full_logical_bytes: int,
    full_uploaded_bytes: int,
    full_chunk_count: int,
    incremental_logical_bytes: int,
    incremental_uploaded_bytes: int,
    incremental_reused_bytes: int,
    reused_chunk_count: int,
    new_chunk_count: int,
    mutation_ratio_pct: float,
) -> dict[str, Any]:
    if full_logical_bytes <= 0 or incremental_logical_bytes <= 0:
        raise ValueError("logical bytes must be positive")
    if incremental_uploaded_bytes < 0 or full_uploaded_bytes < 0:
        raise ValueError("uploaded bytes must be non-negative")

    new_upload_ratio_pct = round((incremental_uploaded_bytes / incremental_logical_bytes) * 100.0, 2)
    dedup_savings_pct = round(
        (1.0 - (incremental_uploaded_bytes / incremental_logical_bytes)) * 100.0, 2
    )
    gate_passed = new_upload_ratio_pct < DOD_INCREMENTAL_UPLOAD_MAX_PCT

    return {
        "mutation_ratio_pct": mutation_ratio_pct,
        "full_snapshot": {
            "logical_bytes": full_logical_bytes,
            "uploaded_bytes": full_uploaded_bytes,
            "chunk_count": full_chunk_count,
        },
        "incremental_snapshot": {
            "logical_bytes": incremental_logical_bytes,
            "new_uploaded_bytes": incremental_uploaded_bytes,
            "reused_bytes": incremental_reused_bytes,
            "reused_chunk_count": reused_chunk_count,
            "new_chunk_count": new_chunk_count,
        },
        "new_upload_ratio_pct": new_upload_ratio_pct,
        "dedup_savings_pct": dedup_savings_pct,
        "gates": {
            "incremental_upload_max_pct": DOD_INCREMENTAL_UPLOAD_MAX_PCT,
            "passed": gate_passed,
        },
        "passed": gate_passed,
    }


def _is_valid_relative_workspace_path(rel_path: str) -> bool:
    if not rel_path or rel_path in (".", "/") or rel_path.startswith("/"):
        return False
    if any(ch in rel_path for ch in ("\\", ":", "\x00")):
        return False
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    return True


def _is_valid_sha256(value: str) -> bool:
    if len(value) != 64 or value != value.lower():
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def canonical_tree_sha256(entries: list[dict[str, Any]], root_path: str = "/workspace") -> str:
    """Compute canonical /workspace tree digest matching protocol.SnapshotManifest."""
    if root_path != "/workspace":
        raise ValueError("snapshot root_path must be /workspace")

    normalized: list[dict[str, Any]] = []
    for raw in entries:
        rel = str(raw.get("path", ""))
        entry_type = str(raw.get("type", ""))
        mode = int(raw.get("mode", 0))
        size = int(raw.get("size", 0))
        mod_time_ns = int(raw.get("mod_time_ns", 0))
        link_target = str(raw.get("link_target", ""))
        chunk_digests = list(raw.get("chunk_digests", []))

        if not _is_valid_relative_workspace_path(rel):
            raise ValueError(f"invalid relative workspace path: {rel!r}")
        if (mode & ~0o1777) != 0 or size < 0:
            raise ValueError(f"invalid mode or size for {rel!r}")
        if entry_type not in ("file", "dir", "symlink"):
            raise ValueError(f"unsupported snapshot entry type: {entry_type!r}")
        if entry_type != "file" and (size != 0 or chunk_digests):
            raise ValueError(f"non-file entry carries content: {rel!r}")
        if entry_type != "symlink" and link_target:
            raise ValueError(f"non-symlink carries link_target: {rel!r}")
        if entry_type == "file":
            if (size == 0) != (len(chunk_digests) == 0):
                raise ValueError(f"file size and chunk list mismatch: {rel!r}")
            for d in chunk_digests:
                if not _is_valid_sha256(str(d)):
                    raise ValueError(f"invalid chunk digest for {rel!r}")
        if entry_type == "symlink":
            if (
                not link_target
                or link_target.startswith("/")
                or any(ch in link_target for ch in ("\\", ":", "\x00"))
                or posixpath.normpath(link_target) != link_target
            ):
                raise ValueError(f"invalid symlink target for {rel!r}: {link_target!r}")
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), link_target))
            if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
                raise ValueError(f"symlink escapes /workspace: {rel!r} -> {link_target!r}")

        item: dict[str, Any] = {
            "path": rel,
            "type": entry_type,
            "mode": mode,
            "size": size,
            "mod_time_ns": mod_time_ns,
        }
        if link_target:
            item["link_target"] = link_target
        if chunk_digests:
            item["chunk_digests"] = chunk_digests
        normalized.append(item)

    normalized.sort(key=lambda e: e["path"].encode("utf-8"))
    seen: dict[str, str] = {}
    for item in normalized:
        p = item["path"]
        if p in seen:
            raise ValueError(f"duplicate snapshot path: {p!r}")
        parent = posixpath.dirname(p)
        while parent and parent != ".":
            if parent in seen and seen[parent] != "dir":
                raise ValueError(f"non-directory ancestor {parent!r} for {p!r}")
            parent = posixpath.dirname(parent)
        seen[p] = item["type"]

    encoded = json.dumps(normalized, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_cross_arch_restore(
    *,
    source_runtime: str,
    source_arch: str,
    target_runtime: str,
    target_arch: str,
    source_entries: list[dict[str, Any]],
    restored_entries: list[dict[str, Any]],
    secrets_excluded: bool = True,
) -> dict[str, Any]:
    """Compare source and restored canonical file trees across platforms/arches."""
    mismatches: list[str] = []
    source_digest = ""
    restored_digest = ""
    try:
        source_digest = canonical_tree_sha256(source_entries)
    except ValueError as exc:
        mismatches.append(f"source_manifest_invalid: {exc}")
    try:
        restored_digest = canonical_tree_sha256(restored_entries)
    except ValueError as exc:
        mismatches.append(f"restored_manifest_invalid: {exc}")

    if source_digest and restored_digest and source_digest != restored_digest:
        mismatches.append("canonical_tree_sha256_mismatch")
    if not secrets_excluded:
        mismatches.append("secrets_tmpfs_not_excluded")

    return {
        "source": {"runtime": source_runtime, "arch": source_arch},
        "target": {"runtime": target_runtime, "arch": target_arch},
        "entry_count_source": len(source_entries),
        "entry_count_restored": len(restored_entries),
        "source_tree_sha256": source_digest,
        "restored_tree_sha256": restored_digest,
        "secrets_excluded": bool(secrets_excluded),
        "mismatches": mismatches,
        "passed": len(mismatches) == 0,
    }


def _sample_workspace_entries() -> list[dict[str, Any]]:
    digest_main = hashlib.sha256(b"package main\nfunc main() {}\n").hexdigest()
    digest_readme = hashlib.sha256(b"# workspace\n").hexdigest()
    return [
        {"path": "README.md", "type": "file", "mode": 0o644, "size": 12, "mod_time_ns": 1734825600000000000, "chunk_digests": [digest_readme]},
        {"path": "src", "type": "dir", "mode": 0o755, "size": 0, "mod_time_ns": 1734825600000000000},
        {"path": "src/main.go", "type": "file", "mode": 0o644, "size": 28, "mod_time_ns": 1734825600000000000, "chunk_digests": [digest_main]},
        {"path": "src/README.link", "type": "symlink", "mode": 0o777, "size": 0, "mod_time_ns": 1734825600000000000, "link_target": "../README.md"},
    ]


def build_simulated_report(runtime: str = "linux-firecracker") -> dict[str, Any]:
    """Generate a clearly labeled local simulated benchmark report."""
    # Synthetic representative timing arrays for harness verification ONLY.
    startup = evaluate_startup_comparison(
        cold_copy_ms=[6200.0, 6450.0, 6100.0, 6800.0, 6320.0],
        cow_cold_ms=[1850.0, 1920.0, 1780.0, 2050.0, 1890.0],
        warm_pool_claim_ms=[320.0, 360.0, 340.0, 410.0, 355.0],
        runtime=runtime,
    )
    dedup = run_simulated_snapshot_dedup(file_count=20, file_size_bytes=131072, mutation_fraction=0.05)
    sample_tree = _sample_workspace_entries()
    cross_arch = verify_cross_arch_restore(
        source_runtime="mac-vz",
        source_arch="arm64",
        target_runtime="linux-firecracker",
        target_arch="amd64",
        source_entries=sample_tree,
        restored_entries=list(sample_tree),
        secrets_excluded=True,
    )
    all_passed = bool(startup["passed"] and dedup["passed"] and cross_arch["passed"])
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurement_mode": "simulated",
        "is_hardware_measurement": False,
        "disclaimer": (
            "SIMULATED / STUB DATA ONLY. This report validates benchmark calculations "
            "and reporting structure locally; it does NOT represent real Firecracker/KVM "
            "or Mac VZ hardware timings."
        ),
        "startup_comparison": startup,
        "snapshot_dedup": dedup,
        "cross_arch_restore": cross_arch,
        "overall_passed": all_passed,
    }


def build_hardware_report(evidence: dict[str, Any]) -> dict[str, Any]:
    """Validate and summarize real Firecracker/KVM or Mac VZ hardware evidence."""
    if evidence.get("measurement_mode") != "hardware" or evidence.get("is_hardware_measurement") is not True:
        raise ValueError(
            "hardware mode requires evidence with measurement_mode='hardware' and is_hardware_measurement=true"
        )
    host_meta = evidence.get("host_metadata")
    if not isinstance(host_meta, dict) or not host_meta.get("runtime") or not host_meta.get("arch"):
        raise ValueError("hardware evidence must include host_metadata with runtime and arch")

    startup_in = evidence["startup_samples_ms"]
    startup = evaluate_startup_comparison(
        cold_copy_ms=startup_in["cold_full_copy"],
        cow_cold_ms=startup_in["cow_cold_start"],
        warm_pool_claim_ms=startup_in["warm_pool_claim"],
        runtime=str(host_meta["runtime"]),
    )

    dedup_in = evidence["snapshot_dedup"]
    dedup = evaluate_snapshot_dedup(
        full_logical_bytes=int(dedup_in["full_logical_bytes"]),
        full_uploaded_bytes=int(dedup_in["full_uploaded_bytes"]),
        full_chunk_count=int(dedup_in["full_chunk_count"]),
        incremental_logical_bytes=int(dedup_in["incremental_logical_bytes"]),
        incremental_uploaded_bytes=int(dedup_in["incremental_uploaded_bytes"]),
        incremental_reused_bytes=int(dedup_in["incremental_reused_bytes"]),
        reused_chunk_count=int(dedup_in["reused_chunk_count"]),
        new_chunk_count=int(dedup_in["new_chunk_count"]),
        mutation_ratio_pct=float(dedup_in["mutation_ratio_pct"]),
    )

    restore_in = evidence["cross_arch_restore"]
    cross_arch = verify_cross_arch_restore(
        source_runtime=str(restore_in["source_runtime"]),
        source_arch=str(restore_in["source_arch"]),
        target_runtime=str(restore_in["target_runtime"]),
        target_arch=str(restore_in["target_arch"]),
        source_entries=list(restore_in["source_entries"]),
        restored_entries=list(restore_in["restored_entries"]),
        secrets_excluded=bool(restore_in.get("secrets_excluded", False)),
    )

    all_passed = bool(startup["passed"] and dedup["passed"] and cross_arch["passed"])
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurement_mode": "hardware",
        "is_hardware_measurement": True,
        "host_metadata": host_meta,
        "startup_comparison": startup,
        "snapshot_dedup": dedup,
        "cross_arch_restore": cross_arch,
        "overall_passed": all_passed,
    }


def render_markdown(report: dict[str, Any]) -> str:
    mode = report["measurement_mode"]
    is_hw = report["is_hardware_measurement"]
    startup = report["startup_comparison"]
    dedup = report["snapshot_dedup"]
    restore = report["cross_arch_restore"]

    lines = [
        "# Hybridbox M2 Benchmark Report",
        "",
        f"- **Measurement Mode**: `{mode}` (`is_hardware_measurement={str(is_hw).lower()}`)",
        f"- **Generated At (UTC)**: `{report['generated_at']}`",
        f"- **Overall DoD Status**: `{'PASS' if report['overall_passed'] else 'FAIL'}`",
        "",
    ]
    if not is_hw:
        lines.extend([
            "> **WARNING (Simulated Data)**: This report was produced in `simulated` mode "
            "using synthetic stub timings and synthetic files to test the benchmark harness. "
            "It must NOT be cited as real Firecracker/KVM or Mac VZ hardware evidence.",
            "",
        ])
    else:
        meta = report.get("host_metadata", {})
        lines.extend([
            f"- **Target Runtime / Arch**: `{meta.get('runtime')}` / `{meta.get('arch')}`",
            "",
        ])

    lines.extend([
        "## 1. Startup Latency: Cold Full-Copy vs CoW vs Warm Pool Claim",
        "",
        "| Path | Samples | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for label, key in (
        ("Cold Full-Copy", "cold_full_copy"),
        ("CoW Cold Start", "cow_cold_start"),
        ("Warm Pool Claim", "warm_pool_claim"),
    ):
        s = startup[key]
        lines.append(
            f"| {label} | {s['count']} | {s['min_ms']} | {s['mean_ms']} | "
            f"{s['p50_ms']} | {s['p95_ms']} | {s['max_ms']} |"
        )
    lines.extend([
        "",
        f"- CoW vs Cold Full-Copy p50 reduction: **{startup['cow_vs_full_copy_p50_reduction_pct']}%** "
        f"(gate `>= {startup['gates']['cow_reduction_min_pct']}%`: "
        f"`{'PASS' if startup['gates']['cow_reduction_passed'] else 'FAIL'}`)",
        f"- Warm Pool Claim p95: **{startup['warm_pool_claim']['p95_ms']} ms** "
        f"(gate `< {startup['gates']['warm_pool_p95_max_ms']} ms`: "
        f"`{'PASS' if startup['gates']['warm_pool_p95_passed'] else 'FAIL'}`)",
        "",
        "## 2. Type A Snapshot Deduplication (Full vs Modified Incremental)",
        "",
        f"- Mutation ratio: **{dedup['mutation_ratio_pct']}%**",
        f"- Full snapshot: `{dedup['full_snapshot']['logical_bytes']}` logical bytes, "
        f"`{dedup['full_snapshot']['uploaded_bytes']}` uploaded bytes, "
        f"`{dedup['full_snapshot']['chunk_count']}` chunks",
        f"- Incremental snapshot: `{dedup['incremental_snapshot']['new_uploaded_bytes']}` new uploaded bytes "
        f"(`{dedup['incremental_snapshot']['new_chunk_count']}` new chunks, "
        f"`{dedup['incremental_snapshot']['reused_chunk_count']}` reused chunks)",
        f"- New uploaded byte ratio: **{dedup['new_upload_ratio_pct']}%** "
        f"(dedup savings **{dedup['dedup_savings_pct']}%**, gate `< {dedup['gates']['incremental_upload_max_pct']}%`: "
        f"`{'PASS' if dedup['gates']['passed'] else 'FAIL'}`)",
        "",
        "## 3. Cross-Platform & Cross-Architecture Restore Integrity",
        "",
        f"- Source: `{restore['source']['runtime']}` (`{restore['source']['arch']}`) -> "
        f"Target: `{restore['target']['runtime']}` (`{restore['target']['arch']}`)",
        f"- Source Canonical Tree SHA-256: `{restore['source_tree_sha256']}`",
        f"- Restored Canonical Tree SHA-256: `{restore['restored_tree_sha256']}`",
        f"- `/run/sbx-secrets` Excluded: `{str(restore['secrets_excluded']).lower()}`",
        f"- Integrity Status: `{'PASS' if restore['passed'] else 'FAIL'}`",
    ])
    if restore["mismatches"]:
        lines.append(f"- Mismatches: `{', '.join(restore['mismatches'])}`")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybridbox M2 benchmark harness")
    parser.add_argument("--mode", choices=MEASUREMENT_MODES, default="simulated")
    parser.add_argument("--runtime", default="linux-firecracker", choices=("linux-firecracker", "mac-vz"))
    parser.add_argument("--input-json", type=pathlib.Path, help="Hardware evidence JSON (required for --mode hardware)")
    parser.add_argument("--format", choices=("json", "markdown", "both"), default="json")
    parser.add_argument("--output-dir", type=pathlib.Path, help="Directory to write report.json / report.md")
    args = parser.parse_args(argv)

    if args.mode == "hardware":
        if not args.input_json:
            parser.error("--input-json is required when --mode hardware is set")
        evidence = json.loads(args.input_json.read_text(encoding="utf-8"))
        report = build_hardware_report(evidence)
    else:
        report = build_simulated_report(runtime=args.runtime)

    md_text = render_markdown(report)
    json_text = json.dumps(report, indent=2) + "\n"

    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        if args.format in ("json", "both"):
            (args.output_dir / "m2-benchmark-report.json").write_text(json_text, encoding="utf-8")
        if args.format in ("markdown", "both"):
            (args.output_dir / "m2-benchmark-report.md").write_text(md_text, encoding="utf-8")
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
