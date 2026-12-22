#!/usr/bin/env python3
"""Hybridbox M2 benchmark harness and report generator.

Cleanly separates local simulated/stub verification ("simulated") from real
Firecracker/KVM or Mac VZ measurements ("hardware"). Simulated data is never
labeled as hardware evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import pathlib
import statistics
import sys
from typing import Any

_THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from canonical_snapshot import (
    ALLOWED_RUNTIME_ARCH_PAIRS,
    REQUIRED_BIDIRECTIONAL_RESTORES,
    canonical_tree_sha256,
    check_workspace_hygiene,
    is_strict_bool,
    is_strict_int,
    is_valid_runtime_arch,
    is_valid_sha256,
)

SCHEMA_VERSION = 2
MEASUREMENT_MODES = ("simulated", "hardware")
VALID_RUNTIMES = ("linux-firecracker", "mac-vz")
VALID_ARCHES = ("amd64", "arm64")

# M2 Definition-of-Done quantitative thresholds (evaluated on unrounded floats).
DOD_COW_REDUCTION_MIN_PCT = 50.0
DOD_WARM_POOL_P95_MAX_MS = 1500.0
DOD_WARM_POOL_FIRECRACKER_TARGET_MS = 500.0
DOD_INCREMENTAL_UPLOAD_MAX_PCT = 15.0
DOD_MUTATION_RATIO_MIN_PCT = 4.5
DOD_MUTATION_RATIO_MAX_PCT = 5.5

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


def _validate_sample_floats(samples_ms: list[Any]) -> list[float]:
    if not isinstance(samples_ms, list) or not samples_ms:
        raise ValueError("latency sample list must be a non-empty list")
    vals: list[float] = []
    for x in samples_ms:
        if is_strict_bool(x) or not isinstance(x, (int, float)):
            raise ValueError(f"latency sample must be a number, got {x!r}")
        v = float(x)
        if v < 0.0 or math.isnan(v) or math.isinf(v):
            raise ValueError("latency samples must be finite non-negative numbers")
        vals.append(v)
    return vals


def summarize_latencies(samples_ms: list[float]) -> dict[str, Any]:
    vals = _validate_sample_floats(samples_ms)
    raw_min = min(vals)
    raw_mean = statistics.fmean(vals)
    raw_p50 = percentile(vals, 50.0)
    raw_p95 = percentile(vals, 95.0)
    raw_max = max(vals)
    return {
        "count": len(vals),
        "min_ms": round(raw_min, 2),
        "mean_ms": round(raw_mean, 2),
        "p50_ms": round(raw_p50, 2),
        "p95_ms": round(raw_p95, 2),
        "max_ms": round(raw_max, 2),
        "_raw": {
            "min_ms": raw_min,
            "mean_ms": raw_mean,
            "p50_ms": raw_p50,
            "p95_ms": raw_p95,
            "max_ms": raw_max,
        },
    }


def _strip_raw(summary: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in summary.items() if k != "_raw"}


def evaluate_startup_comparison(
    cold_copy_ms: list[float],
    cow_cold_ms: list[float],
    warm_pool_claim_ms: list[float],
    runtime: str = "linux-firecracker",
) -> dict[str, Any]:
    """Compare cold full-copy vs CoW cold start vs Warm Pool claim latency using unrounded thresholds."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime: {runtime!r}")

    cold = summarize_latencies(cold_copy_ms)
    cow = summarize_latencies(cow_cold_ms)
    warm = summarize_latencies(warm_pool_claim_ms)

    raw_cold_p50 = cold["_raw"]["p50_ms"]
    raw_cow_p50 = cow["_raw"]["p50_ms"]
    raw_warm_p95 = warm["_raw"]["p95_ms"]

    raw_reduction_pct = 0.0
    if raw_cold_p50 > 0.0:
        raw_reduction_pct = ((raw_cold_p50 - raw_cow_p50) / raw_cold_p50) * 100.0

    warm_target_ms = (
        DOD_WARM_POOL_FIRECRACKER_TARGET_MS
        if runtime == "linux-firecracker"
        else DOD_WARM_POOL_P95_MAX_MS
    )
    cow_gate_passed = raw_reduction_pct >= DOD_COW_REDUCTION_MIN_PCT
    warm_gate_passed = raw_warm_p95 < DOD_WARM_POOL_P95_MAX_MS
    warm_stretch_passed = raw_warm_p95 < warm_target_ms

    return {
        "runtime": runtime,
        "cold_full_copy": _strip_raw(cold),
        "cow_cold_start": _strip_raw(cow),
        "warm_pool_claim": _strip_raw(warm),
        "cow_vs_full_copy_p50_reduction_pct": round(raw_reduction_pct, 2),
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


def extract_runtime_smoke_sample(smoke_evidence: dict[str, Any]) -> dict[str, Any]:
    """Convert cmd/sbx-runtime-smoke JSON evidence into a validated hardware latency sample."""
    if not isinstance(smoke_evidence, dict):
        raise ValueError("smoke evidence must be a JSON object")
    if smoke_evidence.get("status") != "passed":
        raise ValueError(f"cannot import failed or incomplete smoke run: status={smoke_evidence.get('status')!r}")
    timing = smoke_evidence.get("m2_timing_summary")
    if not isinstance(timing, dict) or timing.get("measurement_mode") != "hardware":
        raise ValueError("smoke evidence missing hardware m2_timing_summary")
    runtime = timing.get("runtime")
    arch = timing.get("arch")
    if not is_valid_runtime_arch(runtime, arch):
        raise ValueError(f"invalid smoke runtime/arch pair: {runtime!r}/{arch!r}")
    phase_ms = timing.get("phase_ms")
    if not isinstance(phase_ms, dict) or "create" not in phase_ms:
        raise ValueError("smoke timing summary missing 'create' phase duration")
    create_ms = _validate_sample_floats([phase_ms["create"]])[0]
    restart_ms = (
        _validate_sample_floats([phase_ms["restart"]])[0]
        if "restart" in phase_ms
        else None
    )
    return {
        "measurement_mode": "hardware",
        "runtime": runtime,
        "arch": arch,
        "create_ms": create_ms,
        "restart_ms": restart_ms,
        "total_ms": _validate_sample_floats([timing.get("total_ms", 0.0)])[0],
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
    """Build a synthetic workspace, take full + mutated incremental snapshots."""
    if file_count < 1 or file_size_bytes < 1024:
        raise ValueError("invalid synthetic workspace dimensions")
    if is_strict_bool(mutation_fraction) or not isinstance(mutation_fraction, (int, float)):
        raise ValueError("mutation_fraction must be a number")
    if not (0.0 <= float(mutation_fraction) <= 1.0):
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
    if float(mutation_fraction) == 0.0:
        mutated_count = 0
    else:
        mutated_count = max(1, int(round(file_count * float(mutation_fraction))))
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
        mutation_ratio_pct=(mutated_count / file_count) * 100.0,
        mutation_numerator=mutated_count,
        mutation_denominator=file_count,
        enforce_five_percent_band=False,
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
    mutation_numerator: int | None = None,
    mutation_denominator: int | None = None,
    enforce_five_percent_band: bool = False,
) -> dict[str, Any]:
    """Validate snapshot dedup telemetry consistency and evaluate unrounded DoD gates."""
    for name, val in (
        ("full_logical_bytes", full_logical_bytes),
        ("full_uploaded_bytes", full_uploaded_bytes),
        ("full_chunk_count", full_chunk_count),
        ("incremental_logical_bytes", incremental_logical_bytes),
        ("incremental_uploaded_bytes", incremental_uploaded_bytes),
        ("incremental_reused_bytes", incremental_reused_bytes),
        ("reused_chunk_count", reused_chunk_count),
        ("new_chunk_count", new_chunk_count),
    ):
        if not is_strict_int(val):
            raise ValueError(f"{name} must be an integer")
    if is_strict_bool(mutation_ratio_pct) or not isinstance(mutation_ratio_pct, (int, float)):
        raise ValueError("mutation_ratio_pct must be a finite number")
    raw_mutation = float(mutation_ratio_pct)
    if math.isnan(raw_mutation) or math.isinf(raw_mutation) or raw_mutation < 0.0 or raw_mutation > 100.0:
        raise ValueError("mutation_ratio_pct must be in [0, 100]")

    if mutation_numerator is not None or mutation_denominator is not None:
        if not is_strict_int(mutation_numerator) or not is_strict_int(mutation_denominator):
            raise ValueError("mutation_numerator and mutation_denominator must both be integers")
        if mutation_denominator <= 0 or mutation_numerator < 0 or mutation_numerator > mutation_denominator:
            raise ValueError("invalid mutation_numerator/mutation_denominator bounds")
        computed_pct = (mutation_numerator / mutation_denominator) * 100.0
        if abs(computed_pct - raw_mutation) > 0.05:
            raise ValueError(
                f"mutation_ratio_pct ({raw_mutation}) inconsistent with "
                f"{mutation_numerator}/{mutation_denominator} ({computed_pct:.2f}%)"
            )
        raw_mutation = computed_pct
    elif enforce_five_percent_band:
        raise ValueError("hardware snapshot_dedup must include mutation_numerator and mutation_denominator")

    if full_logical_bytes <= 0 or incremental_logical_bytes <= 0:
        raise ValueError("logical bytes must be positive")
    if (
        full_uploaded_bytes <= 0
        or full_chunk_count <= 0
        or incremental_uploaded_bytes < 0
        or incremental_reused_bytes < 0
        or reused_chunk_count < 0
        or new_chunk_count < 0
    ):
        raise ValueError("snapshot counts and byte totals must be non-negative (full snapshot must be > 0)")
    if reused_chunk_count + new_chunk_count == 0:
        raise ValueError("incremental snapshot must reference at least one chunk")
    if incremental_uploaded_bytes + incremental_reused_bytes == 0:
        raise ValueError("incremental snapshot byte totals cannot both be zero")

    # Enforce chunk-count vs byte-total consistency for each category (without
    # assuming compressed stored bytes equal uncompressed logical bytes).
    if (new_chunk_count == 0) != (incremental_uploaded_bytes == 0):
        raise ValueError(
            f"inconsistent new chunks ({new_chunk_count}) vs new uploaded bytes ({incremental_uploaded_bytes})"
        )
    if (reused_chunk_count == 0) != (incremental_reused_bytes == 0):
        raise ValueError(
            f"inconsistent reused chunks ({reused_chunk_count}) vs reused bytes ({incremental_reused_bytes})"
        )

    # Unrounded threshold evaluation.
    raw_new_upload_ratio_pct = (incremental_uploaded_bytes / incremental_logical_bytes) * 100.0
    raw_dedup_savings_pct = (1.0 - (incremental_uploaded_bytes / incremental_logical_bytes)) * 100.0
    upload_gate_passed = raw_new_upload_ratio_pct < DOD_INCREMENTAL_UPLOAD_MAX_PCT
    mutation_band_passed = (
        DOD_MUTATION_RATIO_MIN_PCT <= raw_mutation <= DOD_MUTATION_RATIO_MAX_PCT
        if enforce_five_percent_band
        else True
    )
    gate_passed = upload_gate_passed and mutation_band_passed

    return {
        "mutation_ratio_pct": round(raw_mutation, 2),
        "mutation_numerator": mutation_numerator,
        "mutation_denominator": mutation_denominator,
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
        "new_upload_ratio_pct": round(raw_new_upload_ratio_pct, 2),
        "dedup_savings_pct": round(raw_dedup_savings_pct, 2),
        "gates": {
            "incremental_upload_max_pct": DOD_INCREMENTAL_UPLOAD_MAX_PCT,
            "upload_ratio_passed": upload_gate_passed,
            "five_percent_band_enforced": enforce_five_percent_band,
            "five_percent_band_passed": mutation_band_passed,
            "passed": gate_passed,
        },
        "passed": gate_passed,
    }


def verify_cross_arch_restore(
    *,
    source_runtime: str,
    source_arch: str,
    target_runtime: str,
    target_arch: str,
    source_entries: list[dict[str, Any]],
    restored_entries: list[dict[str, Any]],
    secrets_excluded: Any,
    require_cross_platform: bool = True,
    require_cross_arch: bool = True,
    expected_tree_sha256: str | None = None,
) -> dict[str, Any]:
    """Compare source and restored canonical file trees across platforms/arches."""
    mismatches: list[str] = []

    if not is_valid_runtime_arch(source_runtime, source_arch):
        mismatches.append(f"invalid_source_platform:{source_runtime}/{source_arch}")
    if not is_valid_runtime_arch(target_runtime, target_arch):
        mismatches.append(f"invalid_target_platform:{target_runtime}/{target_arch}")
    if require_cross_platform and source_runtime == target_runtime:
        mismatches.append(f"same_runtime_not_cross_platform:{source_runtime}")
    if require_cross_arch and source_arch == target_arch:
        mismatches.append(f"same_arch_not_cross_arch:{source_arch}")

    if not is_strict_bool(secrets_excluded):
        mismatches.append("secrets_excluded_must_be_strict_bool")
        secrets_flag = False
    else:
        secrets_flag = secrets_excluded
        if not secrets_flag:
            mismatches.append("secrets_tmpfs_not_excluded")

    source_digest, source_errs = check_workspace_hygiene(source_entries, require_non_empty=True)
    for err in source_errs:
        mismatches.append(f"source_invalid: {err}")

    restored_digest, restored_errs = check_workspace_hygiene(restored_entries, require_non_empty=True)
    for err in restored_errs:
        mismatches.append(f"restored_invalid: {err}")

    if source_digest and restored_digest and source_digest != restored_digest:
        mismatches.append("canonical_tree_sha256_mismatch")

    if expected_tree_sha256 is not None:
        if not is_valid_sha256(expected_tree_sha256) or source_digest != expected_tree_sha256:
            mismatches.append("expected_tree_sha256_mismatch")

    return {
        "source": {"runtime": source_runtime, "arch": source_arch},
        "target": {"runtime": target_runtime, "arch": target_arch},
        "entry_count_source": len(source_entries) if isinstance(source_entries, list) else 0,
        "entry_count_restored": len(restored_entries) if isinstance(restored_entries, list) else 0,
        "source_tree_sha256": source_digest,
        "restored_tree_sha256": restored_digest,
        "secrets_excluded": secrets_flag,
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
    startup = evaluate_startup_comparison(
        cold_copy_ms=[6200.0, 6450.0, 6100.0, 6800.0, 6320.0],
        cow_cold_ms=[1850.0, 1920.0, 1780.0, 2050.0, 1890.0],
        warm_pool_claim_ms=[320.0, 360.0, 340.0, 410.0, 355.0],
        runtime=runtime,
    )
    dedup = run_simulated_snapshot_dedup(file_count=20, file_size_bytes=131072, mutation_fraction=0.05)
    sample_tree = _sample_workspace_entries()
    mac_to_linux = verify_cross_arch_restore(
        source_runtime="mac-vz",
        source_arch="arm64",
        target_runtime="linux-firecracker",
        target_arch="amd64",
        source_entries=sample_tree,
        restored_entries=list(sample_tree),
        secrets_excluded=True,
    )
    linux_to_mac = verify_cross_arch_restore(
        source_runtime="linux-firecracker",
        source_arch="amd64",
        target_runtime="mac-vz",
        target_arch="arm64",
        source_entries=sample_tree,
        restored_entries=list(sample_tree),
        secrets_excluded=True,
    )
    bidirectional_passed = bool(mac_to_linux["passed"] and linux_to_mac["passed"])
    all_passed = bool(startup["passed"] and dedup["passed"] and bidirectional_passed)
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
        "cross_arch_restore": mac_to_linux,
        "cross_arch_restores": [mac_to_linux, linux_to_mac],
        "bidirectional_restore_passed": bidirectional_passed,
        "overall_passed": all_passed,
    }


def build_hardware_report(evidence: dict[str, Any]) -> dict[str, Any]:
    """Validate and summarize real Firecracker/KVM or Mac VZ hardware evidence."""
    if not isinstance(evidence, dict):
        raise ValueError("hardware evidence must be a JSON object")
    if evidence.get("measurement_mode") != "hardware" or not (
        is_strict_bool(evidence.get("is_hardware_measurement"))
        and evidence["is_hardware_measurement"] is True
    ):
        raise ValueError(
            "hardware mode requires measurement_mode='hardware' and strict boolean is_hardware_measurement=true"
        )
    host_meta = evidence.get("host_metadata")
    if not isinstance(host_meta, dict) or not is_valid_runtime_arch(
        host_meta.get("runtime"), host_meta.get("arch")
    ):
        raise ValueError(
            f"hardware evidence host_metadata must use an allowed (runtime, arch) pair: {sorted(ALLOWED_RUNTIME_ARCH_PAIRS)}"
        )

    startup_in = evidence.get("startup_samples_ms")
    if not isinstance(startup_in, dict):
        raise ValueError("hardware evidence missing startup_samples_ms")
    startup = evaluate_startup_comparison(
        cold_copy_ms=startup_in.get("cold_full_copy"),
        cow_cold_ms=startup_in.get("cow_cold_start"),
        warm_pool_claim_ms=startup_in.get("warm_pool_claim"),
        runtime=host_meta["runtime"],
    )

    dedup_in = evidence.get("snapshot_dedup")
    if not isinstance(dedup_in, dict):
        raise ValueError("hardware evidence missing snapshot_dedup")
    dedup = evaluate_snapshot_dedup(
        full_logical_bytes=dedup_in.get("full_logical_bytes"),
        full_uploaded_bytes=dedup_in.get("full_uploaded_bytes"),
        full_chunk_count=dedup_in.get("full_chunk_count"),
        incremental_logical_bytes=dedup_in.get("incremental_logical_bytes"),
        incremental_uploaded_bytes=dedup_in.get("incremental_uploaded_bytes"),
        incremental_reused_bytes=dedup_in.get("incremental_reused_bytes"),
        reused_chunk_count=dedup_in.get("reused_chunk_count"),
        new_chunk_count=dedup_in.get("new_chunk_count"),
        mutation_ratio_pct=dedup_in.get("mutation_ratio_pct"),
        mutation_numerator=dedup_in.get("mutation_numerator"),
        mutation_denominator=dedup_in.get("mutation_denominator"),
        enforce_five_percent_band=True,
    )

    restores_raw = evidence.get("cross_arch_restores")
    if restores_raw is None:
        single = evidence.get("cross_arch_restore")
        restores_raw = [single] if isinstance(single, dict) else []
    if not isinstance(restores_raw, list) or not restores_raw:
        raise ValueError("hardware evidence must include non-empty cross_arch_restores")

    restore_results: list[dict[str, Any]] = []
    directions_seen: set[tuple[str, str, str, str]] = set()
    for item in restores_raw:
        if not isinstance(item, dict):
            raise ValueError("each cross_arch_restores item must be a JSON object")
        res = verify_cross_arch_restore(
            source_runtime=item.get("source_runtime", ""),
            source_arch=item.get("source_arch", ""),
            target_runtime=item.get("target_runtime", ""),
            target_arch=item.get("target_arch", ""),
            source_entries=item.get("source_entries"),
            restored_entries=item.get("restored_entries"),
            secrets_excluded=item.get("secrets_excluded"),
            require_cross_platform=True,
            require_cross_arch=True,
            expected_tree_sha256=item.get("expected_tree_sha256"),
        )
        restore_results.append(res)
        if res["passed"]:
            directions_seen.add((
                res["source"]["runtime"],
                res["source"]["arch"],
                res["target"]["runtime"],
                res["target"]["arch"],
            ))

    bidirectional_passed = all(r["passed"] for r in restore_results) and REQUIRED_BIDIRECTIONAL_RESTORES.issubset(
        directions_seen
    )

    all_passed = bool(startup["passed"] and dedup["passed"] and bidirectional_passed)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurement_mode": "hardware",
        "is_hardware_measurement": True,
        "host_metadata": host_meta,
        "startup_comparison": startup,
        "snapshot_dedup": dedup,
        "cross_arch_restore": restore_results[0],
        "cross_arch_restores": restore_results,
        "bidirectional_restore_passed": bidirectional_passed,
        "overall_passed": all_passed,
    }


def render_markdown(report: dict[str, Any]) -> str:
    mode = report["measurement_mode"]
    is_hw = report["is_hardware_measurement"]
    startup = report["startup_comparison"]
    dedup = report["snapshot_dedup"]
    restores = report.get("cross_arch_restores") or [report["cross_arch_restore"]]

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
        "## 2. Type A Snapshot Deduplication (Full vs 5%-Modified Incremental)",
        "",
        f"- Mutation ratio: **{dedup['mutation_ratio_pct']}%** "
        f"(`{dedup['mutation_numerator']}/{dedup['mutation_denominator']}`)",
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
        "## 3. Bidirectional Cross-Platform & Cross-Architecture Restore Integrity",
        "",
        f"- Bidirectional Restore Gate: `{'PASS' if report.get('bidirectional_restore_passed') else 'FAIL'}`",
    ])
    for restore in restores:
        lines.extend([
            f"- `{restore['source']['runtime']}` (`{restore['source']['arch']}`) -> "
            f"`{restore['target']['runtime']}` (`{restore['target']['arch']}`): "
            f"`{'PASS' if restore['passed'] else 'FAIL'}` "
            f"(tree `{restore['restored_tree_sha256'][:16]}...`, secrets_excluded=`{str(restore['secrets_excluded']).lower()}`)",
        ])
        if restore["mismatches"]:
            lines.append(f"  - Mismatches: `{', '.join(restore['mismatches'])}`")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybridbox M2 benchmark harness")
    parser.add_argument("--mode", choices=MEASUREMENT_MODES, default="simulated")
    parser.add_argument("--runtime", default="linux-firecracker", choices=VALID_RUNTIMES)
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
