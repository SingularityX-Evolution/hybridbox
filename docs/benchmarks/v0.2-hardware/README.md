# Hybridbox hardware measurements · 2026-12-27

**The Linux run failed both startup gates.** CoW reduced median time by 38.05% against a 50% target. A ready-pool claim took 2068.00 ms at p95, above the 1,500 ms gate and the 500 ms stretch target. Both encrypted workspace transfers passed. The Mac run is incomplete.

| Latency (p50 / p95, ms) | KVM, amd64 | Apple VZ, arm64 |
| --- | --- | --- |
| Full copy | 20038.86 / 20041.34 | 56119.76 / 56680.19 |
| CoW cold start | 12413.41 / 12809.94 | 21784.29 / 24355.52 |
| Warm claim | 2041.85 / 2068.00 | N/A |

Each numeric cell represents three measurements. The Mac median fell by 61.18% with a registration workaround. **N/A** means that no claim was issued. Both APFS clone and fresh-disk pool preparation exceeded a 180-second observation window. Lima was still waiting for its SSH control connection and logged public-key authentication failures. A separate maintenance window overlapped the measurements. We did not establish a causal link. The prefill timeouts are excluded from claim latency.

The Linux copy path prepares a writable 4 GiB root. The overlay path still verifies images and boots the guest. Warm claims include checking the blank guest, rotating keys and reconnecting to verify the new identity. The timings cover whole calls, so the contribution of each operation to the missed targets is unknown.

- [Official hardware report](m2-benchmark-report.md) · [JSON](m2-benchmark-report.json) · [Linux samples and both restore directions](sanitized-evidence.json)
- [Partial Apple Silicon data](mac-vz/partial-evidence.json) include raw timings, latency summaries and snapshot counters. The validator requires a nonempty claim array and cannot issue a Mac report for these observations.

## Encrypted workspace results

| Source | Logical bytes | Full encrypted bytes | New bytes | New / logical | Reused chunks / child chunks | Chunk reuse |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux | 20,971,520 | 20,974,408 | 1,048,715 | 5.00% | 21 / 22 | 95.45% |
| Mac | 20,971,520 | 20,974,354 | 1,048,715 | 5.00% | 20 / 21 | 95.24% |

Both exports changed 1,048,576 bytes (5%). The new upload ratio in each case was below the 15% target. The two source trees were generated independently.

| Direction | Source and restored canonical SHA-256 | Secrets excluded |
| --- | --- | --- |
| amd64 → arm64 | `41e96ad7a50ce9cbe6e2e6d256cf44c732dd033d5c40251bff2671d6f80038ae` | true |
| arm64 → amd64 | `1d9b865806913086b550db65e1bdded65cec6bae3edd9f33212eaaf96c049ea8` | true |

## Measurement boundary

The test driver called the Go adapters in [commit 479ac079](https://github.com/SingularityX-Evolution/hybridbox/tree/479ac079c8621ec7f958b3b549ebe2419dd2c39c) directly. Each offline guest had 2 vCPUs, 2 GiB RAM and a 1 GiB workspace. Hosts were shared. No cache flush, production scheduler, enrollment, relay or cloud API was involved. The Go compiler was 1.27.2. The hosts differed in storage, virtualization depth, guest provisioning and load. Use the within-host comparison to plan a local trial. Three samples cannot characterize a production tail or predict service-level latency.

- Linux reported 30 logical CPUs and 237,087,236 KiB of memory (about 226 GiB), Debian 13 and nested KVM. Firecracker v1.17.0 used ext4, Jailer, an isolated network namespace and a dedicated cgroup. The standalone helper used a private policy path. Copy mode used a 4 GiB root image. The first overlay attempt timed out before guest readiness. The original image lacked both early boot hooks and the original kernel had no OverlayFS symbols. The measured overlay path uses a separate image prepared with [the seed installer](../../../images/cow/install.sh) and a build of the [pinned Linux source](../../../images/manifest.json) with `CONFIG_OVERLAY_FS=y`. This comparison includes the effect of changing the boot image and kernel.
- Apple M3 Ultra reported 32 logical CPUs and 512 GiB RAM, macOS 15.6.1, APFS and Lima 2.2.1 with Apple Virtualization. The adapter's copy setting provisions a fresh Lima system disk from a pinned image. It does not prove a physical copy of every byte. The [reflink path](../../../internal/runtime/macvz/cow.go) used a separately prepared and sealed template. Initial registration failed with `refusing to replace existing disk`. Lima had already created a 5 GiB disk. For a new, stopped, never-booted instance inside the test-only Lima home, a wrapper moved that newly generated file aside after `limactl create`. The adapter then cloned both disks. The measured time includes registration and this workaround, and excludes template creation. Stock registration failed on this setup.

### Boot artifacts

| Artifact | SHA-256 |
| --- | --- |
| Linux copy root | `53394caef3859aef80648e496a5acfe2ff6e77064a14fa05ba433cb743e6452f` |
| Linux copy kernel | `5f1c1b622c0ee79a6d4233eb652ae327d8781fab5c6f642921c9d8c3436c2549` |
| Linux seed-enabled root | `2c6989d1975bc8eba2a8054e87403d8c943462e69f3f8f93915b6e3886934f63` |
| Linux overlay kernel | `bb8a41008540d78c796bf922d7bd6bb81818a41c2242409255b642ad61207f36` |
| Mac Ubuntu arm64 cloud image | `1d6bffe64b848468ac97f821d369a4846d983de1800ccf6b5ec8853e85cefc55` |

The Linux runtime ran at nice level 10. Both drivers used `GOMAXPROCS=2`. For the snapshot transfers, the source and destination guests used copy mode. The Linux warm pool used the overlay image. The Mac prefill attempts used the prepared template first and copy mode second.

### Sampling procedure

1. Use an isolated runtime state, image copies and an empty workspace per instance. Probe the runtime and require network isolation. Select `ConfigureCoW(copy)` for the baseline, then `overlay-ro` on Linux or `reflink` on Mac. Reject fallback. Run each measured path three times sequentially per host. Snapshot-specific launches and unsuccessful preflights are excluded. Time `Create` through a running, ready state with the requested ID and a nonempty boot ID. Stop and delete compute outside that interval.
2. Configure one blank guest with `ConfigureWarmPool`, wait for the ready count to reach one, then time `ClaimWarmVM` through a confirmed hit and readiness. Discard the claimed guest. Exclude prefill and teardown. [The lifecycle smoke command](../../../cmd/sbx-runtime-smoke/main.go) measures create and restart on Mac. Neither its restart nor an empty-pool miss qualifies as a claim.
3. On each source, write twenty 1 MiB random files in `/workspace`. Place a harmless marker in `/run/sbx-secrets` on tmpfs. Stream `ExportWorkspaceTree` into [snapshot.Export](../../../internal/snapshot/engine.go) using the default FastCDC sizes (256 KiB minimum, 1 MiB average, 4 MiB maximum). Flip the high bit in every byte of one file, then export with the verified parent manifest. This file-aligned change favors reuse. Count new encrypted chunk bytes at the local object writer. Exclude manifests and transport overhead. Chunk reuse is reused chunks divided by all child chunks. The validator's byte savings use logical workspace bytes as the denominator.
4. Sign the child record with a test signing key and wrap its primary and ancestor data keys. Transfer snapshot objects between hosts over SSH and deliver temporary key material separately. Run `snapshot.Restore` into a new guest via `ImportWorkspaceTree`, enable `VerifyExport`, then rescan the target and recompute the canonical digest from metadata and ordered chunk hashes. Require exactly the twenty expected files and verify the marker is absent on the target. The test covers file portability. Process memory, application compatibility and the control-plane API were outside scope.

## Recompute from the archived samples

From the repository root, replay the [official validator](../../../scripts/benchmarks/m2_benchmark.py). Expect **exit 1** for the missed Linux thresholds. The reports are still written. Compare all fields except the generation timestamp. Gates use unrounded values and linearly interpolated percentiles.

```sh
root=docs/benchmarks/v0.2-hardware
out=$(mktemp -d)
python3 scripts/benchmarks/m2_benchmark.py --mode hardware \
  --input-json "$root/sanitized-evidence.json" --format both --output-dir "$out"
```

To verify the available Mac observations separately, run the same library functions without a claim sample.

```sh
python3 - <<'PY'
import json
from pathlib import Path
from scripts.benchmarks import m2_benchmark as bench

data = json.loads(Path("docs/benchmarks/v0.2-hardware/mac-vz/partial-evidence.json").read_text())
for path, values in data["startup_samples_ms"].items():
    result = bench.summarize_latencies(values)
    result.pop("_raw")
    assert result == data["startup_summary"][path]
    print(path, result)
print(bench.evaluate_snapshot_dedup(**data["snapshot_dedup"], enforce_five_percent_band=True))
PY
```

These commands check archived data offline. New measurements require two native hosts and the adapter procedure above. The temporary driver, key material and encrypted objects are excluded from this archive. Fresh random files produce different digests.
