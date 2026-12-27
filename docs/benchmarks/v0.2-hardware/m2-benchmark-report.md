# Hybridbox M2 Benchmark Report

- **Measurement Mode**: `hardware` (`is_hardware_measurement=true`)
- **Generated At (UTC)**: `2026-12-27T08:49:25.910192+00:00`
- **Overall DoD Status**: `FAIL`

- **Target Runtime / Arch**: `linux-firecracker` / `amd64`

## 1. Startup Latency: Cold Full-Copy vs CoW vs Warm Pool Claim

| Path | Samples | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold Full-Copy | 3 | 19319.46 | 19799.98 | 20038.86 | 20041.34 | 20041.62 |
| CoW Cold Start | 3 | 12399.94 | 12555.78 | 12413.41 | 12809.94 | 12854.0 |
| Warm Pool Claim | 3 | 1915.15 | 2009.3 | 2041.85 | 2068.0 | 2070.91 |

- CoW vs Cold Full-Copy p50 reduction: **38.05%** (gate `>= 50.0%`: `FAIL`)
- Warm Pool Claim p95: **2068.0 ms** (gate `< 1500.0 ms`: `FAIL`)

## 2. Type A Snapshot Deduplication (Full vs 5%-Modified Incremental)

- Mutation ratio: **5.0%** (`1048576/20971520`)
- Full snapshot: `20971520` logical bytes, `20974408` uploaded bytes, `22` chunks
- Incremental snapshot: `1048715` new uploaded bytes (`1` new chunks, `21` reused chunks)
- New uploaded byte ratio: **5.0%** (dedup savings **95.0%**, gate `< 15.0%`: `PASS`)

## 3. Bidirectional Cross-Platform & Cross-Architecture Restore Integrity

- Bidirectional Restore Gate: `PASS`
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `41e96ad7a50ce9cb...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `1d9b865806913086...`, secrets_excluded=`true`)
