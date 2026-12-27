# Hybridbox M2 Benchmark Report

- **Measurement Mode**: `hardware` (`is_hardware_measurement=true`)
- **Generated At (UTC)**: `2026-12-27T11:06:17.773912+00:00`
- **Overall DoD Status**: `PASS`

- **Target Runtime / Arch**: `mac-vz` / `arm64`

## 1. Startup Latency: Cold Full-Copy vs CoW vs Warm Pool Claim

| Path | Samples | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold Full-Copy | 3 | 56240.92 | 57526.64 | 56298.95 | 59665.94 | 60040.06 |
| CoW Cold Start | 3 | 23102.53 | 25063.68 | 24148.39 | 27560.95 | 27940.12 |
| Warm Pool Claim | 3 | 363.85 | 472.53 | 456.89 | 582.84 | 596.84 |

- CoW vs Cold Full-Copy p50 reduction: **57.11%** (gate `>= 50.0%`: `PASS`)
- Warm Pool Claim p95: **582.84 ms** (gate `< 1500.0 ms`: `PASS`)

## 2. Type A Snapshot Deduplication (Full vs 5%-Modified Incremental)

- Mutation ratio: **5.0%** (`1048576/20971520`)
- Full snapshot: `20971520` logical bytes, `20974516` uploaded bytes, `24` chunks
- Incremental snapshot: `1048715` new uploaded bytes (`1` new chunks, `23` reused chunks)
- New uploaded byte ratio: **5.0%** (dedup savings **95.0%**, gate `< 15.0%`: `PASS`)

## 3. Bidirectional Cross-Platform & Cross-Architecture Restore Integrity

- Bidirectional Restore Gate: `PASS`
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `9ae161b4994d9057...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `88e4bb06ed928f0b...`, secrets_excluded=`true`)
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `7128a32c1211f906...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `5ab9a027930e6ed4...`, secrets_excluded=`true`)
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `e9bf2f37f292c1b8...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `36900e773906b0a9...`, secrets_excluded=`true`)
