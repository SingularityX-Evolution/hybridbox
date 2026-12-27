# Hybridbox M2 Benchmark Report

- **Measurement Mode**: `hardware` (`is_hardware_measurement=true`)
- **Generated At (UTC)**: `2026-12-27T11:06:17.567045+00:00`
- **Overall DoD Status**: `PASS`

- **Target Runtime / Arch**: `linux-firecracker` / `amd64`

## 1. Startup Latency: Cold Full-Copy vs CoW vs Warm Pool Claim

| Path | Samples | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold Full-Copy | 3 | 9200.6 | 12110.26 | 9496.42 | 16820.02 | 17633.75 |
| CoW Cold Start | 3 | 4495.97 | 5205.71 | 4572.95 | 6350.68 | 6548.2 |
| Warm Pool Claim | 3 | 1129.63 | 1179.62 | 1167.35 | 1234.41 | 1241.87 |

- CoW vs Cold Full-Copy p50 reduction: **51.85%** (gate `>= 50.0%`: `PASS`)
- Warm Pool Claim p95: **1234.41 ms** (gate `< 1500.0 ms`: `PASS`)

## 2. Type A Snapshot Deduplication (Full vs 5%-Modified Incremental)

- Mutation ratio: **5.0%** (`1048576/20971520`)
- Full snapshot: `20971520` logical bytes, `20974462` uploaded bytes, `23` chunks
- Incremental snapshot: `1048715` new uploaded bytes (`1` new chunks, `22` reused chunks)
- New uploaded byte ratio: **5.0%** (dedup savings **95.0%**, gate `< 15.0%`: `PASS`)

## 3. Bidirectional Cross-Platform & Cross-Architecture Restore Integrity

- Bidirectional Restore Gate: `PASS`
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `9ae161b4994d9057...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `88e4bb06ed928f0b...`, secrets_excluded=`true`)
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `7128a32c1211f906...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `5ab9a027930e6ed4...`, secrets_excluded=`true`)
- `linux-firecracker` (`amd64`) -> `mac-vz` (`arm64`): `PASS` (tree `e9bf2f37f292c1b8...`, secrets_excluded=`true`)
- `mac-vz` (`arm64`) -> `linux-firecracker` (`amd64`): `PASS` (tree `36900e773906b0a9...`, secrets_excluded=`true`)
