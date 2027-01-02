# Changelog

All notable changes to Hybridbox are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.12] - 2027-01-02

- New and upgraded nodes advertise only `debian-slim-{arch}`. Migrate sandboxes that depend on older images before upgrading. `hbx node connect --upgrade` keeps the node ID and removes old releases and inactive metadata after the new agent starts. (#97)
- Node packaging requires a compressed Debian Slim base under 100 MiB. The CLI and console select Debian Slim by default. (#97)

## [0.3.11] - 2027-01-01

- The new node packages default to Debian Slim. Native amd64 and arm64 CI checks boot files and toolchains. It requires the compressed base OS to be under 100 MiB (rootfs and kernel combined on Linux, disk image on Mac). Node setup downloads `hbx`, `sbx-guest-helper` and any required host helper separately, plus Lima on Mac. The console can request a separate read-only toolchain layer. (#95)
- Use `hbx node connect --upgrade` to verify a signed release against the enrolled node's trust root, keep its identity and retain approved Ubuntu environments for existing sandboxes. (#95)
- BDS coalesces verified reads, indexes dirty WAL pages, caches verified objects, transfers durable WAL segments and stores small seals inline. (#87, #88)
- BDS supports opt-in WAL barrier replication and fences the previous writer during same-site takeover. (#93)

## [0.3.10] - 2027-01-01

- Node packages support zstd-compressed images and kernels. Debian Slim image builders are available, and `hbx create --toolchains` attaches a read-only toolchain layer on configured nodes. Existing Ubuntu images remain supported. (#91)
- The creator daemon retries after authentication or network failures and cleans up its managed mihomo process on exit. Use `hbx login --offline-access` to request a refresh token from a provider that supports it. (#92)
- The console shows when your creator daemon is offline. Before a tunnel opens, the proxy reports HTTP 503 for an unavailable daemon, 403 for a policy denial or 502 for a failed upstream connection, with an `X-HBX-Egress-Error` header. (#92)

## [0.3.9] - 2027-01-01

- The CLI and node installers, `hbx update` (including `--v2`) and node setup show download progress, speed and estimated time remaining. Set `HBX_PROGRESS=0` to hide the meter. The CLI measures speed from newly transferred bytes after a resume and shows elapsed time when the total is unknown.
- Slow binary downloads can continue while data arrives. The CLI detects 60 seconds without data. The shell installers ask curl to retry if throughput stays below 1 KiB/s for 60 seconds.
- BDS shares verified reads, indexes dirty pages in the write-ahead log (WAL), caches verified objects, publishes durable WAL segments and stores small changes directly in the sparse index.
- Firecracker now binds locality profiles and guest identity to BDS volumes.

## [0.3.8] - 2026-12-31

- `hbx agent` now opens BDS volumes with online `AutoSeal` enabled (`CachePages` set to `128 MiB`, `MaxWALBytes` set to `256 MiB`) to prevent dirty-page and WAL exhaustion during `>= 2–4 GiB` `mkfs.ext4` formatting and normal checkpoints. The full index remains bounded at `883,009` entries (~`3.37 GiB` of distinct covered pages including tombstones; see [`docs/bds-architecture.md`](docs/bds-architecture.md)), beyond which writes still return `ErrFull` (`nbdENOSPC`).
- BDS serializes online checkpointing and `SealAndClose` with `admissionMu`. On `Close()` or `SealAndClose` context cancellation, it reads the listener handle under a dedicated leaf lock (`listenerMu`) and interrupts the NBD listener outside locks without waiting on volume data (`mu`) or admission (`admissionMu`) locks, fixing the known shutdown waits caused by concurrent writes (`SealAndClose` still waits for already-admitted writes while its context remains live).

## [0.3.7] - 2026-12-31

- Enables Block Device Service (BDS) by default across the control plane, Linux Firecracker node packages, and Apple Silicon Mac VZ (`Lima` 2.2.1 NBD), presenting `/dev/vdb` (`ext4`) automatically mounted at `/workspace`. Clean handoff and release removes the current managed epoch so nodes do not need to retain the full working disk after hibernation, while incomplete cleanup (`volume_cleanup_incomplete`) or failed seal/release may retain local recovery state.
- Adds **Volumes (BDS)** (`?view=volumes`) to the Web console for volume creation, status and epoch/sequence inspection, two-step fence recovery, and deletion, with **BDS Cloud Volume** selected by default when creating sandboxes on BDS-eligible project nodes.
- Adds `hbx create --bds` to auto-create and attach a BDS volume sized to `--disk` GiB alongside existing `hbx create --volume VOLUME_ID`. Superseded by `v0.3.8` for default `>= 4 GiB` `mkfs.ext4` formatting.

## [0.3.6] - 2026-12-30

- Open **Storage Plugins** in the console to browse five FUSE plugins, configure multiple instances per driver and select several mounts when creating a sandbox. Four drivers are available. NervaFS is a preview.
- Project owners can create, share and rotate write-only credentials protected by a key encryption key (KEK). Node-local references remain supported. Only a trusted, assigned node can fetch managed credentials over mTLS for a bound mount. S0 sandboxes cannot use managed credentials.
- Agents can inspect schemas with `hbx storage plugins --json`, pipe an instance specification to `hbx storage create --from-json -` and repeat `--mount` in `hbx create`. Keep credential values out of command arguments.

## [0.3.5] - 2026-12-30

- Before starting SSH reverse forwarding for creator egress, `hbx agent` calls `PrepareCreator` synchronously on the original `*net.UnixListener`. This fixes a startup failure caused by wrapping the listener before validation.
- The agent compares socket metadata from before and after `chmod` with `os.SameFile`. Setup fails if the socket changed. The socket and its parent directory must belong to the agent user and have modes `0600` and `0700`, respectively.
- The agent counts each admitted outbound stream separately during drain, from before grant acquisition through connection close. Unexpected accept failures log `creator_forward_failed` with only the sandbox ID and stage, omitting connection details and raw errors.

## [0.3.4] - 2026-12-30

- The control-plane `Supervisor` exempts WebSocket sessions at `/v1/egress/session` from the 30-second HTTP request deadline. Healthy creator sessions stay connected. Authentication, registration and keepalive reads still have independent timeouts.
- On writer retirement or shutdown, the control plane cancels active creator sessions, including those still registering, before waiting for handlers to drain.
- A graceful parent shutdown now stops the managed Clash proxy cleanly. An unexpected `mihomo` exit still fails closed, even if a shutdown signal follows immediately.

## [0.3.3] - 2026-12-30

### Remote block volumes

- On Linux Firecracker nodes configured for the [Block Device Service (BDS)](docs/bds-architecture.md), `hbx create --volume VOLUME_ID` reserves a writer epoch and attaches a raw `Writeback` disk as `/dev/vdb` with resource ID `bds_data`. The workspace moves to `/dev/vdc`. The guest owner formats and mounts the data disk as needed. Nodes access objects through the control plane over mTLS without receiving object storage credentials.
- The helper waits for Linux `nbd.ko` to report the expected capacity and logical block size before starting the VM. Remote requests have a `60s` timeout, zero host readahead and a page-aligned cap of 16 KiB or one native page, whichever is larger, subject to the existing limit. A receipt in `/run` preserves the original queue settings across worker crashes so the next slot owner can restore them.
- On shutdown the agent flushes, seals and verifies publication before releasing the writer. Pre-attach receipts and slot checks let the helper retire interrupted sessions after verifying VMM exit and local ownership. Cleanup alone never publishes data or releases the lease.
- The agent replays terminal results after writer retirement. A stale writer epoch fails only the pending operation with `AuthorizationChanged`. Control preserves the reservation while `startupPending` is true.
- Firecracker v1.17.0 does not expose discard to the guest. Guest `fstrim` remains unavailable even though BDS and Linux NBD support TRIM.

### Creator egress and agent connectivity

- [Creator WAN sessions](docs/egress-choice.md) use an authenticated HTTP/1.1 WebSocket upgrade over TLS at `/v1/egress/session`. The daemon waits `2s` after each ACK before sending the next keepalive. Sessions have a `12s` TTL. The daemon reconnects in process and allows up to `14s` for a supervised handoff.
- On disconnect, control stops admitting new grants before taking the lock. It tracks active grants per session and loads them in batches by primary key to revoke only those belonging to the disconnected generation.
- DERP map retrieval records each `map_fetch` attempt and retries transient failures once, with up to `15s` per attempt. Clash subscription fetches can also retry once within a shared `30s` budget, with `10s` for the TLS handshake and `15s` for response headers.
- The agent uses `HTTP2Config` to ping idle control connections after `10s` and detect a missing reply within `5s`. A sync timeout atomically replaces the device transport pool before the next poll.

## [0.3.2] - 2026-12-29

### Updates and connectivity

- Operators can enable component version reporting and publish [version advisories](docs/version-advisories.md) through `GET /v1/discovery` with `--update-policy-file`.
- The opt-in [self-upgrader](docs/upgrader-v2.md) verifies signed updates against an offline Ed25519 root. In phase 1, the supervisor waits for the creator daemon to drain and watches for rollback during a 60-second trial. Phase 2 adds node agent handover after all VMs stop, with a lease epoch check. Unmanaged `hbx update` still checks `SHA256SUMS`.
- Egress setup now has time budgets and diagnostic snapshots. The transport seeds the `magicsock` home relay before endpoint discovery to avoid a startup race. A readiness handshake lets the CLI retry `transient_not_ready` for `exec` only when the server confirms it has not dispatched the command.

### Storage and release assets

- Typed FUSE storage profiles support `layerfs`, `juicefs`, `sshfs` and `ossfs`. The bilingual console exposes driver-specific fields. [FUSE Adapter Protocol v1](docs/storage-plugins.md) includes optional Linux reference adapters.
- The [Block Device Service (BDS)](docs/bds-architecture.md) adds a Go standard-library engine in `internal/bds` with NBD, local write-ahead log (WAL) recovery and S3 storage. A flush makes writes durable in the local WAL. Sealing publishes immutable data to object storage.
- `hbx volume` manages volumes. Its `recover-fence` command discards unpublished writes and requires the previous writer to be offline. Distributed `WriterEpoch` leases use `bds-volume` objects in control schema 3 with no SQL DDL. Live validation with Linux `nbd.ko` and S3/R2 remains pending, as does automatic VMM attachment. Default VM disks are unchanged.
- The release adds `sbx-firecracker-helper` for Linux amd64 and arm64, bringing the total to 14 binaries and 16 assets including `manifest.json` and `SHA256SUMS`.

## [0.3.1] - 2026-12-28

- The [Web SSO gateway](docs/web-console.md) supports optional seven-day persistent console sessions with encrypted restart recovery, idle and absolute limits, and per-session OIDC `refresh_token` rotation. The default browser lifetime remains one hour.
- Scoped SSH key changes wake the agent to synchronize keys. `hbx create --wait` shows hints when sandbox creation takes longer than expected.
- Node operators can set explicit VM count and disk capacity limits with `--max-vms` and `--max-disk-gib`.
- `ssh-confirm` backs off during brief outages while enforcing explicit denials and hard deadlines. `ssh-status-v1` reports why an SSH session closed.
- Control and DERP connections support host proxies and reuse TLS connections.

## [0.3.0] - 2026-12-27

### Runtime & Startup Performance

- Linux Firecracker binds the kernel `fs-verity` digest of a sealed root image to its approved SHA-256 after the first full check. Mutable images still require a full read. On Linux KVM, median CoW startup was **4.57s** versus 9.50s for a full copy (**-51.85%**). Ready-pool claims took **1.17s p50 / 1.23s p95**.
- Apple Silicon nodes now wait for Lima startup to finish before replacing the bootstrap key and verifying the blank VM. Ready-pool claims took **456.89ms p50 / 582.84ms p95**.
- [Hardware results](docs/benchmarks/v0.2-hardware/README.md) show `m2_benchmark.py --mode hardware` returned exit 0 on both hosts. Each path ran three times with preverified Linux images or a prepared Mac template. Claims exclude pool prefill. Linux missed the 500ms stretch target.

### CLI Tier 1 UX & Agent Ergonomics

- Put global flags before or after the command up to `--`. Use `ls`, `rm` and `forward` as aliases for `list`, `delete` and `port-forward`. Piped inspection commands default to JSON. [Exit codes](cmd/hbx/README.md) distinguish usage, access, missing resources, conflicts and transient failures.
- Default logins use `~/.hbx/client.json`. Check or switch context with `hbx whoami`, `hbx project use` and `hbx logout`. Login can discover the issuer through `GET /v1/discovery`.
- With one eligible node and environment, `hbx create dev --egress offline --wait` needs no local `env.json`. Create, start, stop and delete wait by default. Generate shell completions with `hbx completion` and upgrade with `hbx update`, which checks the binary against the release’s `SHA256SUMS`.
- `hbx mcp init` configures Claude Code, Codex, Cursor, OpenCode and Antigravity. The [MIT-licensed agent skill](skills/hybridbox/SKILL.md) covers setup and automation.

### Independent Sandbox SSH

- `hbx ssh key add` manages per-user `authorized_keys` in one step. Each connection runs an independent `sshd -i` without exposing port 22 or changing management keys. Use `hbx ssh` directly or `hbx ssh config` with `hbx ssh-proxy` for native `ssh`, `scp`, `sftp` and `rsync`. See [SSH access](docs/ssh-access.md) for prerequisites and forwarding restrictions.
- Revocation normally closes live streams in `<1s` with event delivery. Grant issuance tolerates up to 5s of cross-host clock skew. Expiry and SSH confirmation deadlines remain strict.

### Control Plane Public-Beta Hardening & AEO Tooling

- G3 adds configurable open-registration caps and rate limits, plus global rate and global/per-user concurrency limits on sandbox creation. No database schema changes are required.
- Fixed first-run Linux node package probes and graceful Firecracker shutdown on Linux `amd64`. In-flight launches now count toward admission.
- [Weekly AEO probes](scripts/aeo/README.md) score responses to 32 English and Chinese queries against 20 reference facts and produce JSON and Markdown reports.

### Egress and relay discovery

- Creation and restore require an explicit egress choice, including in MCP. Choose a creator daemon, a managed relay or offline mode. Firecracker supports tunnel-only public web access. Added local proxy subscriptions, SOCKS5 CONNECT and migration for stopped instances. The gateway can optionally publish a public DERP map from verified onboarding metadata. See [egress setup](docs/egress-choice.md).

## [0.2.0] — 2026-12-27

Released on 2026-12-27 (superseding `v0.1.0`). Adds the hosted Beta console, `hbx port-forward`, `hbx mcp`, isolated preview origins, multi-tab bilingual console, and the same-domain bilingual documentation built since `v0.1.0`.

### Added

- **Hosted Beta console** at `app.hybridbox.singularity-x.ai` with GitHub sign-in, project workspaces, invitations and multi-platform node pairing.
- **Multi-tenant Web workspaces**: workspace switching, member invitations with hashed tokens, effective quota and usage views, and per-project isolation of bridge state.
- **Platform port forwarding**: `hbx port-forward SANDBOX [LOCAL:]REMOTE [...]` on Linux, macOS and Windows, with one renewable 5-minute grant per remote port, loopback-only binding, guest port discovery, reserved-port protection and `<1s` revocation when the node event channel is connected.
- **Stdio MCP server (`hbx mcp`)**: shipped in `v0.2.0` (not in `v0.1.0`) across macOS, Linux and Windows, exposing project sandbox tools for AI coding agents over MCP stdio.
- **Isolated preview origins**: sandbox web apps open on `*.preview.hybridbox.singularity-x.ai`, separate from the console origin, with a ports discovery panel.
- **Multi-tab workbench**: the console rebuilt in black and white, in Chinese and English, with collapsible and resizable panels and several open sandboxes.
- **Node packages**: signed, pinned per-platform node downloads in one POSIX installer, with resumable verified downloads. FUSE storage is opt-in, so a default macOS node install stays minimal.
- **Same-domain bilingual documentation and GEO/AEO groundwork**: static `/en/` and `/zh/` landing pages readable without JavaScript, documentation at `/en/docs/` and `/zh/docs/` with Markdown twins, `hreflang` pairs, a real `404.html`, `robots.txt`, `sitemap.xml`, `llms.txt` and `llms-full.txt`, and five canonical English pages (what Hybridbox is, an honest E2B comparison, Mac + Linux pools, creator-side egress, threat model) with full Chinese versions.

### Changed

- The documentation site no longer uses Next.js. A zero-dependency generator (`sites/docs/scripts/build.mjs`) writes static pages, and `node sites/landing/scripts/site.mjs` merges them with the landing page into one folder for static hosting. `npm run check:content` validates sources and the published output.
- The documentation was rewritten against `main`: removed stale wording about internal storage and identity setups, added the snapshot routes (`GET /v1/snapshots` and related), tenancy, metering and egress routes, and an authoritative shipped-vs-roadmap page.
- Landing page title, description and subtitle state the product category first; creator egress documents its Mac-node requirement and destination policy rules accurately; documentation links stay on `hybridbox.singularity-x.ai`.
- New landing page. The gateway and the console bridge serve its files by exact name, with the right types for fonts and images. Tests compare both lists with `sites/landing/dist`.
- The Web console has a new layout: an icon rail, a grouped sandbox list and the opened sandbox beside it with terminal, files, storage and activity. Computers use the same pattern: a compact list and the opened computer with its capacity, sandboxes, checks and technical details. All existing functions, permissions and safety checks remain.
- The console and the sign-in page no longer use the landing page stylesheet. They share `prefs.js`, `theme.css` and `favicon.svg` from `sites/console`.

#### Web console additions
- Chinese and English for the console and the sign-in page, switched in place and remembered in the browser.
- White and black themes that follow the system until one is chosen.
- Sandboxes show the name of their owner when the workspace member list has it. Names are searchable and are cleared on sign-out and workspace switch.
- A command palette (⌘K / Ctrl+K), single-key shortcuts and a key list. The terminal keeps its keys.
- Progress steps from recorded operations, retry for definite failures, and undo for sharing and role changes.
- `sites/console/tests/browser.cjs` checks languages, themes, contrast, keyboard use and layout from 360 to 1920 px. Two tests ensure that the local bridge and the gateway serve every file that the pages link.

### Fixed

- The sandbox and workspace name patterns are valid in browsers that compile them with the `v` flag.

## [0.1.0] — 2026-12-23

First public release (superseded by `v0.2.0`, which adds `hbx port-forward`, `hbx mcp`, and release metadata fixes).

### Changed

- PostgreSQL is the only production control database. SQLite remains available for local development and tests. Removed the MySQL driver and translation layer. Unsupported database configurations fail at startup.
- CI runs schema upgrades, portable transfers and control-plane lifecycle tests on PostgreSQL 17 with the race detector.
- The unified `hbx` CLI includes node and control-plane commands on Linux and macOS. Windows and `-tags hbx_client_only` builds keep only client and creator egress commands.
- All builds accept trailing `--json` on all snapshot subcommands.

### Added

#### M2 — CoW Disks, One-Way Warm Pool, Type A Encrypted Snapshots & Open-Source Packaging
- **M2 Frozen Contracts & Schema v3**:
  - Added protocol definitions for Type A workspace snapshots (`filetree-cdc-v1`, canonical `/workspace` tree digest, short-lived presigned transfer tickets, snapshot quotas) and CoW / Warm Pool buckets (`internal/protocol/snapshot.go`, `internal/protocol/warmpool.go`, `internal/protocol/m2_runtime.go`).
  - Added lossless Schema `v2 -> v3` migration across SQLite and PostgreSQL (`snapshots`, `snapshot_chunks`, `snapshot_chunk_refs`, `snapshot_quota_limits`) with portable backup/restore support.
  - Added control-plane M2 hooks (`internal/control/m2_hooks.go`), node/agent M2 hooks (`--warm-pool-config`, `--cow-mode`), and `hbx` commands (`snapshot`, `create --from-snapshot`, `node warm-pool`).
- **Developer & AI Agent Toolchain Base Image Template**:
  - Added `images/dev-toolchain.json` and `images/build-dev-toolchain.sh` (with `--dry-run` / `--print-plan` support) on top of pinned Ubuntu 24.04 LTS with `git`, `curl`, `jq`, `ripgrep`, Python 3.12, pinned Node.js 22 and Go 1.27.2 tarballs, pre-installed verified `sbx-guest-helper`, `/run/sbx-secrets` RAM-only `tmpfs`, and an optional pluggable `images/cow/` guest hook.
- **M2 Benchmarks & Cross-Platform Acceptance Harnesses**:
  - Added `scripts/benchmarks/m2_benchmark.py` and unit tests separating `simulated` vs `hardware` evidence for Cold Full-Copy vs CoW vs Warm Pool claim latency, FastCDC 5%-mutation incremental snapshot deduplication, and cross-architecture restore integrity.
  - Added `scripts/acceptance/m2_cross_platform_snapshot.py` and unit tests validating `hbx snapshot` lifecycle, cross-platform restore, Fail-Closed tamper rejection, `/run/sbx-secrets` zero-leakage, and 4-platform `hbx` client dependency purity.
  - Added non-breaking `m2_timing_summary` phase duration reporting to `cmd/sbx-runtime-smoke`.
- **Open-Source Documentation, Governance & Release Automation**:
  - Added [docs/m1-creator-egress.md](docs/m1-creator-egress.md), [docs/m1-multi-tenant-metering.md](docs/m1-multi-tenant-metering.md), and [docs/m2-cow-warmpool-snapshots.md](docs/m2-cow-warmpool-snapshots.md).
  - Upgraded root [README.md](README.md), [docs/hybridbox-architecture.md](docs/hybridbox-architecture.md), [docs/hybridbox-verification.md](docs/hybridbox-verification.md), [images/README.md](images/README.md), and [internal/runtime/firecracker/README.md](internal/runtime/firecracker/README.md).
  - Added `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, GitHub issue/PR templates, and tag-triggered `.github/workflows/release.yml` publishing all 12 release binaries, `bin/manifest.json`, and `SHA256SUMS`.

#### M1 — Creator-Side Egress, STUN P2P + DERP Metering, Multi-Tenant Orgs & Pure `int64` Ledger
- **Creator-Side Egress Separation**:
  - Added `hbx daemon` (`egress-only`, `compute_quota=0`) with private `--upstream-file` support (`direct`, `http`, `https`, `socks5`, `socks5h`) keeping credentials strictly on the creator host.
  - Enforced `<1s` Fail-Closed lease/grant revocation (`200ms` heartbeat, `650ms` timeout, monotonic lease epoch) and blocked Firecracker host NAT bypass combinations.
- **Opt-in Edge STUN Discovery & Authenticated DERP Metering**:
  - Added rate-limited, anti-amplification RFC 5389 edge STUN Binding listener (`internal/transport/edge_stun.go`) paired with grant-authorized connections and `/verify`-authenticated `PeerKey` DERP byte-accounting (`internal/transport/relay_bytes_hook.go`) with bounded shutdown drain and replay-safe relay reporting.
- **Multi-Tenant Organizations, Projects & Atomic Quotas**:
  - Added Schema v2 tables (`organizations`, `projects`, `memberships`, `quota_limits`, `quota_reservations`), `closed` / `oidc-domain` / `open` registration modes, `hbx tenant` CLI, and single-writer transaction-atomic concurrency quota enforcement.
- **Pure `int64` Authoritative Metering Ledger**:
  - Added `metering_windows`, append-only `metering_ledger`, and `metering_balances` tracking exact integer `vcpu_seconds`, `memory_mib_seconds`, `relay_bytes`, `storage_mib_seconds`, and `gpu_seconds` via `hbx metering`.

#### M0-A — Host Security Hardening, Pure Client `hbx` & Core Orchestration
- **Firecracker/KVM & Mac VZ Runtime Isolation**:
  - Enforced Firecracker v1.17.0 Jailer + seccomp mode 2 + cgroup v2 (`cpu.max`, `memory.max`, `pids.max`, `io.max`) + per-VM netns/`nftables` IPv6 drop + non-sparse disk reservation and `MinFreeDiskGiB` host protection.
  - Enforced Lima 2.2.1 / Apple VZ Seatbelt offline profiles, owner emergency controls (`hbx node drain`, `hbx node panic-stop`), and `/run/sbx-secrets` RAM-only `tmpfs`.
- **Cross-Platform Pure Client & Core Platform**:
  - Delivered 4-platform `hbx` (`darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`) with client-only dependency checks, OIDC/PKCE login, mTLS node enrollment, single-sandbox sharing, renewable interactive terminals, host-controlled egress proxy, workload SPIFFE mTLS PKI, and portable SQLite/PostgreSQL control storage.

### Security
- Documented transparent two-way host/guest physical trust boundaries (`S0` vs `S1/S2` workload classification) across `README.md`, `SECURITY.md`, and M2 snapshot documentation.
- Enforced Fail-Closed cancellation on access loss, tenant disablement, or node revocation for active snapshot and restore operations.
