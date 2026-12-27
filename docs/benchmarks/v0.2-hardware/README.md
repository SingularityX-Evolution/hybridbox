# Hybridbox hardware measurements · 2026-12-27

**Both hosts passed the required gates.** With prepared images, CoW cut median startup by 51.85% on Linux and 57.11% on Mac. Ready-pool claims took 1234.41 ms and 582.84 ms at p95. Linux missed the 800 ms tuning goal and the validator's 500 ms stretch target. All six cross-architecture restores matched. Each host ran each startup path three times. The sample is too small to estimate a production tail.

| Local call through ready, p50 / p95 in ms | Linux KVM, amd64 | Apple VZ, arm64 |
| --- | ---: | ---: |
| Full copy | 9496.42 / 16820.02 | 56298.95 / 59665.94 |
| CoW cold start | 4572.95 / 6350.68 | 24148.39 / 27560.95 |
| Warm claim | 1167.35 / 1234.41 | 456.89 / 582.84 |
| Hardware validator exit | 0 | 0 |

**Provisioning matters.** Linux used ext4 on a memory-backed loop device, with fs-verity enabled and the initial full SHA-256 check already complete for **both** root images. Mac used an existing sealed APFS template. A claim starts with one ready blank VM. Include the following costs when planning for an empty pool or a new image.

| Cost outside the timed call, ms | Linux | Mac |
| --- | --- | --- |
| Image preparation observed separately | First sealed root checks took 12068.749 (copy) and 12451.788 (CoW) | Initial template build and first CoW create together took 84832.256 |
| Prefill, in run order | 5169.675, 5136.412, 4890.633 | 22772.277, 24508.460, 25777.136 |

- Linux [samples](sanitized-evidence.json) · [report](m2-benchmark-report.md) · [JSON](m2-benchmark-report.json)
- Mac [samples](mac-vz/sanitized-evidence.json) · [report](mac-vz/m2-benchmark-report.md) · [JSON](mac-vz/m2-benchmark-report.json)
- [Per-run host phases and guest clocks](startup-phases.json) · [Previous study](https://github.com/SingularityX-Evolution/hybridbox/blob/ba89952bcceb9b1ef31a987894dee8ba51fed9ce/docs/benchmarks/v0.2-hardware/README.md)

## What changed

| Previous study, p50 / p95 in ms | Linux | Mac |
| --- | ---: | ---: |
| Full copy | 20038.86 / 20041.34 | 56119.76 / 56680.19 |
| CoW cold start | 12413.41 / 12809.94 | 21784.29 / 24355.52 |
| Median reduction | 38.05% | 61.18% |
| Warm claim | 2041.85 / 2068.00 | No claim, two prefill timeouts |
| Hardware validator exit | 1 | Incomplete, no report |

The previous Mac CoW run used an external registration workaround and had a lower median than this run. The new run uses the adapter directly. Linux image preparation, storage and host load also changed. The two studies describe their respective setups. The diagnostic traces below help isolate costs within this study.

### Linux cold start

A separate diagnostic run on the original code identified a full-image scan and waiting for guest readiness as the largest costs. The following columns use actual individual calls, selecting the median-duration call for each new path. They do not combine medians of separate stages.

| Host interval, ms | Original CoW diagnostic | New CoW, run 3 | New full copy, run 2 |
| --- | ---: | ---: | ---: |
| Total | 13741.943 | 4572.946 | 9496.418 |
| Root image verification | 6054.336 | 0.150 | 0.139 |
| Kernel verification | 109.103 | 130.683 | 135.539 |
| Key preparation | 27.252 | 26.034 | 26.926 |
| Seed staging interval | 3.660 | 4.161 | 0.022 |
| Disk preparation | 277.969 | 257.278 | 3954.384 |
| Network setup | 84.024 | 104.038 | 104.487 |
| Jail preparation | 53.876 | 1.737 | 1.441 |
| Jailer invocation | 25.920 | 49.770 | 51.484 |
| API wait | 102.555 | 12.086 | 12.142 |
| VMM configuration and start action | 36.152 | 37.030 | 34.275 |
| Boot through first ready probe | 6481.919 | 3891.191 | 4050.480 |
| ↳ Of which poll sleeps | 3001.794 | 1358.446 | 1660.242 |
| ↳ Of which last SSH probe | 1383.004 | 1382.545 | 1198.742 |
| Subsequent helper upload | — | — | 601.280 |
| Subsequent SSH check | 413.031 | — | 423.925 |
| Additional endpoint and exec check after timing, approx. | 579 | 417 | 510 |

Guest systemd times overlap host intervals. In the original and new CoW calls, userspace started at 1404.105 and 949.066 ms on the guest boot clock. Guest seed processing took 242.266 and 266.708 ms. SSH became active at 3714.241 and 2415.256 ms. The Linux helper probes SSH over the tap. There is no separate vsock wait. The API polling interval changed from 100 to 10 ms and the guest retry delay from 1000 to 150 ms. The seeded path can verify the bundled helper in the first successful pinned connection. A missing proof or mismatched digest retains the install and verify path. Both paths use a quiet kernel console.

[Root image verification](../../../internal/runtime/firecracker/README.md) binds a kernel fs-verity digest to the approved recipe SHA-256 after hashing the same open file. Ordinary mutable images still require a full read. The initial verification timings above came from a separate preparation run. The first measured full copy spent 12150.743 ms on disk preparation and took 17633.751 ms in total. It remains in the sample. Storage throughput and caching can materially change the small margin over the 50% reduction target.

### Mac prefill and cold start

Lima 2.2.1 created a 5 GiB system disk during registration. The old adapter refused to overwrite it. The updated adapter handles only a newly registered, stopped instance with an unused disk that passes ownership, size, mode and link checks. Existing destinations still fail closed.

After resolving registration alone, cloned prefill again failed to complete within the 150-second diagnostic window. Lima repeatedly reported public-key denial while opening its SSH ControlMaster. A pinned guest check found the workspace mounted and boot complete, with only the adapter key left. The blank setup had replaced Lima's key before the bootstrap connection finished. This reproduces the failure without establishing the cause of every earlier timeout. The updated path waits for Lima startup, replaces the authorized keys with the sole management key, closes the bootstrap master and verifies the blank before pooling. All three final prefills and claims succeeded.

| Host interval, ms | Full copy, run 2 | CoW, run 1 | Prefill, run 3 |
| --- | ---: | ---: | ---: |
| Total | 56298.949 | 24148.393 | 25777.136 |
| Lima registration | 8193.127 | 9169.097 | 10498.750 |
| Registration end to launch, approx. | 146 | 274 | 666 |
| Seatbelt-wrapped Lima start | 47435.987 | 14088.968 | 13887.161 |
| SSH helper upload or digest verification | 152.279 | 173.504 | 92.706 |
| Blank key finalization and master close | — | — | 115.611 |
| Ready probe | 104.730 | 131.667 | 103.532 |

The registration-to-launch interval includes stopped-state checks and, for clones, disk replacement. Lima start includes VZ boot, vsock and SSH setup. Separate vsock and kernel wall times were unavailable. On the CoW guest clock, userspace began at 1647.658 ms, networkd was active at 2968.804 ms and SSH at 11245.576 ms. Mac copy mode provisions a fresh system disk from the pinned image. Physical bytes copied were not measured.

### Claim of a single ready VM

| Interval, ms | Linux diagnostic | Linux run 2 | Mac fresh-disk diagnostic | Mac clone run 3 |
| --- | ---: | ---: | ---: | ---: |
| Total | 2427.566 | 1167.353 | 525.397 | 456.892 |
| Separate SSH blank check | 561.261 | — | 82.942 | — |
| New management key | 13.415 | 13.340 | 6.965 | 14.670 |
| Pinned SSH handoff | 672.489 | 524.848 | 112.192 | 163.689 |
| Separate SSH helper checksum | 557.250 | — | 90.717 | — |
| Reconnect with new pin and identity | 556.833 | 567.667 | 98.986 | 92.864 |

The fresh-disk diagnostic prefilled in 55905.119 ms. It is a separate investigation of the old Mac path. The new two-connection handoff checks the blank marker, absence of tenant identity, boot ID, workspace and helper hash before rotation, then verifies the new sandbox ID, boot, workspace and digest with the new key and host pin. The two SSH calls still took 1092.515 ms in the median Linux claim. No claimed VM returns to the pool.

Host intervals cover selected operations. Totals also include adapter, process, state and scheduling overhead. Prefill activity may overlap a claim. Host helper timestamps were recorded in microseconds, command durations with a monotonic clock and approximate gaps from millisecond start times. The extra endpoint check runs a pinned SSH command to confirm architecture and mount and retrieve guest clocks. Its estimate spans the end of the timed call to the stop invocation.

## Encrypted workspace results

Each source changed one 1 MiB file out of twenty. Each increment uploaded 5.00% of logical bytes when rounded to two decimals, below the 15% target. The previous single run per host also uploaded 5.00%, reusing 21 of 22 chunks on Linux and 20 of 21 on Mac.

| Source → target | Run | New encrypted bytes | Reused / child chunks | Reuse | Source and restored canonical tree SHA-256 | Secrets excluded |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Linux → Mac | 1 | 1048715 | 22 / 23 | 95.65% | `9ae161b4994d9057557dc0284fe079f5d14682fb26714181d58e871d06e3fd06` | true |
| Linux → Mac | 2 | 1048715 | 24 / 25 | 96.00% | `7128a32c1211f90685275a64e0e306f7a916725761842e9643a0c6eaa2d253f8` | true |
| Linux → Mac | 3 | 1048715 | 22 / 23 | 95.65% | `e9bf2f37f292c1b80a48761561b5a0042db4cab2078b2a1885dfd49d7f9fd87a` | true |
| Mac → Linux | 1 | 1048715 | 23 / 24 | 95.83% | `88e4bb06ed928f0b19f2fe4d9c4df62765bb9739d78b692900122deb655df44e` | true |
| Mac → Linux | 2 | 1048769 | 21 / 23 | 91.30% | `5ab9a027930e6ed4e3baedc4a5d562e19d6d7c1b73145c87ac23bf2ac4d34c4c` | true |
| Mac → Linux | 3 | 1048715 | 21 / 22 | 95.45% | `36900e773906b0a99d684cc6640e102328dea663038d2ecbe275a512a4662cb8` | true |

## Measurement boundary

The temporary Go 1.27.2 driver called the local runtime adapters directly on shared machines with isolated homes, state, images and workspaces. Every offline guest had 2 vCPUs, 2 GiB RAM and a 1 GiB workspace. Both drivers used `GOMAXPROCS=2` and Linux used nice level 10. No cache flush, production scheduler, enrollment, relay or cloud API was involved. Host load varied, including concurrent tests on Mac. These samples describe the local paths only.

[Runtime source](https://github.com/SingularityX-Evolution/hybridbox/tree/6002606839f33a3a9d71a2ec653ffbcbfa961df7) identifies the resulting code. Binaries used temporary phase probes and a private Linux helper policy path. A final guard validating the format of the kernel seal was tightened after sampling. Earlier builds in the same investigation supplied some snapshot runs, with the same snapshot and guest code. The archive excludes the driver, raw host logs, temporary keys and ciphertext.

- Linux used Debian 13, 30 logical CPUs, 237087236 KiB RAM, nested KVM, Firecracker v1.17.0, Jailer, all-thread seccomp, cgroup v2, a dedicated network namespace and default-drop nftables. Both 4 GiB root images used the same [pinned kernel](../../../images/manifest.json) with OverlayFS built in. The CoW image includes the [seed installer](../../../images/cow/install.sh). SSH service was enabled and cloud-init and socket activation were disabled.
- Mac used Apple M3 Ultra, 32 logical CPUs, 512 GiB RAM, macOS 15.6.1, APFS, Lima 2.2.1, Apple Virtualization and the offline Seatbelt profile. The template was created before sampling.

| Boot artifact | SHA-256 |
| --- | --- |
| Linux copy root | `07872cc38e4ee854207351d535b16b3959d35b64d9455bad363b3f1a6ab80583` |
| Linux overlay root | `c9c0282fd880e0fbc2b0eea1039cbc4f65c1fe1ed07bb170782bd3c3473e901b` |
| Linux common kernel | `92bb4135eeb8807ca45b35ba77cb9e206f7be661b8b30dba19f480350c4b83d7` |
| Mac Ubuntu arm64 cloud image | `1d6bffe64b848468ac97f821d369a4846d983de1800ccf6b5ec8853e85cefc55` |

### Sampling procedure

1. Require runtime and network isolation probes to pass. Select copy, Linux `overlay-ro` or Mac `reflink` and reject fallback. Run copy, CoW and claim in that order three times on each host. Time `Create` until running and ready with the requested ID and a nonempty boot ID. Stop and delete outside the timed call.
2. Configure one blank VM, check readiness every 30 ms, then time `ClaimWarmVM` through a confirmed hit and ready identity. Discard each claimed guest. The [lifecycle smoke command](../../../cmd/sbx-runtime-smoke/main.go) measures a restart on Mac. A restart cannot substitute for a claim.
3. Use fresh Linux overlay and Mac copy guests for each transfer. Write twenty random files in `/workspace` and a harmless marker in `/run/sbx-secrets` on tmpfs. Stream `ExportWorkspaceTree` into [snapshot.Export](../../../internal/snapshot/engine.go) with default FastCDC sizes of 256 KiB minimum, 1 MiB average and 4 MiB maximum. Flip the high bit in every byte of the first file. Export again using the verified parent manifest. This file-aligned workload favors reuse. Count newly uploaded encrypted chunk bytes at the local object writer, excluding manifests and transport overhead. Divide by 20971520 logical bytes.
4. Sign each child record, wrap primary and ancestor data keys and transfer encrypted objects over SSH with temporary keys delivered separately. Restore with `VerifyExport` into a fresh guest. Recompute `CanonicalTreeSHA256` from a new scan of metadata and ordered chunk hashes, require exactly twenty matching files and verify the marker is absent. This tests workspace portability only.

## Replay the archived evidence

Run the [validator](../../../scripts/benchmarks/m2_benchmark.py) at the repository root. Both commands exited **0**. The gate compares unrounded values using linearly interpolated percentiles. The required targets are at least 50% lower median startup time, claim p95 below 1,500 ms and new uploads under 15% for a 5% change, with verified restores in both directions.

```sh
root=docs/benchmarks/v0.2-hardware
out=$(mktemp -d)
for host in . mac-vz; do
  python3 scripts/benchmarks/m2_benchmark.py --mode hardware \
    --input-json "$root/$host/sanitized-evidence.json" --format both --output-dir "$out/$host"
done
```

Each report includes the same six transfers and all three startup samples per path. The validator accepts one set of snapshot counters per invocation. The published reports use run 1. To repeat the other checks, set `snapshot_dedup` to each successive entry of `snapshot_dedup_rounds` in a temporary input and run the same command. Both additional runs per host also exited **0**. Compare reports excluding the generation timestamp. Replaying archived evidence does not start new VMs.
