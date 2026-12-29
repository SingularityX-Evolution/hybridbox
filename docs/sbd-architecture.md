# Hybridbox Elastic Block Device

**Status** — Slice 1 is an isolated, standard-library Go engine in
[internal/sbd](../internal/sbd). It exports a byte-addressable disk over NBD.
Existing VM disks, filesystem plugins, clients and control-plane schemas are
unchanged. The memory and directory stores are reference implementations.
Cloud storage, VM attachment, lease renewal and garbage collection are future
integration work.

The central contract is the difference between **locally stable** and
**published**. A client can observe three distinct milestones.

| Successful operation | What survives | Recovery source |
| --- | --- | --- |
| Ordinary WRITE or TRIM | Visible to subsequent reads. A crash may discard a suffix. | Any intact consecutive WAL prefix |
| FUA write or FLUSH | All covered mutations on the original intact storage, assuming the filesystem and device honor sync and atomic rename | Published root plus validated local WAL |
| Seal | The frozen high-water mark on a different host, subject to backend durability | Authoritative manifest and its immutable objects |

The memory backend loses its objects on process exit. A local directory backend
shares its filesystem's failure domain. A deployment promising survival of host
loss must place the object store and head authority in independent failure
domains. Until a seal succeeds, losing the WAL medium can lose locally
acknowledged data. An application-consistent snapshot additionally needs a
guest quiesce protocol.

## 1. Protocol and barrier chain

```mermaid
flowchart TD
    A["Application fsync → ext4 journal and barriers"] --> B["virtio-blk"]
    B --> C["Linux · Firecracker Writeback → host fsync → kernel NBD"]
    B --> D["macOS 14+ · Virtualization.framework NBD attachment"]
    C --> E["Host NBD server · one bound volume"]
    D --> E
    E --> F["Ordered WRITE / TRIM → local WAL and dirty pages"]
    F --> G["FUA or FLUSH → sync WAL and witness → local acknowledgement"]
    G --> H["Explicit Seal → immutable segments and full extent index"]
    H --> I["Verify objects → epoch and parent CAS → release covered pins"]
    E --> J["READ → overlay → clean LRU → verified range GET"]
    J --> K["S3 or R2 data plane"]
    H --> K
```

On Linux, use [Firecracker Writeback](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/block.md#caching-strategy)
to advertise virtio flush and issue a host sync on the backing block device.
Trace the call through the host block layer to the NBD server before enabling
this durability class. The I/O engine selection alone cannot establish that
a guest barrier reached storage. On macOS 14 and later,
[VZNetworkBlockDeviceStorageDeviceAttachment](https://developer.apple.com/documentation/virtualization/vznetworkblockdevicestoragedeviceattachment)
provides the NBD client. Its synchronization mode, disconnects and automatic
reconnects require separate acceptance tests. Bind every reconnect to the
original volume and live lease. Reject a stale binding even if the device
number or socket address has been reused.

### Wire contract

[ServeConn](../internal/sbd/nbd.go) takes ownership of an already connected
stream and follows the [NBD protocol](https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md).
The caller supplies transport authentication, access control, deadlines and
a connection limit. The reference engine has no public listener or TLS layer.
Use one private connection per export.

- Fixed newstyle advertises `NBDMAGIC`, `IHAVEOPT`, fixed newstyle and
  no-zeroes. `NBD_OPT_EXPORT_NAME` accepts the empty name or the bound
  `VolumeID` and honors the client's padding choice. `NBD_OPT_INFO` and
  `NBD_OPT_GO` return export information, optional block sizes and ACK.
  `NBD_OPT_ABORT` terminates negotiation. Unsupported options receive an
  error. Only simple transmission replies are used.
- The transmission flags are `NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH |
  NBD_FLAG_SEND_FUA | NBD_FLAG_SEND_TRIM`. The minimum request unit is one
  byte, preferred alignment is 4 KiB and the maximum request is 32 MiB.
  The export size is a positive multiple of 4 KiB. Check `length <= size -
  offset` after validating the offset to avoid unsigned overflow.
- Process commands in wire order. One volume mutation lock covers all
  overlapping ranges, including partial-page read-modify-write. Parallel
  readers hold a shared lock across every page in a request, including
  cold misses. This preserves one snapshot but can delay writers and
  seals. A future multi-queue design must pin the mapping and validate
  its generation before caching a result. The server echoes the request cookie.
  Oversized options above 1 MiB and oversized WRITE bodies cause a hard
  disconnect before allocation. Consume bounded invalid WRITE payloads
  before parsing another header. DISC has no reply or implicit seal.
- `NBD_CMD_READ` returns a complete payload or an error. `NBD_CMD_WRITE`
  and `NBD_CMD_TRIM` each form one WAL frame. A full-page discard reads
  back as zero. Partial discards preserve both edges. With
  `NBD_CMD_FLAG_FUA`, wait for local durability before replying.
  This export uses a stricter profile than the [NBD command flags
  specification](https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md#command-flags).
  READ with FUA returns EINVAL, DISC requires zero flags, and FLUSH
  accepts FUA. Clients that set FUA on every request are incompatible.
  `NBD_CMD_FLUSH` captures the current sequence under the same lock and
  waits for that entire prefix. A rejected admission is reported again by
  the next FLUSH. WAL append and sync failures stop further I/O until
  recovery. Invalid wire requests never enter the WAL.

## 2. Local WAL and bounded cache

Use a pre-created, private directory on a local filesystem with working file
and directory sync, atomic same-directory rename and advisory locks. Keep
this filesystem independent of the exported disk. An exclusive directory
lock spans the mount on Linux and macOS. Unsupported platforms fail closed.
The caller must ensure the directory itself has been durably provisioned.
Never copy a live WAL directory to start another writer.

### Format version 1

All integers are unsigned and big-endian. Hashes are 32 raw SHA-256 bytes.
The volume key is SHA-256 of the exact `VolumeID` bytes. A frame covers
contiguous, fully materialized 4 KiB pages, so replay needs no remote data
reads. All-zero pages become explicit holes. Sequence numbers advance once
per successful append within a lineage. A takeover starts after the last
published sequence and uses a new epoch.

| Frame field | Bytes | Interpretation |
| --- | ---: | --- |
| Prefix | 24 | ASCII `SBD1`, sequence u64, first page u64, page count u32 |
| Header hash | 32 | Hash of volume key, epoch u64, size u64, previous chain hash and prefix in that order |
| Payload | count × 4,096 | New page images in ascending order |
| Commit trailer | 32 | Hash of prefix, header hash and payload. Also the chain value for this sequence. |

The separate header hash protects the length before the recovery code trusts
it. An unaligned maximum request may touch 8,193 pages. The zero chain
identifies genesis. Each generation is named by the 16-digit hexadecimal
base sequence followed by `.wal`.

The 200-byte `witness` contains, in order, ASCII `SBDWAL01`, volume key,
size u64, epoch u64, base root, base sequence u64, base chain, stable
sequence u64, stable chain and a hash over all preceding fields. The stable
sequence can exceed the base. A barrier syncs the WAL first, writes and
syncs a replacement witness, renames it, then syncs the directory before
acknowledging progress. A crash after sync and before acknowledgement can
leave additional valid writes.

### Recovery decisions

1. Check local ownership, witness integrity, volume key, size and epoch
   against the authoritative manifest. An empty directory may claim a new
   epoch. A missing witness in a populated directory is a mount failure.
2. Verify the published root and complete index. Start at the witness base
   and check every consecutive frame, including its page bounds, hash chain
   and stable sequence. Rebuild the overlay from valid frames above the
   published sequence.
3. A physically incomplete last frame beyond the durable prefix can be
   truncated to the preceding boundary and synced. Check the available
   magic, sequence and header hash bytes first. A complete bad trailer,
   internal corruption, missing confirmed frame, sequence gap or mismatched
   checkpoint stops recovery. Never search for another magic value to skip
   damaged data.
4. If the head already advanced, accept only a direct child in the same
   epoch whose sequence lies within the durable prefix and whose chain
   matches the local frame at that sequence. Complete WAL rotation before
   resuming. Refuse divergent history. Keep the original evidence for repair.
5. Only after successful recovery, use the exclusive directory lock to
   reclaim temporary witness and rotation files and WAL generations older
   than the installed base. Cleanup is best effort.

The witness detects truncation even at a valid frame boundary. Checksums
detect accidental corruption. The design assumes trusted local storage and
a non-rollbackable head authority. Simultaneous rollback of the WAL and
witness to an older valid pair requires an external witness to detect.

### Pressure and eviction

A sparse dirty map and a clean least-recently-used list share a default
16,384-page budget (64 MiB of page data). Every dirty page, including a hole,
consumes a slot until a verified root covers it. Overwriting a pinned page
replaces its image. A frozen seal may retain the prior image until it
finishes. Clean misses can be served without caching when all slots are
pinned. Index metadata, temporary I/O buffers and a frozen snapshot require
additional memory.

Before admitting a mutation, check dirty capacity, index capacity, the
active WAL limit (default 256 MiB) and the optional `MinFreeBytes` reserve.
Report `ENOSPC` for capacity rejection. Leave enough disk space for a
second WAL generation, temporary metadata and filesystem overhead. A
free-space check is advisory. A subsequent storage failure stops the mount.
A supervisor must initiate seals before limits are reached, throttle new
writes as pressure rises and preserve the last recoverable generation if
the backend stalls.

## 3. Immutable segments and persistent extent index

[ObjectBackend](../internal/sbd/object.go) exposes `PutImmutable`, `Head` and
`GetRange` plus authoritative manifest operations. Store bytes under the
SHA-256 of the complete object. An existing key may be reused only for the
same content. Scope storage access and deduplication to a trusted tenant
boundary. The reference stores assume a single trusted namespace.

| Object | Binary layout |
| --- | --- |
| Segment | ASCII `SBDSEG01`, chunk count u32, then 1–256 fixed 4 KiB chunks |
| Root index header | ASCII `SBDIDX01`, volume key, size u64, publishing epoch u64, high sequence u64, parent root, high chain, entry count u32 |
| Index entry | Logical page u64, one-based slot u32, segment hash, chunk hash |
| Reference manifest | Volume key, size u64, current writer epoch u64, root hash, SHA-256 of preceding fields |

Each index is a complete sparse map with strictly increasing page numbers.
The parent hash records ancestry. Reads never traverse it. An absent entry
in a validated full map means an untouched zero page. A slot of zero with
both digests zero explicitly shadows previous contents. Any other malformed
entry rejects the mount. The empty root is reserved for a newly created disk.
The 132-byte header and 76-byte entries allow 883,009 distinct indexed pages
under the 64 MiB object cap, including tombstones. This limits the reference
format to about 3.37 GiB of densely touched space. Larger volumes need a
paged index before production use.

### Cold wake

A fresh writer fetches the manifest and verifies the root index. No segment
is required to start serving requests. Resolve each read against the dirty
overlay, the immutable mapping and the clean cache. For a mapped cache miss,
coalesce simultaneous readers of the same page into a single in-flight
operation. Hold the mapping stable through the fetch and verify the exact
length and chunk hash before sharing the result.

For slot `s`, fetch 4,096 bytes starting at `12 + (s - 1) * 4096`. An HTTP
adapter must validate the returned interval, response size and status, and
bound the response body before allocation. See [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
and the [R2 compatibility matrix](https://developers.cloudflare.com/r2/api/s3/api/).
An ETag alone is insufficient for chunk verification. Missing data, a short
response or a bit flip exhausts a budget of three range attempts, returns
`NBD_EIO` and quarantines the mount. No read error may turn into a
successful zero fill. A canceled reader leaves the shared fetch running
until its last waiter cancels. An abandoned fetch cannot populate the
cache or replace a newer request. Investigate a
quarantine and verify backend health before remounting.

## 4. Single-writer fencing and atomic publication

`VolumeID` is a stable identity independent of node, device name or mount
point. The authority serializes every claim and manifest change. Create
requires absence. A cold claim requires the correct size and a strictly
larger, nonzero `WriterEpoch`. It retains the published root. Reopening an
existing WAL requires the exact current epoch. A failed claim or mount
must be reconciled against the authority before retrying because an epoch
may already have advanced.

The reference backend uses a mutex in memory and a directory lock plus
atomic replacement for cooperating local processes. A cloud implementation
must provide a linearizable head service or an equivalent conditional update
of a single record containing **both** epoch and root. A separate lease
check followed by an unconditional object PUT has a race. Credentials for
uploading immutable blobs must grant no right to replace a manifest or
delete reachable data.

### Seal sequence

```mermaid
sequenceDiagram
    participant W as Writer
    participant L as Local WAL
    participant O as Immutable objects
    participant H as Head authority
    W->>L: Freeze and sync through sequence S
    L-->>W: Stable S, chain and byte boundary
    W->>O: Put missing segments and full child index
    Note over W,L: Writes after S continue in the old WAL
    W->>O: Read back index and reachable segments
    W->>H: CAS VolumeID, WriterEpoch, ExpectedParentRoot, NewRoot
    alt Both predicates still hold
        H-->>W: Published
        W->>L: Persist suffix above S and switch witness
        W->>L: Retire old generation and release covered pins
    else Stale or unknown outcome
        H-->>W: Conflict or missing acknowledgement
        W->>L: Preserve WAL and reconcile before reuse
    end
```

1. Serialize seals. Under the mutation lock, sync the high-water mark, retain
   immutable page buffers and copy the mapping, sequence, chain and WAL cut.
   Release the lock for remote I/O.
2. Pack dirty nonzero pages in logical order and emit tombstones for zero
   pages. Upload missing segments and the new index. Verify the index digest
   and every referenced segment and chunk, including inherited extents.
   This conservative full verification trades seal bandwidth for a simple
   reachability invariant. Any upload or verification failure keeps the pins.
3. Call `CompareAndSwapManifest(VolumeID, WriterEpoch, ExpectedParentRoot,
   NewRoot)`. The authority checks identity, epoch and current root together.
   The new index must match the volume, size, publishing epoch and parent.
   The successful CAS is the publication point.
4. Reacquire the mutation lock. Sync a new WAL generation containing every
   frame after the cut, persist its name, atomically switch the witness and
   sync the directory. Retire the prior generation only after the switch.
   Release only pages whose latest sequence is at most the frozen sequence.
   A later overwrite remains pinned. A lost CAS response or failed local
   switch requires recovery against the authoritative head.

For example, writer A holds epoch 1 at root R. Writer B claims epoch 2.
A's CAS now fails even while the head still equals R. After B publishes T,
an attempt with epoch 2 and parent R also fails. A can upload uniquely
addressed orphan objects. Those bytes cannot modify objects used by B or
make a new index visible. A writer with an obsolete lease can still have
local data in flight. Epoch fencing protects publication. Production lease
expiry must also stop local I/O, disconnect the VM and prevent automatic
takeover of an unsealed disk. Planned handoff requires quiesce, FLUSH,
successful Seal, detach and a higher epoch, in that order.

## 5. Reclamation, compaction and integration

### Two-phase remote garbage collection

The first slice never deletes remote objects. A production collector must
coordinate with publication, readers, retained snapshots and in-flight seals.

1. **Mark and quarantine.** Capture a consistent generation of all volume
   heads, retained roots, active reader pins and pending publication leases.
   Trace each complete index and its segment references. Record unreachable
   candidates with the generation and a timestamp. Preserve them through a
   grace period exceeding reader, retry and lease windows. Abort on a
   missing index or incomplete inventory.
2. **Revalidate and sweep.** Recompute reachability against current roots
   and pins. Serialize each deletion decision with the authority so a new
   seal cannot concurrently adopt a doomed object. Require unchanged object
   identity, elapsed grace and absence from both live sets. Record each
   decision and make retries idempotent. Bucket lifecycle rules alone cannot
   enforce these checks.

Compaction rewrites live chunks from fragmented segments into fresh immutable
segments. Rebuild a logically equivalent index, preserve holes and publish
through the same epoch and parent checks under a new checkpoint. A conflict
leaves the new objects eligible for later collection. Keep old objects while
snapshots or readers still reference them. Budget bandwidth separately from
foreground misses and suspend compaction under write pressure.

### Delivery slices and acceptance gates

| Slice | Scope | Required evidence before advancing |
| --- | --- | --- |
| 1 · Engine | Isolated NBD stream, WAL, bounded cache, full sparse index, two reference stores and fenced seal | Real socket round trips, process kill, randomized torn tails, corruption rejection, concurrency and stale CAS tests |
| 2 · Linux attachment | Explicit opt-in for new disks, one private NBD export per VM, restricted device allocation and Firecracker Writeback | Trace guest fsync through the kernel to WAL sync, verify FLUSH/FUA/discard, exercise disconnect and device reuse, recover ext4 after forced stops and measure tail latency |
| 3 · Cloud publication | S3/R2 adapter, scoped credentials, durable lease authority, planned handoff, quota and seal scheduling | Cross-host cold wake with zero eager data reads, lost replies, partition and takeover drills, measured recovery point and range traffic |
| 4 · Scale and reclamation | Paged persistent index, versioned format migration, compaction, two-phase GC and snapshot pins | Concurrent publish and sweep tests, old-root restores, bounded staging space, fault injection and rollback rehearsal |
| 5 · macOS attachment | Native Virtualization.framework NBD client on macOS 14+, common engine and lifecycle controls | Trace barriers and synchronization mode, test sleep, reconnect, stale identity rejection and recovery on native hardware |

Keep the existing disk path available until each platform meets its gates.
User-configured FUSE mounts remain a separate storage plugin concern. This
block device delegates filesystem semantics to the guest.

### Running the engine tests

Run these commands from the repository root on Linux or macOS with the
repository toolchain. The tests use temporary directories and loopback
sockets. They require neither a kernel NBD attachment nor cloud credentials.

```sh
go test -p 4 -parallel 4 -race ./internal/sbd/...
go test -p 4 -parallel 4 -race -count=50 -timeout=35m \
  -run 'TestCrashRecovery|TestConcurrent|TestWriterEpochFence|TestProcessKill|TestColdReadFaults' \
  ./internal/sbd/...
```

A process kill validates process recovery. Physical power loss, storage
controller flush semantics, kernel NBD behavior, real object-store failure
modes and native VM attachment require separate experiments.
