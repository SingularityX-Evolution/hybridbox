# Hybridbox Block Device Service (BDS) Architecture

**Status** — Managed workspaces use one ext4 volume at `/dev/vdb` on
Linux Firecracker and macOS 14+ Apple silicon. The [engine](../internal/bds)
uses only the Go standard library. Ordinary disks, filesystem plugins and
control schema 3 remain unchanged. Guest images must match their runtime
and architecture even when a data volume moves between architectures.

The build and verification scripts check the production and test dependency
graphs of `internal/bds` on the host and with cgo disabled for Linux
amd64 and arm64, Darwin arm64 and Windows amd64.
The engine may import the Go standard library and its own subpackages.
Control-plane and runtime integrations stay outside that boundary.
The lightweight CLI talks to the volume API without linking the engine.

The volume selects one of two barrier contracts. Publication additionally
requires a successful head transaction at the authoritative store.

| Successful operation | What survives | Recovery source |
| --- | --- | --- |
| Ordinary WRITE or TRIM | Visible to subsequent reads. A crash may discard a suffix. | Any intact consecutive WAL prefix |
| FUA or FLUSH, `local_wal` (default) | All covered mutations on the original intact storage | Published root plus validated local WAL |
| FUA or FLUSH, `replicated_wal` | All covered mutations after loss of the writer host | Root, linked recovery objects and the same-site replica tail |
| Background log publication | The consecutive prefix through the confirmed recovery sequence | Published root and the linked recovery objects |
| Seal | The frozen high-water mark on a different host, subject to backend durability | Authoritative manifest and its immutable objects |

The memory backend loses its objects on process exit. A local directory backend
shares its filesystem's failure domain. A deployment promising survival of host
loss must place the object store and head authority in independent failure
domains. Both modes assume filesystems and devices honor sync and atomic
rename. An application-consistent snapshot additionally needs a
guest quiesce protocol.

## 1. Protocol and barrier chain

```mermaid
flowchart TD
    A["Application fsync → ext4 journal and barriers"] --> B["virtio-blk"]
    B --> C["Linux · Firecracker Writeback → host fsync → kernel NBD"]
    B --> D["macOS 14+ · Virtualization.framework NBD attachment"]
    C --> E["Host NBD server · one bound volume"]
    D --> E
    E --> F["Ordered WRITE / TRIM → local WAL and page offsets"]
    F --> G["FUA or FLUSH → sync WAL and witness"]
    G -->|local_wal| A1["Guest acknowledgement"]
    G -->|replicated_wal| P["Append and sync on same-site receiver"]
    P --> A1
    A1 -.-> L["Background worker → verified log objects → advance recovery tip"]
    G --> H["Seal or AutoSeal → inline root or segments and full extent index"]
    H --> I["Verify objects → epoch, parent and tip CAS → retire covered data"]
    L --> K
    E --> J["READ → hot pages or WAL → pinned index → verified range GET"]
    J --> M["Optional local object cache"]
    M --> K["S3 or R2 data plane"]
    H --> K
```

On Linux, use [Firecracker Writeback](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/block.md#caching-strategy)
to advertise virtio flush and issue a host sync on the backing block device.
Trace the call through the host block layer to the NBD server before enabling
this durability class. The I/O engine selection alone cannot establish that
a guest barrier reached storage. On macOS 14 and later,
[VZNetworkBlockDeviceStorageDeviceAttachment](https://developer.apple.com/documentation/virtualization/vznetworkblockdevicestoragedeviceattachment)
uses full synchronization and a 30-second timeout. Build the pinned Lima
release with `scripts/build-lima-darwin.sh OUTPUT_DIRECTORY`. Its ad-hoc
signature requests only virtualization. The adapter requires the exact
`limactl --hbx-vz-nbd` response `hbx-vz-nbd-v1`. Each cold launch adds
one IPv4 loopback destination port to its existing Seatbelt policy.

### Wire contract

[ServeConn](../internal/bds/nbd.go) takes ownership of an already connected
stream and follows the [NBD protocol](https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md).
The Linux bridge authenticates peers before handing over a stream. On
macOS, `ListenNBD` binds only to `127.0.0.1:0` and generates a fresh
128-bit export token. Never log or persist its URL. The listener requires
the token for INFO, GO and EXPORT_NAME, refuses LIST and closes on lease
loss. Only an authenticated transition to transmission can replace a writer.
It cancels, closes and joins the previous loop before acknowledging the next.

- Fixed newstyle advertises `NBDMAGIC`, `IHAVEOPT`, fixed newstyle and
  no-zeroes. On the private Linux stream `NBD_OPT_EXPORT_NAME` accepts the empty name or the bound
  `VolumeID` and honors the client's padding choice. `NBD_OPT_INFO` and
  `NBD_OPT_GO` return export information, optional block sizes and ACK.
  `NBD_OPT_ABORT` terminates negotiation. Unsupported options receive an
  error. Only simple transmission replies are used.
- The transmission flags are `NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH |
  NBD_FLAG_SEND_FUA | NBD_FLAG_SEND_TRIM`. The minimum request unit is one
  byte on a private stream and 512 bytes on loopback, preferred alignment is 4 KiB and the maximum request is 32 MiB.
  The export size is a positive multiple of 4 KiB. Check `length <= size -
  offset` after validating the offset to avoid unsigned overflow.
- Process commands in wire order. Writers and flush barriers share one
  admission lock, including across a partial-page read-modify-write.
  Reads release the volume lock during remote I/O. If a mutation overlaps
  a multi-page read, the reader reapplies the newer WAL pages under the
  shared lock. If publication also changed the root, the reader retries
  against the current generation. The server echoes the request cookie.
  Oversized options above 1 MiB and oversized WRITE bodies cause a hard
  disconnect before allocation. Consume bounded invalid WRITE payloads
  before parsing another header. DISC has no reply or implicit seal.
- `NBD_CMD_READ` returns a complete payload or an error. `NBD_CMD_WRITE`
  and `NBD_CMD_TRIM` each form one WAL frame. A full-page discard reads
  back as zero. Partial discards preserve both edges. With
  `NBD_CMD_FLAG_FUA`, wait for the configured durability barrier before replying.
  This export uses a stricter profile than the [NBD command flags
  specification](https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md#command-flags).
  READ with FUA returns EINVAL, DISC requires zero flags, and FLUSH
  accepts FUA. Clients that set FUA on every request are incompatible.
  `NBD_CMD_FLUSH` captures the current sequence under the same lock and
  waits for that entire prefix. A rejected admission is reported again by
  the next FLUSH. WAL append and sync failures stop further I/O until
  recovery. Invalid wire requests never enter the WAL.

### Linux kernel and Firecracker attachment

[AttachKernel](../internal/bds/kernel_linux.go) requires a fenced mount
and the host initial PID namespace so thread IDs match `/sys/block/nbdX/pid`.
Both host policy and [attachment](../internal/bds/kernel.go) validate the
entire slot list (0 through 65535) before opening the first device.
The driver locks a separate slot file and the device,
checks its block identity against sysfs, and skips active or busy slots.
A private Unix socketpair completes fixed newstyle negotiation before
`NBD_SET_SOCK`. Only successful binding grants teardown rights. Configure
4 KiB blocks, the negotiated flags and a request timeout (local default 30 seconds,
maximum five minutes). A pinned OS thread runs `NBD_DO_IT`. Check its thread
ID against the published kernel pid. Cancellation, server loss or kernel
exit initiates idempotent teardown. Disconnect, clear the socket, drain the
server and ioctl, close the device, then check the pid under the separate
lock. A stuck pid or unfinished worker is an error. Never force-clear a
foreign device. Other operating systems reject attachment.

Remote Firecracker volumes use a 60-second kernel request timeout. After
binding the verified slot, the helper limits requests to the larger of
16 KiB and one native page, subject to the existing limit, and disables
host read-ahead. It checks the limits again after capacity publication.
A receipt in the run directory preserves the original limits for the next
socket owner if a worker dies before restoring them. Partition discovery on
a stock NBD module can still generate real reads.
A failed or missing worker prevents readiness. When deleting crashed remote
compute, the host requires a dead VMM, an unlocked session outside publication
and an idle verified device. A pre-attach receipt rules out device ownership.
An interrupted attach without a device number requires all eligible slots
to be idle. An abandoned seal also requires an inactive agent bridge and
a marker older than the sealing budget plus five seconds.
Deletion does not publish data or release a lease.
Use explicit fence recovery for an unsealed volume.

Both the BDS server and Linux NBD support `NBD_CMD_TRIM`. Firecracker v1.17.0
does not advertise `VIRTIO_BLK_F_DISCARD` to the guest. The guest reports
`discard_max_bytes = 0`, so guest `fstrim` is unsupported on that version.

The [Linux 6.12 driver](https://github.com/torvalds/linux/blob/v6.12/drivers/block/nbd.c)
maps flush and discard requests to FLUSH and TRIM, forwards `REQ_FUA` in
the upper flags word and constructs a zero-flag DISC. Its
[UAPI](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/nbd.h)
uses bit 16 for FUA. Preserve the strict READ and DISC rules above. The
driver forwards FUA based on the request flags, so a synthetic READ with
FUA still fails. Verify actual request traces on the deployment kernel.

The existing privileged host helper handles one JSON request and exits.
For a local disk, a root-owned `bds_volumes` entry keyed by sandbox ID enables the
[driver](../internal/runtime/firecracker/bds.go). Bind `owner`, `project`,
`work_disk_id`, a 4 KiB-aligned byte `size`, approved `slots` and optional
`seal_on_stop`. Require cold launch and a preloaded kernel NBD module.
Install the [private child](../cmd/sbx-firecracker-helper/main.go) as
`/usr/local/libexec/sbx-firecracker-helper` under root ownership outside
the agent's sudo policy. Pin its lowercase SHA-256 in the root host
configuration as `bds_helper_sha256`. The host checks the open executable,
records the verified digest in `bds.state.sha256`, and executes through
the inherited descriptor. A missing or stale pin prevents startup. The
Linux amd64 and arm64 binaries, their manifest hashes and their local
build aliases come from the same stamped build as the host helper.
The release contains 14 binaries plus the manifest and checksums.
Only the host policy selects device slots. The child inherits a session lock and a descriptor
for the verified VMM process. Before reporting any result, it checks the
inherited lock against the state inode, confirms exclusive ownership and
rechecks host policy and VMM identity. Every `bds.state.result` rename is
followed by a directory sync. The child checks the host path and temporary
jail node against the complete device number from the locked descriptor
(NBD major 43 and exact minor). It submits an extra rate-limited `/drives/bds_data` with
`cache_type: "Writeback"`, `is_root_device: false` and
`is_read_only: false`, then unlinks the node. Local drives preserve the existing file-backed
rootfs, workspace and overlay drive order.

The target barrier chain is **guest ext4 fsync → virtio-blk FLUSH →
Firecracker Writeback host fsync → kernel NBD FLUSH → WAL sync →
200-byte witness sync and directory sync → replica sync when configured
→ ACK**. A plain WRITE may still
be buffered. Trace this chain before claiming guest durability. VMM exit
also covers launch rollback and forced stops. Disconnect the NBD device,
optionally seal after successful teardown and always close the volume.
A failed or abandoned worker leaves a marker requiring reconciliation.
Local containment and NBD disconnect retain a 15-second cleanup budget.
Only after disconnect succeeds may the child write a durable `sealing`
marker. The parent then grants one separate wait for publication. Set
`seal_timeout_seconds` to 45 through 60 seconds, default 55. The child
uses that budget for upload, readback and head CAS even when the launch
context was canceled. The parent allows one additional second for the
final marker and lock release. A timeout never implies successful handoff.

### Remote sandbox attachment

By default `hbx control serve` reuses the snapshot bucket, region, endpoint
and snapshot or AWS credentials. Without a bucket it uses a private
`<state>/bds-objects` directory. Conditional uploads use content digests,
an atomic rename and read-back verification. All object keys stay under
`bds/<project>/<volume-id>/`. Only the controller holds storage credentials.
Use `--disable-bds` to turn off automatic selection. An explicit
`--bds-config` takes precedence and points to a private regular JSON file
with `Endpoint` (HTTPS), `Region`, `Bucket`, `PathStyle` and a `Credentials`
object with `AccessKey`, `SecretKey` and optional `SessionToken`.

The Linux release includes the Firecracker helper. Installation pins its
digest and defaults to slots 0 through 15 in the root-owned host policy.
The agent and VMM need distinct user IDs. A local `bds_volumes` policy
cannot be combined with a remote workspace.

Use `hbx create --volume "$volume_id" --egress offline --node "$node"`
with a compatible environment. The equivalent create field is `volume_id`.
Control checks owner, project, readiness, runtime, architecture and capability
in the create or start transaction. It reserves the next epoch on the sandbox
so a duplicate command cannot acquire another run's lease. The claim advances
the catalog counter. Volume launches bypass warm guests and use a private
system disk. Firecracker validates the image's workspace entry and disables
automatic mounting in the private copy. Both drivers attach the managed
volume immediately after rootfs. There is no second local workspace disk.

The pinned guest channel checks the device capacity and mounts `/dev/vdb`
as ext4 at `/workspace` with `nodev,nosuid` and owner `sbx:sbx`. A one-time
format is allowed only on a new first claim with no published root or
sequence, no ext4 magic at byte 1080, no detected signature and an all-zero
first 4096 bytes. A failed probe or mount fails launch. Existing data is
never reformatted on mount failure. Files and Type A snapshots continue to
use the same path. A Type A snapshot contains the workspace tree, while a
volume handoff preserves the entire ext4 device.

On macOS, stop waits for the VMM and host agent to exit, retires the
listener and drains all connections before sealing. The local stop budget
is 15 seconds and remote publication has 55 seconds. A verified manifest
CAS and release allow retirement of the local WAL. Loss of authority
leaves unsealed evidence and cannot report a clean handoff.

The agent serves NBD and owns the per-epoch WAL, mTLS identity and renewer.
The verified root child and agent authenticate both ends of two ephemeral
Linux abstract Unix sockets using peer UID and PID checks. The first binds
the sandbox, project, volume and work disk and carries the shutdown result.
The second enters NBD transmission mode before kernel attachment. No key or
access URL is copied to the jail or host helper. After VMM exit the child
syncs the pinned block device, disconnects the kernel and requests handoff. The agent joins the NBD loop,
rejects further mutations, flushes, seals, verifies publication, closes the
WAL and sends a root-checked release. Only a confirmed release yields a
successful reply to the child. Remote publication uses a separate 55-second
budget. A missing reply or unexpected worker exit requires reconciliation.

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
| Prefix | 24 | ASCII `BDS1`, sequence u64, first page u64, page count u32 |
| Header hash | 32 | Hash of volume key, epoch u64, size u64, previous chain hash and prefix in that order |
| Payload | count × 4,096 | New page images in ascending order |
| Commit trailer | 32 | Hash of prefix, header hash and payload. Also the chain value for this sequence. |

The separate header hash protects the length before the recovery code trusts
it. An unaligned maximum request may touch 8,193 pages. The zero chain
identifies genesis. Each generation is named by the 16-digit hexadecimal
base sequence followed by `.wal`.

The 200-byte `witness` contains, in order, ASCII `BDSWAL01`, volume key,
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

### Hash-Chained WAL Micro-Segments

The [uploader](../internal/bds/shipping.go) runs once per mounted volume
when its authority supports `RecoveryStore`. It wakes every 1.5 seconds or
when a local barrier leaves at least 2 MiB of unshipped WAL bytes. Idle
volumes upload nothing. Eligibility requires a durable witness and, in replicated mode, a
matching replica acknowledgement.
An unsynced suffix remains local. A notification is nonblocking, including
when the worker is already busy. Slow object storage can widen the recovery
window beyond the normal 1–3 second target. Measure publication lag and
throughput on the intended storage before promising a recovery objective.
The local-only Firecracker drive explicitly disables the uploader because
its directory store and WAL share the same host. Managed volumes use the
agent settings below.

| Engine option | Managed agent flag | Meaning |
| --- | --- | --- |
| `MicroSegmentInterval` | `--bds-wal-upload-interval` | Nil selects 1.5 seconds. Explicit zero disables new background uploads. |
| `MicroSegmentBytes` | `--bds-wal-segment-bytes` | Encoded object ceiling, 1–4 MiB inclusive. Default 2 MiB. |
| `MaxMicroSegments` | `--bds-wal-segment-limit` | Consolidate at 1–64 objects. Default 64. |

The [recovery format](../internal/bds/recovery.go) uses big-endian integers.
The object address is SHA-256 of the entire encoding. The header starts
with `BDSWSEG1`, a 32-byte volume key, volume size and writer epoch (u64),
one-based object number (u32), first and last WAL sequences (u64) and a
32-byte `PrevChainDigest`. The first link must equal the current root
(including the zero genesis root). Each later link must equal the immediately
preceding object address. Three u32 fields give the fragmented frame size,
fragment offset and payload length. A CRC32C over header and payload ends
each object. The complete envelope adds 124 bytes.

Each encoded frame carries sequence and first page (u64), page count
(u32), consecutive page images and CRC32C over those fields. Zero images
retain TRIM semantics. Normal objects hold one or more whole frames and
set the two fragment fields to zero. A single oversized request occupies
a consecutive group of objects for that sequence. Byte offsets must start
at zero and cover the frame exactly once. Only one head transaction can
expose the entire group. A missing final fragment fails recovery. Frame
sequences advance by exactly one across complete frames and groups.

The worker takes `sealMu` to pin the WAL file and briefly takes `mu` to
copy the stable boundary, base, tip and byte offset. It reads and checks
the original `BDS1` frames, uploads immutable objects and advances the
head without holding `mu`. A full Seal, AutoSeal or Compact uses the same
publication lock. The upload loop releases that lock before requesting
consolidation. New writes and local barriers can proceed during network
I/O. An epoch conflict fences the old mount. Raw Close cancels the shared
I/O context and joins the worker before closing the WAL. A timed-out
SealAndClose cancels the same context before waiting for publication.

A head with a recovery suffix stores its source epoch, last sequence,
original WAL commit hash, count and ordered object digests. Native reference
and S3 heads append the two u64 fields, hash, u32 count and 64 digest slots
(unused slots must be zero) to the original manifest fields under the record
checksum. S3 keeps the generation and sweep flag after the manifest. A
local head without a suffix retains its original binary layout. The managed
catalog stores the same information, including only occupied slots, in
the optional `recovery` JSON property. Old rows need no migration.

On open, pin the base index and verify every linked object against the
authoritative store, even if new uploads are disabled. Validate identity,
bounds, ordinal, previous address, sequence continuity, frame CRC32C and
the reconstructed source-epoch WAL commit hash. Reject any incomplete,
reordered or damaged chain. A fresh owner stages the verified frames
under its new epoch, syncs the new file and publishes the witness only
after the full check. A same-epoch remount checks the corresponding
durable local frames byte for byte and preserves the later local suffix.
A new writer consolidates a previous epoch's log before shipping its own
updates. Reaching the count limit or lacking room for an entire fragment
group also triggers a full seal. The same CAS that publishes the covering
root retires the old log. Until then the old root and every linked object
remain live.

### Optional same-site WAL replication

A volume's `durability` is fixed at creation. Old records and omitted
values select `local_wal`. Local barriers use the existing WAL and witness.
They never contact a receiver, even on a configured node. Pending data can
outlive a network outage on this host, subject to local space, lease and
checkpoint limits. Host loss can still lose the interval after the last
successful remote publication.

Select `replicated_wal` for zero loss of **acknowledged barriers** after
loss of the entire writer host, including its NVMe disk. The node needs a
separate durable receiver in the same facility. The receiver, object store
and head authority must survive the writer's failure. This is a two-copy
barrier with a single writer. It provides neither quorum election nor
availability during a partition. An unsynced suffix can disappear. A
committed request whose reply was lost can reappear after recovery.

#### Deployment and admission

Use one trusted administrative domain per receiver. The bearer token
authorizes all volumes in that directory. Provision a randomly generated
token of at least 32 bytes in a private file on the receiver and each
authorized agent. Restrict network access to those agents. A private
directory belongs exclusively to one receiver process. Keep it separate
from the disposable cache and from the writer's WAL. Use a certificate
covering the receiver's DNS name and a separate private key file.

```sh
hbx bds replica --dir "$REPLICA_DIR" --listen 0.0.0.0:8741 \
  --token-file "$TOKEN_FILE" --tls-cert "$CERT_FILE" --tls-key "$KEY_FILE"

hbx --config "$NODE_CONFIG" agent --bds-replica-url https://wal.internal:8741 \
  --bds-replica-token-file "$TOKEN_FILE" --bds-replica-ca "$CA_FILE" \
  --bds-replica-max-rtt 2ms

hbx volume create data --size-bytes 1073741824 --durability replicated_wal
```

The agent flags supplement its usual node configuration. Omitting the CA
file uses system trust roots. The full host build also permits plain HTTP
on literal loopback addresses for local tests. A loopback service on the
writer host shares its failure domain. The client-only build can create
volumes, including `hbx create --bds --durability replicated_wal`, without
linking the receiver or engine.

[Admission](../internal/bds/replica_rpc.go) warms the authenticated
connection and measures three consecutive round trips. All four replies
must identify the same persistent store. The median must be **strictly
below 2 ms** by default. Only the node operator can change the ceiling
with `--bds-replica-max-rtt`. RTT measures network admission, excluding
the initial handshake, and gives no upper bound on disk sync latency.
The managed agent checks before claiming, and the block engine checks at
open. An absent, slow, unauthorized or different store prevents the mount.
A fresh receiver cannot substitute for a missing log.

The catalog persists `durability` and, on the first grant, the verified
`replica_id` in the existing JSON document. Placement requires the
runtime's `bds_replica` capability. Control pins the requested mode on
the sandbox command. The agent sends `X-HBX-BDS-Replica: 1` alongside
`X-HBX-BDS-Recovery: 1` and the store ID. Control requires the node
capability and both versions on the lease and object paths, including
the post-I/O checks. The agent checks the returned mode, store ID and
both versions throughout renewal and handoff. A legacy node or authority
cannot negotiate a weaker mode. Local records retain their existing
wire layouts. Native replicated manifests include the complete recovery
directory (possibly empty) and the 32-byte receiver ID under the record
checksum, so a legacy reader rejects them even before the first append.

#### Group commit and durable fencing

1. An ordinary WRITE or TRIM appends its existing `BDS1` frame locally.
   No replication round trip is required on this path. At FLUSH or FUA
   the writer syncs the local file and atomically replaces the witness.
   It captures the target sequence before releasing both `mu` and
   `admissionMu`.
2. One [group leader](../internal/bds/replication.go) reads the consecutive
   suffix from the last acknowledged position to the latest stable cut.
   It validates local frames before sending a batch. Overlapping callers
   covered by the same round share its acknowledgement. An independent
   idle barrier still checks the live receiver. Batches are bounded to
   4 MiB, except that one larger legal mutation travels alone. A later
   write can proceed while an earlier barrier awaits the network.
3. The [receiver](../internal/bds/replica_log.go) serializes each volume.
   It checks the receiver ID, volume key, size, exact writer epoch, previous
   sequence and hash, every BDS1 header, page range, commit chain, CRC32C
   and final sequence and hash. A retry must match every stored byte.
   A gap, divergent retry or partially overlapping extension fails.
4. The receiver appends sequentially, syncs each affected data file and
   directory, then syncs a replacement `BDSREP01` head, renames it and
   syncs the directory before replying. The reply binds the request nonce,
   store and exact committed tip. The writer rechecks its lease before
   acknowledging the guest. A lost or invalid acknowledgement, receiver
   outage or timeout fails the barrier and isolates the mount. An older
   epoch gets HTTP 409 and irrevocably loses its writer session. NBD
   reports EIO on a usable connection.

The binary `BDSRPC01` protocol uses authenticated POST requests to
`/v1/bds/replica/{probe,fence,append,read,trim}`. Messages have fixed,
SHA-256-checked headers, a payload hash and bounded lengths. Each stored
frame is a verbatim `BDS1` record plus a big-endian CRC32C over its
header, commit trailer and page images, in that order. Zero page images
preserve TRIM. The [private store](../internal/bds/replica_storage.go)
uses `os.Root`, 0700 directories and 0600 files. The checked head selects
the fenced epoch, volume and receiver identities, size, covered and
durable sequence/hash pairs, original remote hash and byte interval.
Bytes beyond the committed end are never replayed.

#### Three-layer recovery and prefix retirement

1. Claim a strictly newer writer epoch on a new host. Verify the published
   `BDSIDX01` or `BDSIDX02` root and replay the complete `BDSWSEG1` chain
   from the origin, bypassing the local object cache. Retain the original
   commit hash and the hash reconstructed under the new epoch.
2. Fence the receiver before reading its tail. Check the remote sequence
   against the retained range and verify any covered prefix left by a lost
   trim notification. A BDS1 hash binds its epoch, so the receiver verifies
   the old stream and re-encodes only the remaining frames into disjoint
   files for the successor, starting at the reconstructed hash. It switches
   the durable head atomically before replying or reclaiming old files.
   Before that switch E1's log remains selected. After it E2 already owns
   a durable copy of every acknowledged E1 frame. E3 can therefore repeat
   recovery even if E2 dies before reading a single byte or publishing
   anything to object storage.
3. Read bounded windows through the exact fenced tip. Check each sequence,
   CRC and hash, append to the local WAL, rebuild dirty-page offsets and
   sync the witness. A same-epoch restart compares the overlap byte for
   byte before retaining a newer local suffix. A missing receiver, witness,
   chunk or frame, an incorrect anchor or a mismatched final hash stops
   the mount. Never substitute zeroes for a missing suffix.
4. The uploader can publish only through the acknowledged replica tip.
   A full Seal, AutoSeal or Compact also replicates its cut before
   publication. Only a successful head transaction permits trimming.
   The receiver advances its covered sequence and hash durably before
   removing whole 4 MiB files. A shared boundary file remains until the
   remaining frames are covered. No live suffix is copied during normal
   trimming. A lost reply is reconciled from the verified origin on the
   next open. The per-volume limit defaults to 512 MiB of outstanding
   data (`--max-bytes`). Allow one boundary file, metadata and space for
   a staged successor during takeover. Exhaustion fails the barrier.

The nested lock order is `sealMu`, then `replication.mu`, then `mu`.
The replica lock pins local file offsets across an append and the local
generation switch. Neither object uploads nor manifest transactions hold
it. A barrier never takes `sealMu`. No replica network call holds `mu`.
Raw Close and a timed-out SealAndClose cancel the shared I/O context
before joining in-flight work. `listenerMu` remains a leaf lock.

### Value-Separated WAL Offset Indexing

The [local write-ahead log](../internal/bds/wal.go) stores full page images.
After the entire frame reaches the file descriptor, the volume records the
latest position of each dirty page. The 16-byte value holds an 8-byte frame
offset, a 4-byte CRC32C and two 2-byte fields for the page slot and frame
page count. A spare count bit marks a zero page, including a full TRIM.
The logical page number is a separate 8-byte map key. At 4,096 entries,
`TestWALIndexFootprint` measured approximately 53 bytes per position
including the key and Go map storage on Go 1.27.2, Darwin arm64. Map
occupancy and allocator behavior affect this figure.

This index is volatile. Replay verifies the existing SHA-256 chain and
recreates positions and checksums from the original frames. No sidecar
or format change is required. A cache miss reads the selected 4 KiB page,
frame header and commit trailer by offset. The reader checks the logical
page, count, zero marker and CRC32C over those three pieces. Partial writes
and partial discards use this same path to recover untouched bytes. Seal
and Compact check the WAL even for resident pages. A short read or damaged
page stops I/O and preserves the log for recovery. Eviction never advances
the durability boundary. FUA and FLUSH still sync the WAL and witness.

### Pressure and eviction

`Options.CachePages` defaults to 32,768 pages (128 MiB of page data).
The [cache](../internal/bds/cache.go) keeps recently written pages and
clean remote pages in separate least-recently-used lists with one shared
limit. New dirty values and verified read windows evict old clean pages
first, then the coldest WAL-backed values. The cache reserves space for a
window as a batch so its pages do not immediately evict each other.
Only the position remains for an evicted dirty page. Zero pages need no
resident value. A read can also consume a verified range larger than
the cache directly from its transfer buffer. Index metadata,
in-flight requests and temporary packing buffers use additional memory.

`AutoSeal` checks the existing dirty count plus all incoming pages and
the projected WAL size. If either would exceed its three-quarter threshold
and there are pending writes, it publishes the prior prefix before appending.
A single admissible request can span more pages than the hot cache. An
already empty discard needs no frame on this path. A failed checkpoint
preserves the WAL and fails the incoming mutation.

With or without automatic publication, the full index capacity, active WAL
limit (default 256 MiB) and optional `MinFreeBytes` reserve remain hard
admission limits. Exceeding one returns `ENOSPC`. Leave room for a second
WAL generation, temporary metadata and filesystem overhead. A free-space
check is advisory. A subsequent storage failure stops the mount.

## 3. Immutable segments and persistent extent index

[ObjectBackend](../internal/bds/object.go) exposes `PutImmutable`, `Head` and
`GetRange` plus authoritative manifest operations. Store bytes under the
SHA-256 of the complete object. An existing key may be reused only for the
same content. Scope storage access and deduplication to a trusted tenant
boundary. The reference stores assume a single trusted namespace.

| Object | Binary layout |
| --- | --- |
| Segment | ASCII `BDSSEG01`, chunk count u32, then 1–256 fixed 4 KiB chunks |
| Root index header | ASCII `BDSIDX01`, volume key, size u64, publishing epoch u64, high sequence u64, parent root, high chain, entry count u32 |
| Index entry | Logical page u64, one-based slot u32, segment hash, chunk hash |
| Inline root | ASCII `BDSIDX02`, same remaining header and entries, followed by the verified inline tail |
| Recovery log | ASCII `BDSWSEG1`, linked header and frame payload, CRC32C |
| Reference manifest | Volume key, size u64, current writer epoch u64, root hash, optional recovery head and receiver ID, SHA-256 of preceding fields |

Each index is a complete sparse map with strictly increasing page numbers.
The parent hash records ancestry. Reads never traverse it. An absent entry
in a validated full map means an untouched zero page. A slot of zero with
both digests zero explicitly shadows previous contents. Any other malformed
entry rejects the mount. An empty base root can still have a recovery suffix.
The 132-byte header and 76-byte entries allow 883,009 distinct indexed pages
under the 64 MiB object cap, including tombstones. This limits the reference
format to about 3.37 GiB of densely touched space. Larger volumes need a
paged index before production use.

### Inline Tiny-Delta Seal

Seal and AutoSeal first subtract overwritten inline values, then count
the remaining inline pages and the new nonzero dirty pages. With fewer
than 16 live values and room under the 64 MiB root limit, one root PUT
publishes the whole change. TRIMs add only ordinary tombstones. Every
dirty value, including a tombstone, still passes the WAL readback checks.
A cold open verifies all inline pages with the root. Accessing them needs
no additional data GET.

A root carrying values uses `BDSIDX02`. The header and sorted entries
have the same widths as version 1. Slot `0xffffffff` requires a zero
segment address and a valid page hash. The tail contains one 4 KiB page
per such entry, in entry order, with no padding. The decoder checks
the exact length, each digest and the strict 64 KiB upper bound. A value
is never inferred from a missing page. At 16 pages, on root space
pressure or during Compact, pack the retained inline values and changed
data into ordinary `BDSSEG01` segments. A root without inline values uses
`BDSIDX01`. Readers accept both versions. `Options.DisableInline` or
`--bds-classic-roots` on the agent writes classic roots for older readers.

### Verified local object cache

[OpenDiskCache](../internal/bds/disk_cache.go) opens one dedicated private
directory. Use the same handle in `Options.DiskCache` for trusted volumes
sharing an immutable namespace, or use `Wrap(backend, scope)` to isolate
namespaces under a shared byte budget. The agent scopes entries by node
and volume. The controller scopes them by project and volume. An object
address alone never grants access to another scope.

Both `hbx agent` and `hbx control serve` accept `--bds-cache-dir`,
`--bds-cache-bytes` and `--bds-cache-object-bytes`. Omitting the directory
or setting a nonpositive total budget returns the original backend. The
per-object limit defaults to 8 MiB and cannot exceed the total budget or
the engine's object limit. The budget counts encoded file bytes. Reserve
additional space for filesystem allocation and metadata. Keep this
directory separate from WAL directories and durable object prefixes.

The cache owner holds an exclusive directory lock. It accepts only private
directories (0700), regular cache files (0600) and canonical digest names.
String keys use `sha256:` followed by exactly 64 lowercase hexadecimal
digits. On startup it removes abandoned staging files and corrupt entries,
checks each full object digest and rebuilds the least-recently-used order
from modification times. A local hit moves its entry to the front.

[TieredBackend](../internal/bds/tiered.go) verifies the content hash and
waits for the upstream immutable PUT before caching a copy. Eviction makes
room before staging a write. A same-directory temporary file is synced
and checked before atomic rename. Disk cache failures leave the upstream
result intact. Whole reads verify SHA-256. Range hits use `ReadAt` for
only the enclosing 4 KiB blocks, checking hashes derived from the verified
full object. The returned interval and total length still undergo index
validation. Any failed local read discards the entry and retries upstream.
Concurrent cacheable misses share a fill. Over-limit objects use bounded
upstream ranges. If the authoritative bytes also fail verification, the
guest receives EIO.

Head checks and publication readback always reach the authoritative store.
The proxy propagates the verification request with `Cache-Control: no-cache`.
Both cached and uncached object operations remain inside the controller's
initial and final lease checks. The local copy is disposable at any time.

### S3 and R2 storage

[NewS3Backend](../internal/bds/s3.go) takes an HTTPS endpoint, region
(including R2's `auto`), bucket, prefix and path-style or virtual-hosted
addressing. Use path-style addressing for IP literals or dotted bucket
names. The signed and transmitted host is lowercase and omits port 443.
Explicit ports must be decimal integers from 1 to 65535 without leading
zeros. Use one dedicated prefix per native volume. Segments, recovery objects and
indexes use `objects/<sha256>`. Native `head` extends the reference
manifest with a generation and a sweep flag under the record checksum.
Supply static credentials or refresh them per attempt, optionally with a
session token. The client signs the exact escaped path, query, payload hash,
host and operation headers with [SigV4](https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html).
It uses bounded dial, TLS, response and request times, follows no redirects,
and discards transport, credential and server diagnostics. Transient 429
and 5xx responses allow at most three jittered retries under the context
deadline with a capped Retry-After. Read and discard up to 4 KiB of those
error bodies and of 404, 409 and 412 responses before closing to allow
connection reuse. An uncertain DELETE forbids retry.

Immutable PUT includes the exact content length, `X-Amz-Content-Sha256`
and `If-None-Match: *`. On conflict, only a byte-identical verified
readback counts as success. Range GET requires 206 and a single exact
`Content-Range` matching the interval. Whole objects must match the size
from HEAD. Indexed misses validate the returned total against the pinned
segment bounds described below. Read at most the
requested length plus one byte. Reject full-object fallback, wrong totals,
truncation and extra data. A native claim creates conditionally or advances
the epoch under `If-Match`. Publication reads the current ETag, validates
epoch, parent, child and reachable bytes, then replaces that same generation
conditionally. ETags are concurrency tokens. SHA-256 verifies content.

[ManifestStore](../internal/bds/object.go) separates Current, Claim and
CompareAndSwapManifest from blob storage. [OpenRemoteVolume](../internal/agent/volume.go)
binds this interface to authenticated control requests. The control
database owns the head and lease. The object store holds immutable data
and indexes. Delegation disables native GC until the authority can
coordinate pins and deletion.

### Scoped object proxy

The [node adapter](../internal/bds/proxy.go) uses the same pinned mTLS
transport as the catalog. The [controller](../internal/control/volume_objects.go)
accepts only `/v1/nodes/self/volumes/<id>/objects/<sha256>`. It verifies
the certificate, project, node process lease, sandbox binding and live writer
epoch on every request and again before acknowledging storage I/O. Only
the controller builds the prefix `bds/<project>/<volume-id>/`. The digest
must be canonical lowercase hex. Nodes cannot list or delete objects.

HEAD returns the length, or 204 for a verified absence. GET requires one
bounded byte range and returns 206 with the exact bounds and total. PUT
requires a bounded body, a matching SHA-256 and `If-None-Match: *`. A
superseded in-flight upload can leave an unreachable immutable object.
It cannot advance the head. Up to four transfers share the controller
without holding the routing lock during storage I/O. The controller
never forwards upstream headers, signed URLs or bucket diagnostics.

### Index Pinning

A nonempty root contains one complete [sparse map](../internal/bds/index.go).
Opening or recovering a volume checks the root digest, exact length, identity,
generation, entry order and slot bounds before admitting I/O. With the
disk cache disabled, a cold open needs one length probe and one index GET
for a nonempty root, plus any active recovery objects. It fetches no
external page segments. Seal and Compact parse the verified child index and replace the
active map only after publication and the local witness switch. Retired
segments lose their bounds and obsolete cache entries at that switch.

A live slot gives a minimum segment length. Overwrites can retire the last
physical slots, so the highest live slot alone cannot give the original
length. A complete segment readback or the first verified 206 response
fixes the total for that segment in the active index. The total must cover
every live slot and fit a 12-byte header plus 1–256 complete pages. Later
responses must agree. The S3 and scoped proxy transports use the total from
the same range response, avoiding a separate HEAD on each cold miss. The
controller can pass that total through after checking the range and lease.
Generic range calls without an index retain independent size checks.

### Bounded Read-Ahead Coalescing

`Options.ReadAheadBytes` defaults to 256 KiB when nil. A pointer to zero
disables speculation. Other values must be multiples of 4 KiB from 128 KiB
through 1 MiB, inclusive. The window includes the requested page. Starting at
`12 + (slot - 1) * 4096`, scan forward only while both logical pages and
physical slots are consecutive within the same immutable segment. Stop at a
hole, TRIM, dirty page, newer mapping, cache hit or in-flight range.
For example, 64 consecutive 4 KiB cold reads can use a single 256 KiB GET.

Readers reserve all pages in a window before issuing I/O. An overlapping
reader shares the existing request. The HTTP adapter requires a bounded
206 response with the exact interval and length. Each page must match its
own SHA-256 in the pinned index. A failed speculative page stays out of
the cache. A demand for damaged data fails with `NBD_EIO`. Missing data,
a short response or a damaged leading page exhausts the three-attempt
read budget and quarantines the mount. No error can produce a successful
zero fill. Investigate the failure and verify backend health before
remounting. See [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
and the [R2 compatibility matrix](https://developers.cloudflare.com/r2/api/s3/api/).

On return, the reader rechecks every reservation, mapping and WAL override
under the volume lock. Writes and discards invalidate reservations, so an
old response cannot overwrite newer data. A canceled waiter detaches and
the last waiter cancels the request. Closing the volume interrupts all
shared fetches. During a graceful stop, admitted writes can finish until
the caller's deadline.

Writers enter `admissionMu` first. A checkpoint drops `mu` before taking
`sealMu`, which always precedes `mu` during publication. The cache mutex
comes after `mu`. No remote I/O holds the volume or cache mutex.
`listenerMu` remains a leaf lock. Interruption releases it before closing
the listener or waiting for any writer, seal or connection.

## 4. Single-writer fencing and atomic publication

`VolumeID` is a stable identity independent of node, device name or mount
point. The authority serializes every claim and manifest change. Create
requires absence. A cold claim requires the correct size and a strictly
larger, nonzero `WriterEpoch`. It retains the root and recovery suffix. Reopening an
existing WAL requires the exact current epoch. A failed claim or mount
must be reconciled against the authority before retrying because an epoch
may already have advanced.

The reference backend uses a mutex in memory and a directory lock plus
atomic replacement for cooperating local processes. A cloud implementation
must provide a linearizable head service or an equivalent conditional update
of a single record containing epoch, root and recovery metadata. A separate lease
check followed by an unconditional object PUT has a race. Credentials for
uploading immutable blobs must grant no right to replace a manifest or
delete reachable data.

### Project catalog

[Volume records](../internal/protocol/volume.go) live under kind
`bds-volume` in the existing `objects` table. A record starts available,
at epoch and publication sequence zero with an empty genesis root.
Capacity must be a positive multiple of 4 KiB up to 1 TiB. The flat index
still bounds the number of populated pages. The server
generates a stable `vol-` ID and takes the owner and project from the
authenticated actor. Owners and operators may mutate volumes. Viewers
can read within the selected project. The HTTP collection is
`/v1/volumes` and item paths use the ID.

```sh
hbx volume create data --size-bytes 1073741824 --json
hbx volume ls
hbx volume get "$volume_id" --json
hbx volume delete "$volume_id" --yes
```

Delete requires a detached, sealed volume and no remaining non-deleted
sandbox reference. A stopped sandbox retains its reference. Immutable objects
remain subject to retention policy. Recovery is a separate, destructive
decision. First isolate the failed writer and confirm that the loss of
any writes beyond the selected durability boundary is acceptable. Read the current epoch and use
`hbx volume recover-fence "$volume_id" --writer-epoch "$epoch" --yes`.
This posts to `/v1/volumes/<id>/recover-fence`. It requires the matching
expired, unsealed attachment, clears the binding and retains the last
published root, recovery suffix, sequence, epoch, mode and receiver ID.
A delayed recovery cannot revoke a
successor. Expiry alone never enables takeover.

### Node sessions and handoff

The [control handlers](../internal/control/volumes.go) accept POST at
`/v1/nodes/self/volumes/<id>/<action>`. The client certificate identifies
the managed node. Each transaction verifies the stored process instance
and live node lease epoch, then checks the sandbox, owner, project and
node assignment. A revoked sandbox cannot use the disk. The agent declares
support with `X-HBX-BDS-Recovery: 1` so a legacy server can still parse the
JSON claim. A server with a managed object backend advertises
`recovery_version: 1` in its response. Without it a local writer disables the
background worker and writes classic roots. Replicated writers require
both protocol capabilities. A writer lacking version 1
support cannot claim a disk with an active recovery suffix.

The controller checks a proposed publication against the scoped origin
outside the database transaction and dispatcher lock, under the same
four-transfer limit as the object proxy. It revalidates the complete
binding and unchanged root and recovery head inside the final transaction.

| Action | Required evidence and effect |
| --- | --- |
| claim | Supply the next writer epoch for an available or hibernated disk. Control increments its stored counter by exactly one and marks the attachment unsealed. Only a new grant can initialize an empty WAL. An exact live retry returns the head without extending the deadline or permitting another blank WAL. |
| renew | Match the entire live binding. The deadline is at most 15 seconds ahead and never exceeds the current node lease. |
| wal | Match the binding, base root and previous tip. Verify and append a contiguous group of recovery objects without changing the root publication counter. |
| cas | Match the binding, parent root and active recovery tip. Commit a verified child root that covers the recovery suffix, clear the suffix and increment the root publication count atomically. |
| release | Require an empty recovery suffix. After quiesce, FLUSH, verified Seal and local close, supply the exact authoritative root. Clear the attachment and transition to hibernated. A new node must claim a higher epoch. |

The agent subtracts the entire request round trip from the duration
between the two server timestamps. It renews on a monotonic clock while
the session is live, including during publication. A rejection such as
403 or 409 immediately revokes the fence. Transient retries stop at the
existing deadline. Closing without hibernating leaves the attachment
unsealed. A lost CAS response triggers a read through an idempotent claim.
The same live binding and exact candidate head must be confirmed before
checkpointing. An ambiguous result leaves the WAL for reconciliation.

[Cold-wake tests](../internal/control/volumes_test.go) use two enrolled
mTLS identities, a shared immutable object fixture and independent WAL
directories. The first directory is removed after release. Opening the
second session fetches only the index. A hole takes no GET and concurrent
readers of one uncached page share a single verified range request.
PostgreSQL 17 runs the same tests inside `TestPostgresLifecycle`.

### Local lease

[LeaseFence](../internal/bds/lease.go) measures elapsed monotonic time
from construction. Wall time never extends a lease. A same-epoch renewal
must extend the deadline. A higher epoch cancels existing bindings.
An expired or revoked instance cannot be renewed. Revoke also cancels
blocked connections, including negotiation. Strict read checks are the
default on a fenced volume. `AllowStaleReads` relaxes only the read checks.
An existing session can still read after TTL expiry without inheriting
a write deadline. Revocation disconnects it even in this mode. Expiry
before the first WAL write or before witness replacement leaves the
previous data readable after any required tail rollback. Storage errors,
failed truncation and ambiguous manifest CAS still poison the mount.

Check WRITE, TRIM, FLUSH and Seal at admission, before mutation or CAS and
before success. Check again at the NBD reply and limit blocked success
writes to the remaining lease. Already fenced requests cannot enter the
WAL or advance the manifest. Return EIO on a usable stream. Revocation
can instead close the transport before a reply. A sync or conditional PUT
already issued while valid may finish across expiry. Suppress success,
retain recovery evidence and reconcile any ambiguous result. Local
cancellation cannot recall an external commit. The authority must also
fence takeover. Unfenced mounts are available for standalone engine use.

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
    W->>H: Compare volume, epoch, parent and recovery tip, then install child
    alt All predicates still hold
        H-->>W: Published
        W->>L: Persist suffix above S and switch witness
        W->>L: Retire old generation and drop published WAL offsets
    else Stale or unknown outcome
        H-->>W: Conflict or missing acknowledgement
        W->>L: Preserve WAL and reconcile before reuse
    end
```

1. Serialize seals. Under the mutation lock, sync the high-water mark and
   copy the page offsets, extent map, sequence, chain and WAL cut. Keep the
   descriptor open while staging one segment at a time from the frozen
   prefix. Release the mutation lock for packing and remote I/O.
2. Pack dirty nonzero pages in logical order and emit tombstones for zero
   pages. Inline small changes or upload missing segments and the new index. Verify the index digest
   and every referenced segment and chunk, including inherited extents.
   This conservative full verification trades seal bandwidth for a simple
   reachability invariant. Failed uploads or checks leave the WAL intact.
3. Call `CompareAndSwapManifest(VolumeID, WriterEpoch, ExpectedParentRoot,
   NewRoot)` for a root-only publication. With an active recovery log,
   `CompareAndSwapHead` additionally compares the recovery suffix and
   requires the new root sequence to cover the last shipped frame.
   The new index must match the volume, size, publishing epoch and parent.
   The successful CAS is the publication point.
4. Reacquire the mutation lock. Sync a new WAL generation containing every
   frame after the cut, persist its name, atomically switch the witness and
   sync the directory. Retire the prior generation only after the switch.
   Drop positions before the cut and subtract the cut from every surviving
   frame offset under the same lock. This retains later overwrites and
   discards. A lost CAS response or failed local switch requires recovery
   against the authoritative head, including the same offset adjustment.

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

[Compact](../internal/bds/compact.go) uses the Seal cut and serialization
lock. Repack nonzero live pages in logical order, staging at most one
segment of page data. Dirty pages and TRIM tombstones shadow older extents.
Verify all published bytes and use the same epoch and parent CAS. Keep the
post-cut WAL suffix. When only physical packing changes, the sequence and
chain stay fixed. Update the root in the witness without rotating or
unlinking the same WAL filename. Recovery accepts this direct child only
when the base chain matches.

1. **Mark.** `PlanGC` is read-only. Validate every active and explicitly
   retained root index, including references from other heads in a shared
   reference store. Exclude each root, its external segments and every
   verified recovery object, even when the base root is empty. Inline pages
   have no independent object key. Only objects
   strictly older than the configured positive grace period can appear in
   `Candidates`. Include all ancestor snapshots and reader pins in
   `Retain`. Keep this retention set fixed or discard the plan.
2. **Sweep.** Wait another full grace interval after marking. Explicitly
   request at most 1,000 deletions per call. Repeat reachability and age
   checks and require the same object digest and modification time.
   Abort on missing references, corrupt indexes or inventory errors.
   Plans are in memory. Losing a plan restarts both checks.

Reference stores serialize deletion with publication and revalidate
segments inside the CAS transaction. The [S3 collector](../internal/bds/s3_gc.go)
paginates ListObjectsV2 and acquires the observed head generation with
If-Match before deleting. While sweeping, writers fail closed. Unlock
advances the generation again, invalidating pre-sweep ETags. Cancellation
before dispatch or between confirmed deletes triggers a bounded unlock
independent of the caller's deadline. An unknown DELETE outcome leaves
the head locked and returns `ErrSweepPending`. A lost unlock response also
requires checking the head. No automatic lock expiry is safe.

Before calling `S3Backend.ReconcileSweep(ctx, retain...)`, stop the old
collector, confirm that outstanding deletes have settled and supply every
retained root. Recovery verifies the active and retained indexes and all
referenced segments and the active log, then clears the flag and advances the generation
under the locked head's ETag. Missing or corrupt data blocks recovery.
Delegated manifest stores require their own coordination. Provision accurate
object timestamps and grace exceeding reader, retry and lease windows.
Exclude out-of-band deletion and lifecycle rules from this namespace.

Managed Type A workspace snapshots and clones copy guest files. They
hold no independent BDS segment addresses. Their quota and reclamation
scans use a separate object prefix. The managed BDS proxy offers no DELETE
operation. A collector for a delegated catalog must mark both the volume
root and every digest in `recovery.segments` before considering deletion.

### Delivery slices and acceptance gates

| Slice | Scope | Required evidence before advancing |
| --- | --- | --- |
| 1 · Engine | Isolated NBD stream, WAL, bounded cache, full sparse index, two reference stores and fenced seal | Real socket round trips, process kill, randomized torn tails, corruption rejection, concurrency and stale CAS tests |
| 2 · Storage and Linux attachment | Local lease, S3/R2 adapter, compaction, guarded GC and opt-in Firecracker Writeback | Trace guest fsync through the kernel to WAL sync, verify FLUSH/FUA/discard, exercise disconnect and device reuse, recover ext4 after forced stops and measure tail latency |
| 3 · Distributed volumes | Project catalog, writer leases, agent manifest authority, CLI and release assets | Verify lazy cold wake and lost replies in tests. Exercise partition and takeover on real Linux, Firecracker, S3 and R2 before deployment |
| 4A · Sandbox lifecycle | Scoped object proxy, cold launch, NBD handoff, stop and delete | Loopback mTLS and PostgreSQL handoff tests. Live Linux kernel, Firecracker drive order, forced stops and real S3/R2 buckets still require acceptance. |
| 4B · Scale and reclamation | Paged persistent index, versioned format migration, coordinated snapshot pins and fleet GC | Concurrent publish and sweep tests, old-root restores, bounded staging space, fault injection and rollback rehearsal |
| 5A · Managed workspace | Pinned native VZ NBD on macOS 14+ and the same ext4 workspace on Linux | Run the opt-in native cold-boot test and independent kernel and cloud acceptance checks |

Keep the existing disk path available until each platform meets its gates.
User-configured FUSE mounts remain a separate storage plugin concern. This
block device delegates filesystem semantics to the guest.

### Running the engine tests

Run these commands from the repository root on Linux or macOS with the
repository toolchain. The tests use temporary directories and loopback
sockets. They require neither a kernel NBD attachment nor cloud credentials.

```sh
go test -p 2 -parallel 2 -race ./internal/bds/...
go test -p 2 -parallel 2 -race -run 'Test(Tiered|Recovery|Inline|Replica|Volume)' \
  ./internal/bds ./internal/control ./internal/agent
go test -p 2 -parallel 2 -race -count=5 -v \
  -run 'Test(ColdRangeRequests|Pinned|ReadAhead|ReadAcrossWindows|WAL|ConcurrentSeal)' \
  ./internal/bds/...
go test -p 2 -parallel 2 -race -count=50 -timeout=35m \
  -run 'Test(LeaseFence|S3|Compact|Kernel|BDS|NBDCommandFlags)' \
  ./internal/bds/... ./internal/runtime/firecracker/...
```

A process kill validates process recovery. Physical power loss, storage
controller flush semantics, kernel NBD behavior, real object-store failure
modes and native VM attachment require separate experiments.
