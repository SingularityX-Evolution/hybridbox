// Package bds provides a locally durable sparse block device with explicit
// publication to an immutable object backend. It does not attach a VM.
package bds

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const MaxRequest = 32 << 20

var (
	ErrRange       = errors.New("bds: invalid range or configuration")
	ErrFull        = errors.New("bds: capacity exhausted")
	ErrQuarantined = errors.New("bds: quarantined")
)

// Options selects an exclusive local directory and a remote volume.
// Create is only for first provisioning. A new directory on an existing
// volume requires a strictly newer epoch. Reopen a WAL with its original epoch.
type Options struct {
	Backend              ObjectBackend
	Durability           DurabilityMode // empty selects local_wal
	Replica              *ReplicaClient // required only for replicated_wal, shared and caller-owned
	DiskCache            *DiskCache     // optional shared, caller-owned immutable object cache
	Fence                *LeaseFence    // required for kernel attachment
	AllowStaleReads      bool           // bypass the lease only for reads
	Directory, VolumeID  string
	Size, WriterEpoch    uint64
	Create               bool
	CachePages           int            // zero selects 32768 hot pages (128 MiB), dirty and clean combined
	ReadAheadBytes       *int           // nil selects 256 KiB, zero disables, otherwise page-aligned 128 KiB to 1 MiB
	DisableInline        bool           // write classic BDSIDX01 roots for older readers
	MicroSegmentInterval *time.Duration // nil selects 1.5 s for recovery-capable stores, zero disables
	MicroSegmentBytes    int            // encoded object limit, 1–4 MiB (default 2 MiB)
	MaxMicroSegments     int            // automatically consolidate at this count (default 64)
	AutoSeal             bool           // publish before crossing the dirty page or WAL high-water mark
	MaxWALBytes          int64          // zero selects 256 MiB
	MinFreeBytes         uint64         // optional free-space floor after a WAL append
}

// Volume serializes mutations and permits concurrent reads. Seal serializes
// publication, dropping mu while the backend processes an immutable snapshot.
type Volume struct {
	opts            Options
	ephemeral       *localCheckpoints
	readAheadPages  int
	ioCtx           context.Context // shared fetch lifetime, independent of any one waiter
	stopIO          context.CancelFunc
	listenerMu      sync.Mutex // leaf lock for listener registration and lock-free interruption
	listener        *Listener
	listenerRetired bool
	owner           *os.File
	admissionMu     sync.Mutex // serialize writes (including unlocked readback), flushes and final admission close
	sealMu          sync.Mutex
	mu              sync.RWMutex
	log             wal
	shipping        recoveryLog
	replica         *replication
	root            Digest
	index           index
	coverage        int // distinct pages in the union of the index and overlay
	dirty           map[uint64]walPage
	cache           *cache
	quarantined     atomic.Bool
	closing         bool
	fatal, rejected error
}

func Open(ctx context.Context, o Options) (*Volume, error) {
	return openVolume(ctx, o, nil)
}

func openVolume(ctx context.Context, o Options, root *os.Root) (*Volume, error) {
	if o.Durability == "" {
		o.Durability = LocalWAL
	}
	if o.Durability != LocalWAL && o.Durability != ReplicatedWAL {
		return nil, ErrRange
	}
	if o.CachePages == 0 {
		o.CachePages = (128 << 20) / PageSize
	}
	ahead := 256 << 10
	if o.ReadAheadBytes != nil {
		ahead = *o.ReadAheadBytes
		if ahead != 0 && (ahead < 128<<10 || ahead > 1<<20 || ahead%PageSize != 0) {
			return nil, ErrRange
		}
	}
	if o.MaxWALBytes == 0 {
		o.MaxWALBytes = 256 << 20
	}
	if o.Backend == nil || o.VolumeID == "" || len(o.VolumeID) > 4096 || o.Directory == "" ||
		o.Size == 0 || o.Size%PageSize != 0 || o.WriterEpoch == 0 || o.CachePages < 1 || o.MaxWALBytes < frameOverhead+PageSize {
		return nil, ErrRange
	}
	shipping, err := newRecoveryLog(o)
	if err != nil {
		return nil, err
	}
	ctx, cancel, err := o.guarded(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	var replica *replication
	if o.Durability == ReplicatedWAL {
		if shipping.store == nil {
			return nil, ErrConflict
		}
		id, err := o.Replica.Probe(ctx)
		if err != nil {
			return nil, err
		}
		replica = &replication{request: replicaRequest{Store: id, ID: volumeKey(o.VolumeID), Size: o.Size, Epoch: o.WriterEpoch}}
	}
	dir := fileDir{o.Directory, root}
	owner, err := dir.lock(true)
	if err != nil {
		return nil, err
	}
	o.Backend = o.DiskCache.Wrap(o.Backend, "")
	v := &Volume{opts: o, shipping: shipping, replica: replica, owner: owner, cache: newCache(o.CachePages), dirty: make(map[uint64]walPage),
		readAheadPages: max(1, ahead/PageSize)}
	v.log.dir = dir
	if o.Fence != nil {
		v.log.check = func() error { return o.check(false) }
	}
	err = v.mount(ctx)
	if err == nil {
		err = o.check(false)
	}
	if err != nil {
		if v.log.file != nil {
			v.log.file.Close()
		}
		owner.Close()
		return nil, err
	}
	v.ioCtx, v.stopIO = context.WithCancel(context.Background())
	v.log.reclaim()
	if v.shipping.wake != nil {
		v.notifyUpload()
		go v.uploadLoop()
	}
	return v, nil
}

func (v *Volume) mount(ctx context.Context) error {
	o := v.opts
	base := o.Backend
	for {
		tier, ok := base.(*TieredBackend)
		if !ok {
			break
		}
		base = tier.ObjectBackend
	}
	if b, ok := base.(*ReferenceBackend); ok && b.dir != "" {
		local, err := v.owner.Stat()
		if err != nil {
			return err
		}
		store, err := b.directory().stat(".")
		if err != nil {
			return err
		}
		if os.SameFile(local, store) {
			return ErrRange
		}
		// The directory store takes a blocking advisory lock per transaction.
		// A cache already owning that inode would deadlock the first claim.
		for layer := o.Backend; layer != base; {
			tier := layer.(*TieredBackend)
			if os.SameFile(tier.cache.identity, store) {
				return ErrRange
			}
			layer = tier.ObjectBackend
		}
	}
	s, err := readWitness(v.log.dir)
	fresh := errors.Is(err, os.ErrNotExist)
	var m Manifest
	if fresh {
		// Losing the witness must never silently reinitialize a populated WAL.
		names, e := v.owner.Readdirnames(1)
		if len(names) != 0 || e != io.EOF {
			return ErrCorrupt
		}
		m, err = claimVolume(ctx, o.Backend, o.VolumeID, o.Size, o.WriterEpoch, o.Create, v.replicaID())
	} else {
		if err != nil {
			return err
		}
		if o.Create || s.ID != volumeKey(o.VolumeID) || s.Size != o.Size || s.Epoch != o.WriterEpoch {
			return ErrConflict
		}
		m, err = o.Backend.Current(ctx, o.VolumeID)
	}
	if err != nil {
		return err
	}
	if m.ID != volumeKey(o.VolumeID) || m.Size != o.Size || m.WriterEpoch != o.WriterEpoch || m.ReplicaID != v.replicaID() || m.Durability() != o.Durability {
		return ErrConflict
	}
	if !m.Recovery.Valid(m.WriterEpoch) || (m.Recovery.Count != 0 && v.shipping.store == nil) {
		return ErrCorrupt
	}
	if v.replica != nil {
		ctx = RequireOrigin(ctx)
	}
	v.shipping.head = m.Recovery
	v.root = m.Root
	v.index, err = loadIndex(ctx, o.Backend, m)
	if err != nil {
		return err
	}
	v.coverage = len(v.index.Pages)
	if err = v.mountLocal(ctx, m, s, fresh); err != nil {
		return err
	}
	if v.replica != nil {
		return v.restoreReplica(ctx, fresh)
	}
	return nil
}

func (v *Volume) mountLocal(ctx context.Context, m Manifest, s witness, fresh bool) error {
	o := v.opts
	var err error
	w := &v.log
	if fresh {
		h := v.index.Header
		w.state = witness{Magic: [8]byte([]byte(stateMagic)), ID: m.ID, Size: o.Size, Epoch: o.WriterEpoch, Stable: h.Seq, StableChain: h.Chain}
		w.seq, w.chain = h.Seq, h.Chain
		if m.Recovery.Count != 0 {
			return v.restoreRecovery(ctx, m, true)
		}
		return w.rotate(m.Root, h, 0)
	}
	w.state = s
	if err = w.open(); err != nil {
		return err
	}
	if err = v.replay(); err != nil || m.Recovery.Count == 0 {
		return err
	}
	return v.restoreRecovery(ctx, m, false)
}

func (v *Volume) retireListener(interrupt bool) *Listener {
	v.listenerMu.Lock()
	v.listenerRetired = true
	l := v.listener
	v.listenerMu.Unlock()
	if interrupt && l != nil {
		l.interrupt()
	}
	return l
}

// Close releases local ownership without implicitly flushing or publishing.
func (v *Volume) Close() error {
	v.stopIO()
	if l := v.retireListener(true); l != nil {
		l.Close()
	}
	v.mu.Lock()
	v.closing = true
	v.mu.Unlock()
	if v.ephemeral != nil {
		// Listener closure has stopped all admissions. Retain the WAL
		// lock until even cancelled, shared read-ahead has finished.
		v.ephemeral.fetches.Wait()
	}
	if v.shipping.done != nil {
		<-v.shipping.done
	}
	v.sealMu.Lock()
	defer v.sealMu.Unlock()
	if v.replica != nil {
		v.replica.mu.Lock()
		defer v.replica.mu.Unlock()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.owner == nil {
		return nil
	}
	err := errors.Join(v.log.file.Close(), v.owner.Close())
	v.owner = nil
	return err
}

func (v *Volume) Quarantined() bool { return v.quarantined.Load() }

func (v *Volume) healthy() error {
	if v.owner == nil {
		return os.ErrClosed
	}
	if v.fatal != nil {
		return v.fatal
	}
	if v.Quarantined() {
		return ErrQuarantined
	}
	return nil
}

func (v *Volume) valid(off, n uint64) bool {
	return n > 0 && n <= MaxRequest && off < v.opts.Size && n <= v.opts.Size-off
}

// Read copies the requested range. On error the entire destination is invalid.
func (v *Volume) Read(ctx context.Context, off uint64, dst []byte) error {
	if !v.valid(off, uint64(len(dst))) {
		return ErrRange
	}
	if err := v.opts.check(true); err != nil {
		return err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.healthy(); err != nil {
		return err
	}
	for {
		root, seq, cut := v.root, v.log.seq, v.log.end
		if err := v.readPages(ctx, off, dst, -1); err != nil {
			return err
		}
		if seq == v.log.seq {
			break
		}
		// A write raced a remote miss. While the same generation is
		// installed, patch only the affected pages from its latest WAL
		// positions under the shared lock. Retry across a generation switch.
		if root == v.root {
			if err := v.readPages(ctx, off, dst, cut); err != nil {
				return err
			}
			break
		}
	}
	return v.opts.check(true)
}

// A nonnegative cut selects only new WAL frames and never drops mu.
func (v *Volume) readPages(ctx context.Context, off uint64, dst []byte, cut int64) error {
	var window *flight
	for len(dst) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := off / PageSize
		within := int(off % PageSize)
		n := min(len(dst), PageSize-within)
		out := dst[:n]
		dst = dst[n:]
		off += uint64(n)
		d, dirty := v.dirty[p]
		if cut >= 0 && (!dirty || d.frame < cut) {
			continue
		}
		var data []byte
		var err error
		// Consume a verified range directly even when the entire cache
		// is dirty or the read-ahead window exceeds its capacity.
		if !dirty && window != nil && p-window.first < uint64(len(window.pages)) && v.index.Pages[p] == window.pages[p-window.first] {
			data, err = v.flightPage(window, p)
		} else {
			var f *flight
			data, f, err = v.lookup(ctx, p)
			if f != nil {
				v.mu.RUnlock()
				err = v.wait(ctx, f)
				v.mu.RLock()
				if err != nil {
					return err
				}
				if err = v.healthy(); err != nil {
					return err
				}
				window = f
				data, err = v.flightPage(f, p)
			}
		}
		if err != nil {
			return err
		}
		if data == nil {
			clear(out)
		} else {
			copy(out, data[within:within+n])
		}
	}
	return ctx.Err()
}

func (v *Volume) Write(ctx context.Context, off uint64, data []byte, fua bool) error {
	return v.mutate(ctx, off, uint64(len(data)), data, fua)
}

func (v *Volume) Trim(ctx context.Context, off, n uint64, fua bool) error {
	return v.mutate(ctx, off, n, nil, fua)
}

func (v *Volume) fits(first uint64, count int) bool {
	// A local checkpoint encodes just the changed pages, bounded by its WAL.
	// The whole-disk remote index limit does not apply to the live overlay.
	if v.ephemeral != nil {
		return true
	}
	coverage := v.coverage
	for j := range count {
		p := first + uint64(j)
		if _, ok := v.dirty[p]; !ok {
			if _, indexed := v.index.Pages[p]; !indexed {
				coverage++
			}
		}
	}
	return coverage <= maxEntries
}

var zeroPage [PageSize]byte

// Install only after the entire frame reached the WAL fd and any fence
// rollback is resolved. No page value needs to stay in memory for durability.
func (v *Volume) overlay(f walFrame) {
	c := v.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	count := len(f.data) / PageSize
	for j := range count {
		p := f.first + uint64(j)
		_, dirty := v.dirty[p]
		_, indexed := v.index.Pages[p]
		if !dirty && !indexed {
			v.coverage++
		}
		data := f.data[j*PageSize : (j+1)*PageSize]
		d := f.location(j, data)
		v.dirty[p] = d
		// A late fetch must not refill even if a later seal reuses the
		// exact same content-addressed segment and slot.
		delete(c.loading, p)
		c.clean.remove(p)
		// Avoid retaining a whole request behind one cached subslice.
		if !d.hole() && j >= count-v.opts.CachePages {
			c.putDirty(p, bytes.Clone(data))
		} else {
			c.hot.remove(p)
		}
	}
}

// After the witness switch, keep only the latest positions in the copied
// suffix. An overwrite or TRIM after the cut always wins, including replay
// after a successful remote CAS with a lost local acknowledgement.
func (v *Volume) rebase(cut int64) {
	if cut == 0 {
		return
	}
	suffix := make(map[uint64]walPage)
	for p, d := range v.dirty {
		if d.frame < cut {
			v.cache.hot.remove(p)
			continue
		}
		d.frame -= cut
		suffix[p] = d
	}
	v.dirty = suffix
}

// An online checkpoint must drop mu before entering Seal (sealMu -> mu).
// Keep the incoming mutation ahead of later writes, flushes and final close
// while allowing reads of the previous committed overlay during upload.
func (v *Volume) checkpointBefore(ctx context.Context, count int, frame int64) error {
	o := v.opts
	if !o.AutoSeal || len(v.dirty) == 0 || frame > o.MaxWALBytes {
		return nil
	}
	// Count even overlapping pages conservatively. A single large request
	// may exceed the soft threshold but must still pass the hard limits.
	if len(v.dirty)+count <= o.CachePages-o.CachePages/4 &&
		v.log.end <= o.MaxWALBytes-o.MaxWALBytes/4-frame {
		return nil
	}
	v.mu.Unlock()
	_, err := v.Seal(ctx)
	v.mu.Lock()
	if err != nil {
		return err
	}
	if err = v.healthy(); err != nil {
		return err
	}
	if v.closing {
		return ErrFenced
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return o.check(false)
}

// Formatting a sparse disk can discard its entire address space. Do not
// allocate WAL frames or index tombstones for an already empty range.
// Never skip a discard that overlaps data in either layer.
func (v *Volume) emptyRange(first uint64, count int) bool {
	for j := range count {
		p := first + uint64(j)
		if _, present := v.dirty[p]; present || v.index.Pages[p].Slot != 0 {
			return false
		}
	}
	return true
}

func (v *Volume) mutate(ctx context.Context, off, n uint64, data []byte, fua bool) (err error) {
	if err = v.opts.check(false); err != nil {
		return err
	}
	if !v.valid(off, n) {
		return ErrRange
	}
	round := v.replica.ticket()
	v.admissionMu.Lock()
	v.mu.Lock()
	defer v.finishAdmission(ctx, fua, round, &err)
	if err = v.healthy(); err != nil {
		return err
	}
	if v.closing {
		return ErrFenced
	}
	defer func() {
		// Admission failures are reported once more at the next barrier. WAL
		// failures instead poison the mount so later barriers cannot hide them.
		if err != nil && v.rejected == nil {
			v.rejected = err
		}
	}()
	first := off / PageSize
	count := int((off+n-1)/PageSize-first) + 1
	if v.opts.AutoSeal && data == nil && v.emptyRange(first, count) {
		if err = ctx.Err(); err != nil {
			return err
		}
		if fua {
			return v.barrier()
		}
		return v.opts.check(false)
	}
	frameSize := int64(count*PageSize + frameOverhead)
	if err = v.checkpointBefore(ctx, count, frameSize); err != nil {
		return err
	}
	if !v.fits(first, count) || v.log.end > v.opts.MaxWALBytes-frameSize {
		return ErrFull
	}
	if floor := v.opts.MinFreeBytes; floor != 0 {
		free, err := available(v.opts.Directory)
		if err != nil {
			return err
		}
		if free < floor || free-floor < uint64(frameSize) {
			return ErrFull
		}
	}
	payload := make([]byte, count*PageSize)
	start := int(off % PageSize)
	end := start + int(n)
	for j := range count {
		if err = ctx.Err(); err != nil {
			return err
		}
		if j*PageSize >= start && (j+1)*PageSize <= end {
			continue
		}
		var old []byte
		old, err = v.readForWrite(ctx, first+uint64(j))
		if err != nil {
			return err
		}
		copy(payload[j*PageSize:], old)
	}
	if data == nil {
		clear(payload[start:end])
	} else {
		copy(payload[start:end], data)
	}
	if err = v.opts.check(false); err != nil {
		return err
	}
	before := v.log
	frame, err := v.log.append(first, payload)
	if err != nil {
		if !errors.Is(err, ErrFenced) {
			v.fatal = err
		}
		return err
	}
	// Roll back an uncommitted frame if the lease was lost during the
	// append or while syncing the temporary witness. A committed witness
	// must never be rolled back after an ambiguous acknowledgement.
	if fua {
		err = v.barrier()
	} else {
		err = v.opts.check(false)
	}
	if errors.Is(err, ErrFenced) && v.log.state.Stable == before.state.Stable {
		if e := v.log.file.Truncate(before.end); e != nil {
			v.fatal = e
			return errors.Join(err, e)
		}
		v.log = before
		return err
	}
	v.overlay(frame)
	if err != nil {
		return err
	}
	return v.opts.check(false)
}

func (v *Volume) barrier() error {
	if err := v.opts.check(false); err != nil {
		return err
	}
	if err := v.log.sync(); err != nil {
		if !errors.Is(err, ErrFenced) {
			v.fatal = err
		}
		return err
	}
	v.notifyUpload()
	return v.opts.check(false)
}

// Flush waits for the local witness and, when required, the replica.
func (v *Volume) Flush() (err error) {
	round := v.replica.ticket()
	v.admissionMu.Lock()
	v.mu.Lock()
	defer v.finishAdmission(v.ioCtx, true, round, &err)
	if err := v.healthy(); err != nil {
		return err
	}
	if err := v.barrier(); err != nil {
		return err
	}
	err = v.rejected
	v.rejected = nil
	if e := v.opts.check(false); e != nil {
		return e
	}
	return err
}

type snapshot struct {
	index index
	dirty map[uint64]walPage
	file  *os.File
	cut   int64
}

func (v *Volume) freeze() (snapshot, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.healthy(); err != nil {
		return snapshot{}, err
	}
	if err := v.barrier(); err != nil {
		return snapshot{}, err
	}
	h := indexHeader{Magic: [8]byte([]byte(indexMagic)), ID: volumeKey(v.opts.VolumeID), Size: v.opts.Size, Epoch: v.opts.WriterEpoch,
		Seq: v.log.seq, Chain: v.log.chain, Parent: v.root}
	idx := index{Header: h}
	if v.ephemeral != nil {
		idx.Pages = make(map[uint64]extent, len(v.dirty))
	} else {
		idx.Pages, idx.segments, idx.inline = maps.Clone(v.index.Pages), v.index.segments, maps.Clone(v.index.inline)
	}
	return snapshot{index: idx, dirty: maps.Clone(v.dirty), file: v.log.file, cut: v.log.end}, nil
}

// Seal publishes a locally stable snapshot. A failed upload leaves all pins
// intact. A failed CAS may have committed remotely, so require reconciliation
// on reopen before accepting further I/O.
func (v *Volume) Seal(ctx context.Context) (Digest, error) { return v.publish(ctx, false) }

func (v *Volume) publish(ctx context.Context, compact bool) (result Digest, err error) {
	v.sealMu.Lock()
	defer v.sealMu.Unlock()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	unbind := context.AfterFunc(v.ioCtx, stop)
	defer unbind()
	ctx, cancel, err := v.opts.guarded(ctx)
	if err != nil {
		return Digest{}, err
	}
	defer cancel()
	defer func() {
		if e := v.opts.check(false); e != nil {
			result, err = Digest{}, e
		}
	}()
	if err := checkGuard(ctx); err != nil {
		return Digest{}, err
	}
	s, err := v.freeze()
	if err != nil {
		return Digest{}, err
	}
	if r := v.replica; r != nil {
		if err = v.replicate(ctx, s.index.Header.Seq, r.round.Load()); err != nil {
			return Digest{}, err
		}
	}
	o := v.opts
	parent := s.index.Header.Parent
	prior := v.shipping.head // sealMu serializes all changes of the authoritative head
	if len(s.dirty) == 0 && (!compact || parent == (Digest{})) {
		m, err := o.Backend.Current(ctx, o.VolumeID)
		if err != nil {
			return Digest{}, err
		}
		if m.WriterEpoch != o.WriterEpoch || m.Root != parent || m.Recovery != prior || m.ReplicaID != v.replicaID() {
			return Digest{}, ErrConflict
		}
		return parent, nil
	}
	if err = v.pack(ctx, &s, compact); err != nil {
		return Digest{}, err
	}
	data, err := s.index.encode()
	if err != nil {
		return Digest{}, err
	}
	root, err := putMissing(ctx, o.Backend, data)
	if err != nil {
		return Digest{}, err
	}
	// Pin exactly the verified root readback, including its entry count.
	ctx = RequireOrigin(ctx)
	s.index, err = loadIndex(ctx, o.Backend, Manifest{ID: s.index.Header.ID, Size: o.Size, WriterEpoch: o.WriterEpoch, Root: root})
	if err != nil {
		return Digest{}, err
	}
	if err = verifySegments(ctx, o.Backend, s.index); err != nil {
		return Digest{}, err
	}
	if err = checkGuard(ctx); err != nil {
		return Digest{}, err
	}
	if v.Quarantined() {
		return Digest{}, ErrQuarantined
	}
	if prior.Count == 0 && v.replica == nil {
		err = o.Backend.CompareAndSwapManifest(ctx, o.VolumeID, o.WriterEpoch, parent, root)
	} else {
		before := Manifest{ID: s.index.Header.ID, Size: o.Size, WriterEpoch: o.WriterEpoch, Root: parent, Recovery: prior, ReplicaID: v.replicaID()}
		err = v.shipping.store.CompareAndSwapHead(ctx, o.VolumeID, before, root, RecoveryHead{})
	}
	if v.replica != nil {
		v.replica.mu.Lock()
		defer v.replica.mu.Unlock()
	}
	if err != nil {
		v.mu.Lock()
		v.fatal = err
		v.mu.Unlock()
		return Digest{}, err
	}
	root, err = v.installPublished(root, s)
	if err == nil && v.replica != nil {
		h := s.index.Header
		err = v.trimReplica(ctx, replicaPoint{h.Seq, h.Chain})
	}
	return root, err
}

// sealMu and, for replicated volumes, replication.mu pin the WAL until
// the local witness, offset cursors and overlay have switched together.
func (v *Volume) installPublished(root Digest, s snapshot) (Digest, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r := v.replica; r != nil && (r.offset < s.cut || r.through.Seq < s.index.Header.Seq) {
		v.fatal = ErrCorrupt
		return root, ErrCorrupt
	}
	var err error
	o := v.opts
	if err = v.healthy(); err != nil {
		return root, err
	}
	if err = o.check(false); err != nil {
		return Digest{}, err
	}
	if err = v.log.checkpoint(root, s.index.Header, s.cut); err != nil {
		v.fatal = err
		return root, err
	}
	if r := v.replica; r != nil {
		r.offset -= s.cut
	}
	v.rebase(s.cut)
	if v.ephemeral != nil {
		v.installDelta(&s.index)
	} else {
		v.cache.retire(v.index, s.index)
	}
	v.root, v.index = root, s.index
	v.shipping.head, v.shipping.offset = RecoveryHead{}, 0
	v.notifyUpload()
	return root, nil
}

// SealAndClose stops accepting mutations before taking the final snapshot.
// A concurrent write must either be included in this root or fail. The
// caller may release the distributed lease only after a nil return error.
func (v *Volume) SealAndClose(ctx context.Context) (root Digest, err error) {
	stopCancel := context.AfterFunc(ctx, func() {
		v.stopIO()
		v.retireListener(true)
	})
	defer stopCancel()
	l, ok := v.stopAdmissions()
	if !ok {
		return Digest{}, ErrFenced
	}
	if l != nil {
		l.Close()
	}
	defer func() { err = errors.Join(err, v.Close()) }()
	if err = v.Flush(); err != nil {
		return Digest{}, err
	}
	if err = ctx.Err(); err != nil {
		return Digest{}, err
	}
	return v.Seal(ctx)
}

func (v *Volume) stopAdmissions() (*Listener, bool) {
	v.admissionMu.Lock()
	defer v.admissionMu.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closing {
		return nil, false
	}
	v.closing = true
	return v.retireListener(false), true
}
