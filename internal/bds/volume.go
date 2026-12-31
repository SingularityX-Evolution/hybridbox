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
	Backend             ObjectBackend
	Fence               *LeaseFence // required for kernel attachment
	AllowStaleReads     bool        // bypass the lease only for reads
	Directory, VolumeID string
	Size, WriterEpoch   uint64
	Create              bool
	CachePages          int    // zero selects 16384 pages, shared by dirty and clean data
	AutoSeal            bool   // publish before crossing the dirty page or WAL high-water mark
	MaxWALBytes         int64  // zero selects 256 MiB
	MinFreeBytes        uint64 // optional free-space floor after a WAL append
}

// Volume serializes mutations and permits concurrent reads. Seal serializes
// publication, dropping mu while the backend processes an immutable snapshot.
type Volume struct {
	opts            Options
	listenerMu      sync.Mutex // leaf lock for listener registration and lock-free interruption
	listener        *Listener
	listenerRetired bool
	owner           *os.File
	admissionMu     sync.Mutex // auto-seal writers, flush barriers and final admission close
	sealMu          sync.Mutex
	mu              sync.RWMutex
	log             wal
	root            Digest
	index           index
	coverage        int // distinct pages in the union of the index and overlay
	dirty           map[uint64]page
	cache           *cache
	quarantined     atomic.Bool
	closing         bool
	fatal, rejected error
}

func Open(ctx context.Context, o Options) (*Volume, error) {
	if o.CachePages == 0 {
		o.CachePages = 16384
	}
	if o.MaxWALBytes == 0 {
		o.MaxWALBytes = 256 << 20
	}
	if o.Backend == nil || o.VolumeID == "" || len(o.VolumeID) > 4096 || o.Directory == "" ||
		o.Size == 0 || o.Size%PageSize != 0 || o.WriterEpoch == 0 || o.CachePages < 1 || o.MaxWALBytes < frameOverhead+PageSize {
		return nil, ErrRange
	}
	ctx, cancel, err := o.guarded(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	owner, err := lockDirectory(o.Directory, true)
	if err != nil {
		return nil, err
	}
	v := &Volume{opts: o, owner: owner, cache: newCache(o.CachePages), dirty: make(map[uint64]page)}
	v.log.dir = o.Directory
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
	v.log.reclaim()
	return v, nil
}

func (v *Volume) mount(ctx context.Context) error {
	o := v.opts
	if b, ok := o.Backend.(*ReferenceBackend); ok && b.dir != "" {
		local, err := v.owner.Stat()
		if err != nil {
			return err
		}
		store, err := os.Stat(b.dir)
		if err != nil {
			return err
		}
		if os.SameFile(local, store) {
			return ErrRange
		}
	}
	s, err := readWitness(o.Directory)
	fresh := errors.Is(err, os.ErrNotExist)
	var m Manifest
	if fresh {
		// Losing the witness must never silently reinitialize a populated WAL.
		names, e := v.owner.Readdirnames(1)
		if len(names) != 0 || e != io.EOF {
			return ErrCorrupt
		}
		m, err = o.Backend.Claim(ctx, o.VolumeID, o.Size, o.WriterEpoch, o.Create)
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
	if m.ID != volumeKey(o.VolumeID) || m.Size != o.Size || m.WriterEpoch != o.WriterEpoch {
		return ErrConflict
	}
	v.root = m.Root
	v.index, err = loadIndex(ctx, o.Backend, m)
	if err != nil {
		return err
	}
	v.coverage = len(v.index.Pages)
	w := &v.log
	if fresh {
		h := v.index.Header
		w.state = witness{Magic: [8]byte([]byte(stateMagic)), ID: m.ID, Size: o.Size, Epoch: o.WriterEpoch, Stable: h.Seq, StableChain: h.Chain}
		w.seq, w.chain = h.Seq, h.Chain
		return w.rotate(m.Root, h, 0)
	}
	w.state = s
	if err = w.open(); err != nil {
		return err
	}
	return v.replay()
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
	if l := v.retireListener(true); l != nil {
		l.Close()
	}
	v.mu.Lock()
	v.closing = true
	v.mu.Unlock()
	v.sealMu.Lock()
	defer v.sealMu.Unlock()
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
	for len(dst) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := v.lookup(ctx, off/PageSize)
		if err != nil {
			return err
		}
		within := int(off % PageSize)
		n := min(len(dst), PageSize-within)
		if data == nil {
			clear(dst[:n])
		} else {
			copy(dst[:n], data[within:within+n])
		}
		dst = dst[n:]
		off += uint64(n)
	}
	return v.opts.check(true)
}

func (v *Volume) Write(ctx context.Context, off uint64, data []byte, fua bool) error {
	return v.mutate(ctx, off, uint64(len(data)), data, fua)
}

func (v *Volume) Trim(ctx context.Context, off, n uint64, fua bool) error {
	return v.mutate(ctx, off, n, nil, fua)
}

func (v *Volume) fits(first uint64, count int) bool {
	total := len(v.dirty)
	coverage := v.coverage
	for j := range count {
		p := first + uint64(j)
		if _, ok := v.dirty[p]; !ok {
			total++
			if _, indexed := v.index.Pages[p]; !indexed {
				coverage++
			}
		}
	}
	return total <= v.opts.CachePages && coverage <= maxEntries
}

var zeroPage [PageSize]byte

func (v *Volume) overlay(first uint64, data []byte, seq uint64) {
	for len(data) > 0 {
		v.cache.remove(first)
		_, pinned := v.dirty[first]
		_, indexed := v.index.Pages[first]
		if !pinned && !indexed {
			v.coverage++
		}
		d := page{seq: seq}
		if !bytes.Equal(data[:PageSize], zeroPage[:]) {
			d.data = bytes.Clone(data[:PageSize])
		}
		v.dirty[first] = d
		first++
		data = data[PageSize:]
	}
	v.cache.resize(v.opts.CachePages - len(v.dirty))
}

// An online checkpoint must drop mu before entering Seal (sealMu -> mu).
// Keep the incoming mutation ahead of later writes, flushes and final close
// while allowing reads of the previous committed overlay during upload.
func (v *Volume) checkpointBefore(ctx context.Context, count int, frame int64) error {
	o := v.opts
	if !o.AutoSeal || len(v.dirty) == 0 || count > o.CachePages || frame > o.MaxWALBytes {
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
	if v.opts.AutoSeal {
		v.admissionMu.Lock()
		defer v.admissionMu.Unlock()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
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
		old, err = v.lookup(ctx, first+uint64(j))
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
	if err = v.log.append(first, payload); err != nil {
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
	v.overlay(first, payload, v.log.seq)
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
	return v.opts.check(false)
}

// Flush waits for the current WAL high-water mark and durable witness.
func (v *Volume) Flush() error {
	if v.opts.AutoSeal {
		v.admissionMu.Lock()
		defer v.admissionMu.Unlock()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.healthy(); err != nil {
		return err
	}
	if err := v.barrier(); err != nil {
		return err
	}
	err := v.rejected
	v.rejected = nil
	if e := v.opts.check(false); e != nil {
		return e
	}
	return err
}

type snapshot struct {
	index index
	dirty map[uint64]page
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
	return snapshot{index{h, maps.Clone(v.index.Pages)}, maps.Clone(v.dirty), v.log.end}, nil
}

// Seal publishes a locally stable snapshot. A failed upload leaves all pins
// intact. A failed CAS may have committed remotely, so require reconciliation
// on reopen before accepting further I/O.
func (v *Volume) Seal(ctx context.Context) (Digest, error) { return v.publish(ctx, false) }

func (v *Volume) publish(ctx context.Context, compact bool) (result Digest, err error) {
	v.sealMu.Lock()
	defer v.sealMu.Unlock()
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
	s, err := v.freeze()
	if err != nil {
		return Digest{}, err
	}
	o := v.opts
	parent := s.index.Header.Parent
	if len(s.dirty) == 0 && (!compact || parent == (Digest{})) {
		m, err := o.Backend.Current(ctx, o.VolumeID)
		if err != nil {
			return Digest{}, err
		}
		if m.WriterEpoch != o.WriterEpoch || m.Root != parent {
			return Digest{}, ErrConflict
		}
		return parent, nil
	}
	if compact {
		err = repack(ctx, o.Backend, s)
	} else {
		err = pack(ctx, o.Backend, s.index, s.dirty)
	}
	if err != nil {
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
	if _, err = loadObject(ctx, o.Backend, root, maxObject); err != nil {
		return Digest{}, err
	}
	if err = verifySegments(ctx, o.Backend, s.index); err != nil {
		return Digest{}, err
	}
	if err = checkGuard(ctx); err != nil {
		return Digest{}, err
	}
	err = o.Backend.CompareAndSwapManifest(ctx, o.VolumeID, o.WriterEpoch, parent, root)
	v.mu.Lock()
	defer v.mu.Unlock()
	if err != nil {
		v.fatal = err
		return Digest{}, err
	}
	if v.fatal != nil {
		return root, v.fatal
	}
	if err = o.check(false); err != nil {
		return Digest{}, err
	}
	if err = v.log.checkpoint(root, s.index.Header, s.cut); err != nil {
		v.fatal = err
		return root, err
	}
	v.root, v.index = root, s.index
	for p, d := range v.dirty {
		if d.seq <= s.index.Header.Seq {
			delete(v.dirty, p)
		}
	}
	v.cache.resize(o.CachePages - len(v.dirty))
	return root, nil
}

// SealAndClose stops accepting mutations before taking the final snapshot.
// A concurrent write must either be included in this root or fail. The
// caller may release the distributed lease only after a nil return error.
func (v *Volume) SealAndClose(ctx context.Context) (root Digest, err error) {
	stopCancel := context.AfterFunc(ctx, func() { v.retireListener(true) })
	l, ok := v.stopAdmissions()
	stopCancel()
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
	if v.opts.AutoSeal {
		v.admissionMu.Lock()
		defer v.admissionMu.Unlock()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closing {
		return nil, false
	}
	v.closing = true
	return v.retireListener(false), true
}
