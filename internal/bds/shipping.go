package bds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"time"
)

// head and offset change together under sealMu then mu. The worker pins
// the active fd with sealMu, while appends and local barriers only need mu.
type recoveryLog struct {
	store      RecoveryStore
	head       RecoveryHead
	offset     int64 // byte after the last shipped BDS1 frame in this generation
	interval   time.Duration
	size       int
	limit      uint32
	wake, done chan struct{}
}

func newRecoveryLog(o Options) (recoveryLog, error) {
	r := recoveryLog{store: recoveryStore(o.Backend), interval: 1500 * time.Millisecond, size: o.MicroSegmentBytes, limit: uint32(o.MaxMicroSegments)}
	if o.MicroSegmentInterval != nil {
		r.interval = *o.MicroSegmentInterval
		if r.interval > 0 && r.store == nil {
			return r, ErrRange
		}
	}
	if r.size == 0 {
		r.size = 2 << 20
	}
	if r.limit == 0 {
		r.limit = MaxRecoverySegments
	}
	if r.size < 1<<20 || r.size > maxRecoveryObject || o.MaxMicroSegments < 0 || o.MaxMicroSegments > MaxRecoverySegments || r.interval < 0 {
		return r, ErrRange
	}
	if r.store != nil && r.interval > 0 {
		r.wake = make(chan struct{}, 1)
		r.done = make(chan struct{})
	}
	return r, nil
}

// A fresh owner re-encodes the verified prefix under its own writer epoch
// into an unpublished temporary WAL. An existing owner must prove that its
// durable prefix is identical, then keeps its already replayed local suffix.
func (v *Volume) restoreRecovery(ctx context.Context, m Manifest, fresh bool) error {
	w, h := &v.log, v.index.Header
	var apply replayFrame
	if fresh {
		w.state.Base, w.state.BaseChain, w.state.Root = h.Seq, h.Chain, m.Root
		f, err := w.dir.temp(".rotate-")
		if err != nil {
			return err
		}
		defer w.dir.remove(filepath.Base(f.Name()))
		w.file = f
		apply = func(first uint64, data []byte) error {
			if !v.fits(first, len(data)/PageSize) || w.end > v.opts.MaxWALBytes-int64(len(data)+frameOverhead) {
				return ErrFull
			}
			f, err := w.append(first, data)
			if err != nil {
				return err
			}
			v.overlay(f)
			return nil
		}
	} else {
		if w.state.Stable < m.Recovery.LastSeq {
			return ErrCorrupt
		}
		reader := *w
		reader.seq, reader.chain, reader.end = h.Seq, h.Chain, 0
		apply = func(first uint64, data []byte) error {
			f, err := reader.next(w.end - reader.end)
			if err != nil || f.first != first || !bytes.Equal(f.data, data) {
				return ErrCorrupt
			}
			v.shipping.offset = reader.end
			if v.replica != nil {
				v.replica.through = reader.point()
			}
			return nil
		}
	}
	if err := verifyRecovery(ctx, originReader(ctx, v.opts.Backend), m, RecoveryHead{}, h, apply); err != nil {
		return err
	}
	if fresh {
		w.state.Stable, w.state.StableChain = w.seq, w.chain
		v.shipping.offset = w.end
		if v.replica != nil {
			v.replica.through = w.point()
		}
		return w.install(w.file, w.state)
	}
	return nil
}

// Called only under mu or before exposing the new mount. A barrier never
// waits for the worker, a network request or a publication lock.
func (v *Volume) notifyUpload() {
	r := &v.shipping
	if r.wake != nil && v.log.end-r.offset >= int64(r.size) {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (v *Volume) uploadLoop() {
	defer close(v.shipping.done)
	ticker := time.NewTicker(v.shipping.interval)
	defer ticker.Stop()
	for {
		select {
		case <-v.ioCtx.Done():
			return
		case <-v.shipping.wake:
		case <-ticker.C:
		}
		for v.ioCtx.Err() == nil {
			more, merge, err := v.uploadNext()
			if err == nil && merge {
				// Never recursively acquire sealMu. A racing Seal may have
				// already consolidated this cut, in which case Seal is a no-op.
				_, err = v.Seal(v.ioCtx)
			}
			if v.ioCtx.Err() != nil {
				return
			}
			if fence := v.opts.check(false); fence != nil && !errors.Is(err, ErrCorrupt) {
				err = fence
			}
			if err != nil {
				if errors.Is(err, ErrSweepPending) {
					break
				}
				if errors.Is(err, ErrConflict) || errors.Is(err, ErrFenced) || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrQuarantined) {
					if v.opts.Fence != nil && (errors.Is(err, ErrConflict) || errors.Is(err, ErrFenced)) {
						v.opts.Fence.revokeEpoch(v.opts.WriterEpoch)
						// Stale reads are opt-in. The revoked fence already
						// denies all mutations, including further publication.
						if v.opts.AllowStaleReads && !errors.Is(err, ErrCorrupt) {
							return
						}
					}
					v.mu.Lock()
					if v.fatal == nil {
						v.fatal = err
						if errors.Is(err, ErrConflict) {
							v.fatal = ErrFenced
						}
					}
					v.quarantined.Store(true)
					v.mu.Unlock()
					return
				}
				// An unavailable object service delays the remote recovery
				// point. The next tick retries the same immutable prefix.
				break
			}
			if !more {
				break
			}
		}
	}
}

// uploadNext consumes one bounded batch. An oversized request is the only
// reason to stage more than one object in a single head transaction.
func (v *Volume) uploadNext() (more, merge bool, err error) {
	v.sealMu.Lock()
	defer v.sealMu.Unlock()
	r := &v.shipping
	// Do not let a local fsync race ahead of the replica on the
	// publication path. Snapshot its high-water mark, then release it
	// before any object I/O. sealMu keeps its generation alive.
	var acknowledged replicaPoint
	if v.replica != nil {
		v.replica.mu.Lock()
		acknowledged = v.replica.through
		v.replica.mu.Unlock()
	}
	v.mu.RLock()
	if err = v.healthy(); err != nil || v.closing {
		v.mu.RUnlock()
		return false, false, err
	}
	reader, prior, root := v.log, r.head, v.root
	if v.replica != nil {
		reader.state.Stable, reader.state.StableChain = acknowledged.Seq, acknowledged.Chain
	}
	reader.end, reader.seq, reader.chain = r.offset, reader.state.Base, reader.state.BaseChain
	end := v.log.end
	v.mu.RUnlock()
	o := v.opts
	ctx, cancel, err := o.guarded(v.ioCtx)
	if err != nil {
		return false, false, err
	}
	defer cancel()
	if prior.Count != 0 {
		if prior.Count >= r.limit {
			return false, true, nil
		}
		reader.seq, reader.chain = prior.LastSeq, prior.Chain
	}
	if reader.seq >= reader.state.Stable {
		return false, false, nil
	}
	// The local WAL commit hash binds its epoch. A successor must first
	// publish the re-encoded prefix before starting its own recovery chain.
	if prior.Count != 0 && prior.Epoch != o.WriterEpoch {
		return false, true, nil
	}
	limit := r.size - recoveryOverhead
	start := reader.seq + 1
	var payload []byte
	for reader.seq < reader.state.Stable {
		if err = checkGuard(ctx); err != nil {
			return false, false, err
		}
		before := reader
		f, e := reader.next(end - reader.end)
		if e != nil {
			return false, false, errors.Join(ErrCorrupt, e)
		}
		if len(payload) != 0 && len(payload)+recoveryFrameOverhead+len(f.data) > limit {
			reader = before
			break
		}
		payload = appendRecoveryFrame(payload, reader.seq, f)
		if len(payload) >= limit {
			break
		}
	}
	if reader.seq == reader.state.Stable && reader.chain != reader.state.StableChain {
		return false, false, ErrCorrupt
	}
	count := (len(payload) + limit - 1) / limit
	if int(prior.Count)+count > int(r.limit) {
		return false, true, nil
	}
	next := prior
	next.LastSeq, next.Epoch, next.Chain = reader.seq, o.WriterEpoch, reader.chain
	h := recoveryHeader{ID: reader.state.ID, Size: o.Size, Epoch: o.WriterEpoch, FirstSeq: start, LastSeq: reader.seq, PrevChainDigest: root}
	if prior.Count != 0 {
		h.PrevChainDigest = prior.Tip()
	}
	if count > 1 {
		h.FrameBytes = uint32(len(payload))
	}
	for offset := 0; offset < len(payload); offset += limit {
		if err = checkGuard(ctx); err != nil {
			return false, false, err
		}
		h.Number, h.FragmentOffset = next.Count+1, uint32(offset)
		data := encodeRecovery(h, payload[offset:min(len(payload), offset+limit)])
		digest := sha256.Sum256(data)
		if err = o.Backend.PutImmutable(ctx, digest, data); err != nil {
			return false, false, err
		}
		next.Segments[next.Count] = digest
		next.Count++
		h.PrevChainDigest = digest
	}
	if err = checkGuard(ctx); err != nil {
		return false, false, err
	}
	before := Manifest{ID: h.ID, Size: o.Size, WriterEpoch: o.WriterEpoch, Root: root, Recovery: prior, ReplicaID: v.replicaID()}
	if err = r.store.CompareAndSwapHead(ctx, o.VolumeID, before, root, next); err != nil {
		if ctx.Err() != nil || errors.Is(err, ErrFenced) || errors.Is(err, ErrSweepPending) {
			return false, false, err
		}
		// A dropped reply can only be acknowledged by the exact new head.
		current, e := o.Backend.Current(ctx, o.VolumeID)
		if e != nil {
			return false, false, errors.Join(err, e)
		}
		expected := before
		expected.Recovery = next
		if current != expected {
			if current != before {
				return false, false, ErrFenced
			}
			return false, false, err
		}
	}
	if err = checkGuard(ctx); err != nil {
		return false, false, err
	}
	v.mu.Lock()
	r.head, r.offset = next, reader.end
	more = reader.seq < v.log.state.Stable
	v.mu.Unlock()
	if v.replica != nil {
		v.replica.mu.Lock()
		defer v.replica.mu.Unlock()
		if err = v.trimReplica(ctx, reader.point()); err != nil {
			return false, false, err
		}
	}
	return more, next.Count >= r.limit, nil
}
