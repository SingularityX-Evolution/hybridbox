package bds

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// mu serializes replica commits, trim and local WAL rotation. Neither
// packing nor uploading objects holds it. A replica RPC never holds Volume.mu.
// The order, when nested, is sealMu -> replication.mu -> Volume.mu.
type replication struct {
	mu      sync.Mutex
	request replicaRequest
	through replicaPoint
	offset  int64 // local byte offset just after through
	round   atomic.Uint64
}

func (v *Volume) replicaID() Digest {
	if v.replica != nil {
		return v.replica.request.Store
	}
	return Digest{}
}

// A sequential reader caches one bounded window across the many small
// ReadAt calls needed to validate headers, payloads and CRCs. Both disk
// scans and network replay keep only one window plus the current frame.
type replicaReader struct {
	start, end, window int64
	buf                []byte
	load               func(off, n int64) ([]byte, error)
}

func (r *replicaReader) ReadAt(dst []byte, off int64) (int, error) {
	total := 0
	for len(dst) > 0 {
		if off < 0 || off >= r.end {
			return total, io.ErrUnexpectedEOF
		}
		if off < r.start || off-r.start >= int64(len(r.buf)) {
			n := min(r.window, r.end-off)
			data, err := r.load(off, n)
			if err != nil {
				return total, err
			}
			if int64(len(data)) != n {
				return total, ErrCorrupt
			}
			r.start, r.buf = off, data
		}
		n := copy(dst, r.buf[off-r.start:])
		total += n
		dst = dst[n:]
		off += int64(n)
	}
	return total, nil
}

// restoreReplica runs after validating the root and the complete remote
// recovery log, before exposing the device. On a local restart prove the
// overlapping frames byte for byte and retain any later local suffix.
func (v *Volume) restoreReplica(ctx context.Context, fresh bool) error {
	r, w := v.replica, &v.log
	q := r.request
	q.Op = opFence
	q.Start = replicaPoint{w.state.Base, w.state.BaseChain}
	q.Origin = q.Start.Chain
	if log := v.shipping.head; log.Count > 0 {
		// restoreRecovery has also verified the source-epoch chain.
		q.Start, q.Origin = r.through, log.Chain
		if q.Start.Seq != log.LastSeq {
			return ErrCorrupt
		}
	}
	if fresh && (v.opts.Create || q.Epoch == 1) && v.root == (Digest{}) && v.shipping.head.Count == 0 {
		q.Init = 1
	}
	ack, _, err := v.opts.Replica.call(ctx, q, nil)
	if err != nil {
		return fmt.Errorf("bds: fencing WAL replica: %w", err)
	}
	if ack.Tip.Seq < q.Start.Seq || (ack.Bytes == 0) != (ack.Tip == q.Start) ||
		ack.Tip.Seq-q.Start.Seq > uint64(ack.Bytes)/(frameOverhead+PageSize+4) {
		return ErrCorrupt
	}
	q.Op, q.Init, q.End, q.Origin = opRead, 0, ack.Tip, Digest{}
	remote := &replicaReader{end: ack.Bytes, window: replicaBatch, load: func(off, n int64) ([]byte, error) {
		q.Offset = off
		reply, data, err := v.opts.Replica.call(ctx, q, nil)
		if err == nil && reply.Tip != q.End {
			err = ErrCorrupt
		}
		return data, err
	}}
	reader := replicaCursor(q, q.Epoch, q.Start, 0)
	local := replicaCursor(q, q.Epoch, q.Start, v.shipping.offset)
	for reader.end < ack.Bytes {
		if err = checkGuard(ctx); err != nil {
			return err
		}
		f, err := reader.nextReplica(remote, ack.Bytes)
		if err != nil {
			return err
		}
		if reader.seq <= w.seq {
			existing, e := local.readFrame(w.file, w.end-local.end)
			if e != nil || existing.first != f.first || !bytes.Equal(f.data, existing.data) || local.point() != reader.point() {
				return ErrCorrupt
			}
			continue
		}
		if !v.fits(f.first, len(f.data)/PageSize) || w.end > v.opts.MaxWALBytes-int64(len(f.data)+frameOverhead) {
			return ErrFull
		}
		appended, e := w.append(f.first, f.data)
		if e != nil {
			return e
		}
		if w.point() != reader.point() {
			return ErrCorrupt
		}
		v.overlay(appended)
		local = *w
	}
	if reader.point() != ack.Tip || local.point() != ack.Tip {
		return ErrCorrupt
	}
	if w.state.Stable < ack.Tip.Seq {
		if err = w.sync(); err != nil {
			return err
		}
	}
	r.through, r.offset = ack.Tip, local.end
	return checkGuard(ctx)
}

// Take a ticket before queuing behind admissionMu. A flush that began
// during an earlier round can share it even if its local sync finishes later.
func (r *replication) ticket() uint64 {
	if r == nil {
		return 0
	}
	return r.round.Load()
}

// Both calls enter with admissionMu and mu held. Capture the target before
// releasing either lock, then permit ordinary writes and subsequent barriers
// while the leader waits for the receiver's durable acknowledgement.
func (v *Volume) finishAdmission(ctx context.Context, replicate bool, round uint64, err *error) {
	var target uint64
	if replicate && *err == nil && v.replica != nil {
		target = v.log.state.Stable
	}
	v.mu.Unlock()
	v.admissionMu.Unlock()
	if replicate && *err == nil && v.replica != nil {
		*err = v.replicate(ctx, target, round)
	}
}

func (v *Volume) replicaFailure(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrFenced) && v.opts.Fence != nil {
		v.opts.Fence.revokeEpoch(v.opts.WriterEpoch)
	}
	v.mu.Lock()
	if v.fatal == nil {
		v.fatal = err
	}
	v.quarantined.Store(true)
	v.mu.Unlock()
	return err
}

// A leader takes the latest stable cut, which can cover several pending
// callers. Peers waiting for the same round consume that result without
// another RPC. A later, idle FLUSH still checks availability and fencing.
func (v *Volume) replicate(ctx context.Context, target, round uint64) (err error) {
	r := v.replica
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	unbind := context.AfterFunc(v.ioCtx, stop)
	defer unbind()
	ctx, cancel, err := v.opts.guarded(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	v.mu.RLock()
	reader, end := v.log, v.log.end
	err = v.healthy()
	v.mu.RUnlock()
	if err != nil {
		return err
	}
	if err = checkGuard(ctx); err != nil {
		return err
	}
	if r.round.Load() != round && r.through.Seq >= target {
		return nil
	}
	reader.seq, reader.chain, reader.end = r.through.Seq, r.through.Chain, r.offset
	if target > reader.state.Stable || reader.seq > reader.state.Stable || reader.end > end {
		return v.replicaFailure(ErrCorrupt)
	}
	for {
		q := r.request
		q.Op, q.Start = opAppend, reader.point()
		var data []byte
		for reader.seq < reader.state.Stable {
			if err = checkGuard(ctx); err != nil {
				return err
			}
			before := reader
			f, e := reader.next(end - reader.end)
			if e != nil {
				return v.replicaFailure(errors.Join(ErrCorrupt, e))
			}
			if len(data) > 0 && len(data)+len(f.data)+frameOverhead+4 > replicaBatch {
				reader = before
				break
			}
			data = before.encodeReplica(data, f)
			if len(data) >= replicaBatch {
				break
			}
		}
		if reader.seq == reader.state.Stable && reader.chain != reader.state.StableChain {
			return v.replicaFailure(ErrCorrupt)
		}
		q.End = reader.point()
		reply, _, e := v.opts.Replica.call(ctx, q, data)
		if e != nil {
			return v.replicaFailure(e)
		}
		if reply.Tip != q.End {
			return v.replicaFailure(ErrCorrupt)
		}
		r.through, r.offset = q.End, reader.end
		if reader.seq == reader.state.Stable {
			break
		}
	}
	r.round.Add(1)
	v.mu.RLock()
	err = v.healthy()
	v.notifyUpload()
	v.mu.RUnlock()
	if err != nil {
		return err
	}
	return checkGuard(ctx)
}

// Only a committed object-store head may advance this boundary. On an
// ambiguous trim, a subsequent fence reconciles against the verified head.
func (v *Volume) trimReplica(ctx context.Context, covered replicaPoint) error {
	q := v.replica.request
	q.Op, q.Start = opTrim, covered
	reply, _, err := v.opts.Replica.call(ctx, q, nil)
	if err == nil && reply.Tip != covered {
		err = ErrCorrupt
	}
	return v.replicaFailure(err)
}
