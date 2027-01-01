package bds

import (
	"bytes"
	"context"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
)

func replicaCursor(q replicaRequest, epoch uint64, start replicaPoint, offset int64) wal {
	return wal{state: witness{ID: q.ID, Size: q.Size, Epoch: epoch}, seq: start.Seq, chain: start.Chain, end: offset}
}

func (w *wal) point() replicaPoint { return replicaPoint{w.seq, w.chain} }

// This is exactly a BDS1 frame followed by the Castagnoli checksum of
// header, commit trailer and payload, in the same order as walPage.read.
func (w *wal) encodeReplica(dst []byte, f walFrame) []byte {
	header, commit := w.frameBytes(f.first, f.data)
	dst = append(dst, header...)
	dst = append(dst, f.data...)
	dst = append(dst, commit[:]...)
	w.seq++
	w.chain = commit
	return order.AppendUint32(dst, crc32.Update(frameCRC(header, commit[:]), pageCRC, f.data))
}

func (w *wal) nextReplica(r io.ReaderAt, end int64) (walFrame, error) {
	if end-w.end < frameOverhead+PageSize+4 {
		return walFrame{}, ErrCorrupt
	}
	f, err := w.readFrame(r, end-w.end-4)
	if err != nil {
		return walFrame{}, errors.Join(ErrCorrupt, err)
	}
	var sum [4]byte
	if _, err := r.ReadAt(sum[:], w.end); err != nil || order.Uint32(sum[:]) != crc32.Update(f.crc, pageCRC, f.data) {
		return walFrame{}, errors.Join(ErrCorrupt, err)
	}
	w.end += 4
	return f, nil
}

func (s *ReplicaServer) handle(ctx context.Context, q replicaRequest, body []byte) (reply replicaReply, out []byte, err error) {
	s.life.RLock()
	defer s.life.RUnlock()
	if s.root == nil {
		return reply, nil, os.ErrClosed
	}
	if q.Op == opProbe {
		return reply, nil, nil
	}
	if q.Store != s.id || q.ID == (Digest{}) || q.Size == 0 || q.Size%PageSize != 0 || q.Epoch == 0 ||
		!q.Start.valid() || !q.End.valid() || q.Init > 1 || (q.Init != 0 && q.Op != opFence) ||
		(q.Op != opRead && q.Offset != 0) || (q.Op != opFence && q.Origin != (Digest{})) {
		return reply, nil, ErrCorrupt
	}
	lock := &s.locks[int(q.ID[0])%len(s.locks)]
	lock.Lock()
	defer lock.Unlock()
	if err = ctx.Err(); err != nil {
		return reply, nil, err
	}
	if q.Init == 1 && (q.Start != (replicaPoint{}) || q.Origin != (Digest{})) {
		return reply, nil, ErrCorrupt
	}
	root, created, err := s.volumeRoot(q.ID, q.Init == 1)
	if err != nil {
		return reply, nil, err
	}
	defer root.Close()
	var h replicaHead
	if created {
		// An existing volume without its witness must never be reinitialized.
		h = replicaHead{Magic: [8]byte([]byte(replicaHeadMagic)), Store: s.id, ID: q.ID, Size: q.Size, Epoch: q.Epoch}
		err = writeReplicaRecord(root, "head", h)
	} else {
		err = readReplicaRecord(root, "head", &h)
	}
	if err != nil || !h.valid() || h.Store != q.Store || h.ID != q.ID || h.Size != q.Size {
		return reply, nil, errors.Join(ErrCorrupt, err)
	}
	if q.Epoch < h.Epoch || (q.Epoch > h.Epoch && q.Op != opFence) {
		return reply, nil, ErrFenced
	}
	log := replicaStream{root, h.Epoch}
	switch q.Op {
	case opFence:
		h, err = log.fence(ctx, q, h)
		reply.Tip, reply.Bytes = h.Tip, h.End-h.Start
	case opAppend:
		err = log.appendBatch(ctx, q, h, body, s.maxBytes)
		reply.Tip = q.End
	case opRead:
		if q.Start != h.Base || q.End != h.Tip || q.Offset < 0 || q.Offset >= h.End-h.Start {
			return reply, nil, ErrCorrupt
		}
		out = make([]byte, min(int64(replicaBatch), h.End-h.Start-q.Offset))
		if _, err = log.ReadAt(out, h.Start+q.Offset); err != nil {
			err = errors.Join(ErrCorrupt, err)
		}
		reply.Tip = h.Tip
	case opTrim:
		err = log.trim(ctx, q, h)
		reply.Tip = q.Start
	default:
		err = ErrCorrupt
	}
	return reply, out, err
}

// Validate an exact prefix before dropping bytes or checking a retry. Never
// seek past an unchecked frame, even when the requested sequence is known.
func (s replicaStream) prefix(ctx context.Context, q replicaRequest, h replicaHead, seq uint64) (wal, error) {
	w := replicaCursor(q, h.Epoch, h.Base, h.Start)
	if seq < h.Base.Seq || seq > h.Tip.Seq {
		return w, ErrCorrupt
	}
	stream := s.reader(h.End)
	for w.seq < seq {
		if err := ctx.Err(); err != nil {
			return w, err
		}
		if _, err := w.nextReplica(stream, h.End); err != nil {
			return w, err
		}
	}
	if (w.end == h.End) != (w.seq == h.Tip.Seq) || w.end == h.End && w.point() != h.Tip {
		return w, ErrCorrupt
	}
	return w, nil
}

// A lost trim reply can leave a covered prefix. Prove the new storage
// watermark against the old stream before starting a different epoch.
// Re-encode into disjoint files. Until the atomic head switch every byte of
// the previous acknowledged tail is still selected by the old witness.
func (s replicaStream) fence(ctx context.Context, q replicaRequest, h replicaHead) (replicaHead, error) {
	old, err := s.prefix(ctx, q, h, q.Start.Seq)
	if err != nil {
		return h, err
	}
	if q.Origin != old.chain && !(old.seq == h.Base.Seq && q.Origin == h.Origin) {
		return h, ErrCorrupt
	}
	next := h
	next.Base, next.Origin, next.Start = q.Start, q.Origin, old.end
	dest := replicaStream{s.root, q.Epoch}
	if q.Epoch == h.Epoch {
		if old.point() != q.Start {
			return h, ErrCorrupt
		}
		if err = next.alignEmpty(); err != nil {
			return h, err
		}
	} else {
		// Discard only earlier abandoned staging files before allocating
		// another generation. The committed epoch is still intact here.
		if err = s.reclaim(h); err != nil {
			return h, err
		}
		next.Epoch, next.Start, next.End = q.Epoch, 0, 0
		writer := replicaCursor(q, q.Epoch, q.Start, 0)
		var batch []byte
		stream := s.reader(h.End)
		for old.end < h.End {
			if err = ctx.Err(); err != nil {
				return h, err
			}
			f, e := old.nextReplica(stream, h.End)
			if e != nil {
				return h, e
			}
			batch = writer.encodeReplica(batch, f)
			if len(batch) >= replicaBatch || old.end == h.End {
				if err = dest.appendAt(batch, next.End); err != nil {
					return h, err
				}
				next.End += int64(len(batch))
				batch = batch[:0]
			}
		}
		if old.point() != h.Tip || writer.seq != h.Tip.Seq {
			return h, ErrCorrupt
		}
		next.Tip = writer.point()
	}
	if !next.valid() {
		return h, ErrCorrupt
	}
	if err = ctx.Err(); err != nil {
		return h, err
	}
	if err = writeReplicaRecord(s.root, "head", next); err != nil {
		return h, err
	}
	return next, dest.reclaim(next)
}

func (s replicaStream) appendBatch(ctx context.Context, q replicaRequest, h replicaHead, data []byte, limit int64) error {
	if q.End.Seq < q.Start.Seq || q.Start.Seq > h.Tip.Seq || q.Start.Seq < h.Base.Seq ||
		(len(data) > replicaBatch && q.End.Seq-q.Start.Seq != 1) {
		return ErrCorrupt
	}
	cursor := replicaCursor(q, h.Epoch, q.Start, 0)
	r := bytes.NewReader(data)
	for cursor.end < int64(len(data)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := cursor.nextReplica(r, int64(len(data))); err != nil {
			return err
		}
	}
	if cursor.point() != q.End {
		return ErrCorrupt
	}
	if q.Start != h.Tip {
		// Only a complete byte-identical retry is idempotent. In
		// particular, never append a suffix to an overlapping request.
		if q.End.Seq > h.Tip.Seq || len(data) == 0 {
			return ErrCorrupt
		}
		prev, err := s.prefix(ctx, q, h, q.Start.Seq)
		if err != nil || prev.point() != q.Start || int64(len(data)) > h.End-prev.end {
			return ErrCorrupt
		}
		stored := make([]byte, len(data))
		if _, err = s.ReadAt(stored, prev.end); err != nil || !bytes.Equal(stored, data) {
			return ErrCorrupt
		}
		return syncReplicaDir(s.root)
	}
	// Check the preceding commit on disk even for an idle barrier.
	if h.Tip != h.Base {
		var end [36]byte
		if _, err := s.ReadAt(end[:], h.End-int64(len(end))); err != nil || Digest(end[:32]) != h.Tip.Chain {
			return ErrCorrupt
		}
	}
	if len(data) == 0 {
		return nil
	}
	n := int64(len(data))
	if h.End-h.Start > limit-n || h.End > math.MaxInt64-n {
		return ErrFull
	}
	if err := s.appendAt(data, h.End); err != nil {
		return err
	}
	h.End += n
	h.Tip = q.End
	if err := ctx.Err(); err != nil {
		return err
	}
	return writeReplicaRecord(s.root, "head", h)
}

func (h *replicaHead) alignEmpty() error {
	// Leave the next append on a new chunk after an entirely covered
	// stream, so even a partially filled final file can be removed.
	if h.Start == h.End && h.End%replicaChunk != 0 {
		if h.End > math.MaxInt64-replicaChunk {
			return ErrFull
		}
		h.End += replicaChunk - h.End%replicaChunk
		h.Start = h.End
	}
	return nil
}

func (s replicaStream) trim(ctx context.Context, q replicaRequest, h replicaHead) error {
	w, err := s.prefix(ctx, q, h, q.Start.Seq)
	if err != nil || w.point() != q.Start {
		return errors.Join(ErrCorrupt, err)
	}
	first := h.Start / replicaChunk
	h.Base, h.Origin, h.Start = q.Start, q.Start.Chain, w.end
	if err = h.alignEmpty(); err != nil {
		return err
	}
	if err = writeReplicaRecord(s.root, "head", h); err != nil {
		return err
	}
	for i := first; i < h.Start/replicaChunk; i++ {
		if err = s.root.Remove(s.name(i)); err != nil {
			return err
		}
	}
	return syncReplicaDir(s.root)
}
