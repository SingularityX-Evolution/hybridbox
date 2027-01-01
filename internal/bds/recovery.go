package bds

import (
	"context"
	"encoding/binary"
	"hash/crc32"
)

const (
	recoveryMagic = "BDSWSEG1"
	// A bounded directory makes every reference explicit for both GC and
	// forward replay. Managed JSON omits unused slots.
	MaxRecoverySegments   = 64
	maxRecoveryObject     = 4 << 20
	recoveryFrameOverhead = 8 + 8 + 4 + 4 // sequence, first page, count, CRC32C
	maxRecoveryFrame      = MaxRequest + PageSize + recoveryFrameOverhead
)

// RecoveryHead extends one published root. Chain is the BDS1 commit hash
// after LastSeq in Epoch. The object hash chain starts at Manifest.Root.
type RecoveryHead struct {
	Epoch, LastSeq uint64
	Chain          Digest
	Count          uint32
	Segments       [MaxRecoverySegments]Digest
}

func (r RecoveryHead) Tip() Digest {
	if r.Count == 0 || r.Count > MaxRecoverySegments {
		return Digest{}
	}
	return r.Segments[r.Count-1]
}

func (r RecoveryHead) Valid(epoch uint64) bool {
	if r.Count == 0 {
		return r == (RecoveryHead{})
	}
	if r.Count > MaxRecoverySegments || r.Epoch == 0 || r.Epoch > epoch || r.LastSeq == 0 || r.Chain == (Digest{}) {
		return false
	}
	for i, d := range r.Segments {
		if (i < int(r.Count)) == (d == (Digest{})) {
			return false
		}
	}
	return true
}

// RecoveryStore compares the entire prior head, including its epoch and
// recovery tip. It either appends verified objects without changing the
// root, or publishes a covering child root and clears the log atomically.
// Legacy ManifestStores can still mount and publish ordinary roots.
type RecoveryStore interface {
	CompareAndSwapHead(ctx context.Context, id string, before Manifest, root Digest, next RecoveryHead) error
}

func matchesHead(current, before Manifest) bool {
	// Legacy root-only CAS does not supply a size and cannot clear a log.
	return current.ID == before.ID && (current.Size == before.Size || before.Size == 0 && before.Recovery == (RecoveryHead{})) &&
		current.WriterEpoch == before.WriterEpoch && current.Root == before.Root && current.Recovery == before.Recovery && current.ReplicaID == before.ReplicaID
}

func recoveryStore(b ManifestStore) RecoveryStore {
	switch p := b.(type) {
	case *TieredBackend:
		return recoveryStore(p.ObjectBackend)
	case *ProxyBackend:
		return recoveryStore(p.ManifestStore)
	case *S3Backend:
		if p.cfg.ManifestStore != nil && recoveryStore(p.cfg.ManifestStore) == nil {
			return nil
		}
	}
	s, _ := b.(RecoveryStore)
	return s
}

// A normal payload consists of consecutive complete frames. A single
// oversized BDS1 request can span multiple objects. Each such object names
// that one sequence and a consecutive byte interval of its encoded frame.
// The entire group must be visible in one CAS, never a partial frame.
type recoveryHeader struct {
	Magic                              [8]byte
	ID                                 Digest
	Size, Epoch                        uint64
	Number                             uint32
	FirstSeq, LastSeq                  uint64
	PrevChainDigest                    Digest
	FrameBytes, FragmentOffset, Length uint32
}

var recoveryOverhead = binary.Size(recoveryHeader{}) + 4

func appendRecoveryFrame(dst []byte, seq uint64, f walFrame) []byte {
	start := len(dst)
	dst = order.AppendUint64(dst, seq)
	dst = order.AppendUint64(dst, f.first)
	dst = order.AppendUint32(dst, uint32(len(f.data)/PageSize))
	dst = append(dst, f.data...)
	return order.AppendUint32(dst, crc32.Checksum(dst[start:], pageCRC))
}

func encodeRecovery(h recoveryHeader, data []byte) []byte {
	h.Magic = [8]byte([]byte(recoveryMagic))
	h.Length = uint32(len(data))
	raw := make([]byte, recoveryOverhead-4, recoveryOverhead+len(data))
	_, _ = binary.Encode(raw, order, h)
	raw = append(raw, data...)
	return order.AppendUint32(raw, crc32.Checksum(raw, pageCRC))
}

func decodeRecovery(raw []byte, key Digest) (recoveryHeader, []byte, error) {
	var h recoveryHeader
	if len(raw) <= recoveryOverhead || len(raw) > maxRecoveryObject || !equalHash(raw, key) ||
		crc32.Checksum(raw[:len(raw)-4], pageCRC) != order.Uint32(raw[len(raw)-4:]) {
		return h, nil, ErrCorrupt
	}
	if _, err := binary.Decode(raw, order, &h); err != nil || string(h.Magic[:]) != recoveryMagic ||
		h.Length != uint32(len(raw)-recoveryOverhead) || h.FirstSeq == 0 || h.LastSeq < h.FirstSeq ||
		h.FrameBytes > maxRecoveryFrame || h.FragmentOffset > h.FrameBytes {
		return h, nil, ErrCorrupt
	}
	return h, raw[recoveryOverhead-4 : len(raw)-4], nil
}

type objectRead func(Digest, int64) ([]byte, error)

func originReader(ctx context.Context, b ObjectBackend) objectRead {
	ctx = RequireOrigin(ctx)
	return func(key Digest, limit int64) ([]byte, error) { return loadObject(ctx, b, key, limit) }
}

type replayFrame func(first uint64, data []byte) error

// verifyRecovery replays either the entire chain (prior is zero) or the
// proposed suffix of a previously verified head. All input sizes, ordinal
// positions and links are checked before admitting a frame. Recreate the
// original epoch's BDS1 chain independently of the object's CRCs.
func verifyRecovery(ctx context.Context, read objectRead, m Manifest, prior RecoveryHead, base indexHeader, apply replayFrame) error {
	r := m.Recovery
	if !r.Valid(m.WriterEpoch) || !prior.Valid(m.WriterEpoch) || r.Epoch < base.Epoch ||
		r.Count <= prior.Count || r.LastSeq <= base.Seq ||
		(prior.Count != 0 && (prior.Epoch != r.Epoch || prior.LastSeq >= r.LastSeq)) {
		return ErrCorrupt
	}
	source := wal{state: witness{ID: m.ID, Size: m.Size, Epoch: r.Epoch}, seq: base.Seq, chain: base.Chain}
	prev := m.Root
	if prior.Count != 0 {
		for j := range prior.Count {
			if r.Segments[j] != prior.Segments[j] {
				return ErrCorrupt
			}
		}
		source.seq, source.chain, prev = prior.LastSeq, prior.Chain, prior.Tip()
	}
	var fragments []byte
	for j := prior.Count; j < r.Count; j++ {
		if err := checkGuard(ctx); err != nil {
			return err
		}
		key := r.Segments[j]
		raw, err := read(key, maxRecoveryObject)
		if err != nil {
			return err
		}
		h, payload, err := decodeRecovery(raw, key)
		if err != nil || h.ID != m.ID || h.Size != m.Size || h.Epoch != r.Epoch || h.Number != j+1 ||
			h.PrevChainDigest != prev || h.FirstSeq != source.seq+1 || h.LastSeq > r.LastSeq {
			return ErrCorrupt
		}
		prev = key
		if int(h.FragmentOffset) != len(fragments) {
			return ErrCorrupt
		}
		if h.FrameBytes != 0 {
			if h.FirstSeq != h.LastSeq || h.Length >= h.FrameBytes || h.Length > h.FrameBytes-h.FragmentOffset {
				return ErrCorrupt
			}
			if fragments == nil {
				fragments = make([]byte, 0, h.FrameBytes)
			} else if int(h.FrameBytes) != cap(fragments) {
				return ErrCorrupt
			}
			fragments = append(fragments, payload...)
			if len(fragments) < int(h.FrameBytes) {
				continue
			}
			payload, fragments = fragments, nil
		}
		for len(payload) != 0 {
			if len(payload) < recoveryFrameOverhead || source.seq == ^uint64(0) || order.Uint64(payload) != source.seq+1 {
				return ErrCorrupt
			}
			first, count := order.Uint64(payload[8:]), uint64(order.Uint32(payload[16:]))
			if count == 0 || count > MaxRequest/PageSize+1 || first >= m.Size/PageSize || count > m.Size/PageSize-first {
				return ErrCorrupt
			}
			end := 20 + int(count)*PageSize
			if end+4 > len(payload) || crc32.Checksum(payload[:end], pageCRC) != order.Uint32(payload[end:]) {
				return ErrCorrupt
			}
			data := payload[20:end]
			_, source.chain = source.frameBytes(first, data)
			source.seq++
			if apply != nil {
				if err := apply(first, data); err != nil {
					return err
				}
			}
			payload = payload[end+4:]
		}
		if source.seq != h.LastSeq {
			return ErrCorrupt
		}
	}
	if fragments != nil || source.seq != r.LastSeq || source.chain != r.Chain {
		return ErrCorrupt
	}
	return nil
}

// VerifyRecoveryAppend checks just the newly proposed objects, anchored
// at the previously committed tip (or the verified root for a first append).
func VerifyRecoveryAppend(ctx context.Context, b ObjectBackend, before Manifest, next RecoveryHead) error {
	return verifyAppend(ctx, originReader(ctx, b), before, next)
}

func verifyAppend(ctx context.Context, read objectRead, before Manifest, next RecoveryHead) error {
	if next.Epoch != before.WriterEpoch {
		return ErrConflict
	}
	var base indexHeader
	if before.Recovery.Count == 0 && before.Root != (Digest{}) {
		data, err := read(before.Root, maxObject)
		if err != nil {
			return err
		}
		idx, err := decodeIndex(before, data)
		if err != nil {
			return err
		}
		base = idx.Header
	}
	prior := before.Recovery
	before.Recovery = next
	return verifyRecovery(ctx, read, before, prior, base, nil)
}

// VerifyChild validates the durable objects before an authority commits
// the new root. The authority must still compare the same before head.
func VerifyChild(ctx context.Context, b ObjectBackend, before Manifest, root Digest) error {
	ctx = RequireOrigin(ctx)
	child := before
	child.Root = root
	idx, err := loadIndex(ctx, b, child)
	if err != nil {
		return err
	}
	if err = checkChild(before, idx.Header); err != nil {
		return err
	}
	return verifySegments(ctx, b, idx)
}

func checkChild(before Manifest, h indexHeader) error {
	r := before.Recovery
	if h.Parent != before.Root || h.Epoch != before.WriterEpoch || h.Seq < r.LastSeq ||
		(r.Count != 0 && r.Epoch == h.Epoch && h.Seq == r.LastSeq && h.Chain != r.Chain) {
		return ErrCorrupt
	}
	return nil
}
