// Package bdswire translates the managed volume JSON into fixed-size
// storage records. The storage engine and client protocol stay independent.
package bdswire

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const RecoveryVersion = 1
const ReplicaVersion = 1

func Encode(d bds.Digest) string {
	if d == (bds.Digest{}) {
		return ""
	}
	return hex.EncodeToString(d[:])
}

func Decode(s string) (bds.Digest, error) {
	var d bds.Digest
	if s == "" || !protocol.ValidVolumeRoot(s) {
		return d, bds.ErrCorrupt
	}
	_, err := hex.Decode(d[:], []byte(s))
	return d, err
}

func Manifest(v protocol.Volume) (bds.Manifest, error) {
	m := bds.Manifest{ID: sha256.Sum256([]byte(v.ID)), Size: v.SizeBytes, WriterEpoch: v.WriterEpoch}
	if !protocol.ValidVolumeID(v.ID) || v.SizeBytes == 0 || v.SizeBytes > protocol.MaxVolumeBytes || v.SizeBytes%bds.PageSize != 0 ||
		(v.Root == "") != (v.Sequence == 0) || (v.Root != "" && v.WriterEpoch == 0) {
		return m, bds.ErrCorrupt
	}
	if !v.Durability.Valid() || (v.Durability == protocol.ReplicatedWAL && v.WriterEpoch != 0) != (v.ReplicaID != "") {
		return m, bds.ErrCorrupt
	}
	var err error
	if v.ReplicaID != "" {
		if m.ReplicaID, err = Decode(v.ReplicaID); err != nil {
			return m, err
		}
	}
	if v.Root != "" {
		if m.Root, err = Decode(v.Root); err != nil {
			return m, err
		}
	}
	m.Recovery, err = ParseLog(v.Recovery, v.WriterEpoch)
	return m, err
}

func ParseLog(log *protocol.VolumeLog, epoch uint64) (bds.RecoveryHead, error) {
	var r bds.RecoveryHead
	if log == nil {
		return r, nil
	}
	if len(log.Segments) == 0 || len(log.Segments) > bds.MaxRecoverySegments {
		return r, bds.ErrCorrupt
	}
	r.Epoch, r.LastSeq, r.Count = log.WriterEpoch, log.LastSeq, uint32(len(log.Segments))
	var err error
	if r.Chain, err = Decode(log.Chain); err != nil {
		return r, err
	}
	for j, key := range log.Segments {
		if r.Segments[j], err = Decode(key); err != nil {
			return r, err
		}
	}
	if !r.Valid(epoch) {
		return r, bds.ErrCorrupt
	}
	return r, nil
}

func Log(r bds.RecoveryHead) *protocol.VolumeLog {
	if r.Count == 0 {
		return nil
	}
	l := &protocol.VolumeLog{WriterEpoch: r.Epoch, LastSeq: r.LastSeq, Chain: Encode(r.Chain)}
	for _, d := range r.Segments[:r.Count] {
		l.Segments = append(l.Segments, Encode(d))
	}
	return l
}
