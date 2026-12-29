package sbd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
)

const (
	PageSize        = 4096
	pagesPerSegment = 256
	segmentMagic    = "SBDSEG01"
	segmentHeader   = 12
	maxObject       = 64 << 20
	indexMagic      = "SBDIDX01"
)

// The root object is a complete sparse index. Slot zero is a tombstone.
// Nonzero slots are one-based so an absent segment cannot look like data.
type extent struct {
	Slot          uint32
	Segment, Hash Digest
}

type indexHeader struct {
	Magic            [8]byte
	ID               Digest
	Size, Epoch, Seq uint64
	Parent, Chain    Digest
	Count            uint32
}

type index struct {
	Header indexHeader
	Pages  map[uint64]extent
}

type entry struct {
	Page   uint64
	Extent extent
}

var maxEntries = (maxObject - binary.Size(indexHeader{})) / binary.Size(entry{})

func sortedPages[T any](pages map[uint64]T) []uint64 {
	keys := make([]uint64, 0, len(pages))
	for page := range pages {
		keys = append(keys, page)
	}
	slices.Sort(keys)
	return keys
}

func (i index) encode() ([]byte, error) {
	if len(i.Pages) > maxEntries {
		return nil, ErrFull
	}
	var buf bytes.Buffer
	i.Header.Count = uint32(len(i.Pages))
	if err := binary.Write(&buf, order, i.Header); err != nil {
		return nil, err
	}
	for _, p := range sortedPages(i.Pages) {
		if err := binary.Write(&buf, order, entry{p, i.Pages[p]}); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func decodeIndex(m Manifest, data []byte) (index, error) {
	var idx index
	if len(data) > maxObject || !equalHash(data, m.Root) {
		return idx, ErrCorrupt
	}
	r := bytes.NewReader(data)
	h := &idx.Header
	if binary.Read(r, order, h) != nil || string(h.Magic[:]) != indexMagic || h.ID != m.ID || h.Size != m.Size ||
		h.Epoch == 0 || h.Epoch > m.WriterEpoch || h.Seq == 0 || h.Chain == (Digest{}) || h.Count == 0 ||
		uint64(h.Count)*uint64(binary.Size(entry{})) != uint64(r.Len()) {
		return idx, ErrCorrupt
	}
	idx.Pages = make(map[uint64]extent, h.Count)
	var last uint64
	for j := uint32(0); j < h.Count; j++ {
		var rec entry
		if binary.Read(r, order, &rec) != nil || rec.Page >= m.Size/PageSize || (j > 0 && rec.Page <= last) {
			return index{}, ErrCorrupt
		}
		e := rec.Extent
		if e.Slot > pagesPerSegment || (e.Slot == 0 && e != (extent{})) ||
			(e.Slot != 0 && (e.Segment == (Digest{}) || e.Hash == (Digest{}))) {
			return index{}, ErrCorrupt
		}
		idx.Pages[rec.Page] = e
		last = rec.Page
	}
	return idx, nil
}

// Return ctx.Err() directly on interruption. A wrapped error records three
// completed failures, even if the last waiter leaves before publication.
func getVerified(ctx context.Context, b ObjectBackend, key Digest, off, n int64, want Digest) ([]byte, error) {
	var err error
	for range 3 {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		var data []byte
		data, err = b.GetRange(ctx, key, off, n)
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		if err == nil {
			if int64(len(data)) == n && equalHash(data, want) {
				return data, nil
			}
			err = ErrCorrupt
		}
	}
	return nil, fmt.Errorf("sbd: read object %x: %w", key, err)
}

func loadObject(ctx context.Context, b ObjectBackend, key Digest, max int64) ([]byte, error) {
	n, err := b.Head(ctx, key)
	if err != nil {
		return nil, err
	}
	if n <= 0 || n > max {
		return nil, ErrCorrupt
	}
	return getVerified(ctx, b, key, 0, n, key)
}

func loadIndex(ctx context.Context, b ObjectBackend, m Manifest) (index, error) {
	if m.Root == (Digest{}) {
		return index{Pages: make(map[uint64]extent)}, nil
	}
	data, err := loadObject(ctx, b, m.Root, maxObject)
	if err != nil {
		return index{}, err
	}
	return decodeIndex(m, data)
}

func putMissing(ctx context.Context, b ObjectBackend, data []byte) (Digest, error) {
	key := sha256.Sum256(data)
	n, err := b.Head(ctx, key)
	if errors.Is(err, os.ErrNotExist) {
		err = b.PutImmutable(ctx, key, data)
	} else if err == nil && n != int64(len(data)) {
		err = ErrCorrupt
	}
	return key, err
}

func pack(ctx context.Context, b ObjectBackend, idx index, dirty map[uint64]page) error {
	var batch []uint64
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		seg := make([]byte, segmentHeader, segmentHeader+PageSize*len(batch))
		copy(seg, segmentMagic)
		order.PutUint32(seg[len(segmentMagic):], uint32(len(batch)))
		for _, p := range batch {
			seg = append(seg, dirty[p].data...)
		}
		key, err := putMissing(ctx, b, seg)
		if err != nil {
			return err
		}
		for j, p := range batch {
			idx.Pages[p] = extent{uint32(j + 1), key, sha256.Sum256(dirty[p].data)}
		}
		batch = batch[:0]
		return nil
	}
	for _, p := range sortedPages(dirty) {
		if dirty[p].data == nil {
			idx.Pages[p] = extent{}
			continue
		}
		batch = append(batch, p)
		if len(batch) == pagesPerSegment {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

func (e extent) offset() int64 { return segmentHeader + int64(e.Slot-1)*PageSize }

// Verify even inherited extents before publication. Cold mount only needs
// the index. The reference implementation deliberately pays this cost at Seal.
func verifySegments(ctx context.Context, b ObjectBackend, idx index) error {
	refs := make(map[Digest][]extent)
	for _, e := range idx.Pages {
		if e.Slot != 0 {
			refs[e.Segment] = append(refs[e.Segment], e)
		}
	}
	for key, group := range refs {
		data, err := loadObject(ctx, b, key, segmentHeader+pagesPerSegment*PageSize)
		if err != nil {
			return err
		}
		if len(data) < segmentHeader || string(data[:len(segmentMagic)]) != segmentMagic ||
			uint64(order.Uint32(data[len(segmentMagic):]))*PageSize+segmentHeader != uint64(len(data)) {
			return ErrCorrupt
		}
		for _, e := range group {
			off := e.offset()
			if off+PageSize > int64(len(data)) || !equalHash(data[off:off+PageSize], e.Hash) {
				return ErrCorrupt
			}
		}
	}
	return nil
}
