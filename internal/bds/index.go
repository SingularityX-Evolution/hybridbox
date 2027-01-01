package bds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
)

const (
	PageSize        = 4096
	pagesPerSegment = 256
	segmentMagic    = "BDSSEG01"
	segmentHeader   = 12
	maxObject       = 64 << 20
	indexMagic      = "BDSIDX01"
	inlineMagic     = "BDSIDX02"
	inlineSlot      = ^uint32(0)
	inlineLimit     = 64 << 10
)

// The root object is a complete sparse index. Slot zero is a tombstone.
// Only BDSIDX02 can reference the inline tail via inlineSlot. All external
// slots are one-based so an absent segment cannot look like data.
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

// One root pins the complete sparse mapping. Do not retain parent indexes
// or a process-wide size cache. Replacing this index retires old segments.
type index struct {
	Header   indexHeader
	Pages    map[uint64]extent
	segments map[Digest]*segmentBounds
	inline   map[uint64][]byte // immutable, SHA-256 checked at decode
}

// A partially overwritten segment may have dead slots past its last live
// slot. BDSIDX01 gives a lower bound, not its original physical length.
// Pin the first valid 206 total or the verified full readback at publication.
type segmentBounds struct {
	minimum int64
	total   atomic.Int64
}

func (s *segmentBounds) accepts(total int64) bool {
	return total >= s.minimum && total <= segmentHeader+pagesPerSegment*PageSize &&
		(total-segmentHeader)%PageSize == 0 && (s.total.CompareAndSwap(0, total) || s.total.Load() == total)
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

func fitsInline(entries, count int) bool {
	return count < inlineLimit/PageSize && entries <= (maxObject-binary.Size(indexHeader{})-count*PageSize)/binary.Size(entry{})
}

func (i index) encode() ([]byte, error) {
	if !fitsInline(len(i.Pages), len(i.inline)) {
		return nil, ErrFull
	}
	var buf bytes.Buffer
	i.Header.Magic = [8]byte([]byte(indexMagic))
	if len(i.inline) != 0 {
		i.Header.Magic = [8]byte([]byte(inlineMagic))
	}
	i.Header.Count = uint32(len(i.Pages))
	if err := binary.Write(&buf, order, i.Header); err != nil {
		return nil, err
	}
	for _, p := range sortedPages(i.Pages) {
		if err := binary.Write(&buf, order, entry{p, i.Pages[p]}); err != nil {
			return nil, err
		}
	}
	for _, p := range sortedPages(i.inline) {
		data := i.inline[p]
		if i.Pages[p].Slot != inlineSlot || len(data) != PageSize || !equalHash(data, i.Pages[p].Hash) {
			return nil, ErrCorrupt
		}
		buf.Write(data)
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
	if binary.Read(r, order, h) != nil || h.ID != m.ID || h.Size != m.Size ||
		h.Epoch == 0 || h.Epoch > m.WriterEpoch || h.Seq == 0 || h.Chain == (Digest{}) || h.Count == 0 ||
		h.Count > uint32(maxEntries) {
		return idx, ErrCorrupt
	}
	tail := r.Len() - int(h.Count)*binary.Size(entry{})
	switch string(h.Magic[:]) {
	case indexMagic:
		if tail != 0 {
			return idx, ErrCorrupt
		}
	case inlineMagic:
		if tail <= 0 || tail >= inlineLimit || tail%PageSize != 0 {
			return idx, ErrCorrupt
		}
		idx.inline = make(map[uint64][]byte, tail/PageSize)
	default:
		return idx, ErrCorrupt
	}
	payload := data[len(data)-tail:]
	idx.Pages = make(map[uint64]extent, h.Count)
	idx.segments = make(map[Digest]*segmentBounds)
	var last uint64
	for j := uint32(0); j < h.Count; j++ {
		var rec entry
		if binary.Read(r, order, &rec) != nil || rec.Page >= m.Size/PageSize || (j > 0 && rec.Page <= last) {
			return index{}, ErrCorrupt
		}
		e := rec.Extent
		switch e.Slot {
		case 0:
			if e != (extent{}) {
				return index{}, ErrCorrupt
			}
		case inlineSlot:
			if len(payload) < PageSize || e.Segment != (Digest{}) || !equalHash(payload[:PageSize], e.Hash) {
				return index{}, ErrCorrupt
			}
			// Never pin the whole encoded root behind a single page.
			idx.inline[rec.Page] = bytes.Clone(payload[:PageSize])
			payload = payload[PageSize:]
		default:
			if e.Slot > pagesPerSegment || e.Segment == (Digest{}) || e.Hash == (Digest{}) {
				return index{}, ErrCorrupt
			}
			s := idx.segments[e.Segment]
			if s == nil {
				s = &segmentBounds{}
				idx.segments[e.Segment] = s
			}
			s.minimum = max(s.minimum, e.offset()+PageSize)
		}
		idx.Pages[rec.Page] = e
		last = rec.Page
	}
	if len(payload) != 0 {
		return index{}, ErrCorrupt
	}
	return idx, nil
}

// Return cancellations and lease loss directly. A wrapped error records
// three completed failures, even if the last waiter leaves before publication.
func getVerified(ctx context.Context, b ObjectBackend, key Digest, off, n int64, want Digest, segment *segmentBounds) ([]byte, error) {
	// Full objects have an independently known length and digest. For a
	// segment range, verify the requested page here, then check each neighbor
	// separately so one bad speculative page cannot poison a healthy read.
	verify := n
	if segment != nil {
		verify = PageSize
	}
	var err error
	for range 3 {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		var data []byte
		reader, sized := b.(SizedRangeReader)
		var total int64
		if sized {
			data, total, err = reader.GetRangeWithSize(ctx, key, off, n)
		} else {
			data, err = b.GetRange(ctx, key, off, n)
		}
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		if errors.Is(err, ErrFenced) {
			return nil, err
		}
		if err == nil {
			if int64(len(data)) == n && equalHash(data[:verify], want) &&
				(!sized || (segment == nil && total == n) || (segment != nil && segment.accepts(total))) {
				return data, nil
			}
			err = ErrCorrupt
		}
	}
	return nil, fmt.Errorf("bds: read object %x: %w", key, err)
}

func loadObject(ctx context.Context, b ObjectBackend, key Digest, max int64) ([]byte, error) {
	if tier, ok := b.(*TieredBackend); ok {
		return tier.whole(ctx, key, max)
	}
	n, err := b.Head(ctx, key)
	if err != nil {
		return nil, err
	}
	if n <= 0 || n > max {
		return nil, ErrCorrupt
	}
	return getVerified(ctx, b, key, 0, n, key, nil)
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

// Seal and Compact stage one bounded segment at a time. Only the frozen
// offsets are pinned. New appends cannot change the prefix or rotate the fd
// while publish holds sealMu.
func (v *Volume) pack(ctx context.Context, s *snapshot, compact bool) error {
	b := v.opts.Backend
	pages := s.index.Pages
	// Only count live nonzero values, once, after overwrites and TRIMs.
	// The frozen inline map is private. Its immutable values can be shared.
	dataPages := 0
	for p, d := range s.dirty {
		delete(s.index.inline, p)
		pages[p] = extent{}
		if !d.hole() {
			dataPages++
		}
	}
	if !compact && !v.opts.DisableInline && fitsInline(len(pages), len(s.index.inline)+dataPages) {
		if s.index.inline == nil {
			s.index.inline = make(map[uint64][]byte)
		}
		var scratch [PageSize]byte
		for p, d := range s.dirty {
			if err := checkGuard(ctx); err != nil {
				return err
			}
			if err := d.read(s.file, p, scratch[:]); err != nil {
				v.quarantined.Store(true)
				return err
			}
			if !d.hole() {
				pages[p] = extent{Slot: inlineSlot, Hash: sha256.Sum256(scratch[:])}
				s.index.inline[p] = bytes.Clone(scratch[:])
			}
		}
		return nil
	}
	// Compaction and overflow always produce a classic BDSIDX01 root.
	inline := s.index.inline
	s.index.inline = nil
	var keys []uint64
	if compact {
		keys = sortedPages(pages)
	} else {
		keys = sortedPages(s.dirty)
		if len(inline) != 0 {
			keys = append(keys, sortedPages(inline)...)
			slices.Sort(keys)
		}
	}
	var batch []uint64
	seg := make([]byte, segmentHeader, segmentHeader+min(len(keys), pagesPerSegment)*PageSize)
	copy(seg, segmentMagic)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		order.PutUint32(seg[len(segmentMagic):], uint32(len(batch)))
		key, err := putMissing(ctx, b, seg)
		if err != nil {
			return err
		}
		for j, p := range batch {
			start := segmentHeader + j*PageSize
			pages[p] = extent{uint32(j + 1), key, sha256.Sum256(seg[start : start+PageSize])}
		}
		batch = batch[:0]
		seg = seg[:segmentHeader]
		return nil
	}
	for _, p := range keys {
		if err := checkGuard(ctx); err != nil {
			return err
		}
		if d, changed := s.dirty[p]; changed {
			dst := seg[len(seg) : len(seg)+PageSize]
			if err := d.read(s.file, p, dst); err != nil {
				v.quarantined.Store(true)
				return err
			}
			if d.hole() {
				pages[p] = extent{}
				continue
			}
			seg = seg[:len(seg)+PageSize]
		} else if data, ok := inline[p]; ok {
			seg = append(seg, data...)
		} else {
			e := pages[p]
			if e.Slot == 0 {
				continue
			}
			data, err := getVerified(ctx, b, e.Segment, e.offset(), PageSize, e.Hash, s.index.segments[e.Segment])
			if err != nil {
				return err
			}
			seg = append(seg, data...)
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
		if e.Segment != (Digest{}) {
			refs[e.Segment] = append(refs[e.Segment], e)
		}
	}
	for key, group := range refs {
		data, err := loadObject(ctx, b, key, segmentHeader+pagesPerSegment*PageSize)
		if err != nil {
			return err
		}
		if !idx.segments[key].accepts(int64(len(data))) || string(data[:len(segmentMagic)]) != segmentMagic ||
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
