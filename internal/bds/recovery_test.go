package bds

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"
)

func waitManifest(t *testing.T, o Options, ready func(Manifest) bool) Manifest {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for {
		m, err := o.Backend.Current(t.Context(), o.VolumeID)
		must(t, err)
		if ready(m) {
			return m
		}
		if time.Now().After(until) {
			t.Fatalf("head stalled at root %x, recovery epoch %d seq %d count %d", m.Root, m.Recovery.Epoch, m.Recovery.LastSeq, m.Recovery.Count)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRecoveryHostLoss(t *testing.T) {
	ctx := t.Context()
	store, err := NewDirectoryBackend(t.TempDir())
	must(t, err)
	o := options(t, store, 1)
	o.Size = 8 << 20
	o.AutoSeal, o.CachePages = true, 4096
	period := 50 * time.Millisecond
	o.MicroSegmentInterval, o.MicroSegmentBytes = &period, 1<<20
	v := mount(t, o)
	data := pagePattern(1024)
	// Start from a non-empty root. Later TRIMs must hide inherited data.
	must(t, v.Write(ctx, 0, data[:PageSize], true))
	base := seal(t, v)
	for offset := 0; offset < len(data); offset += 128 << 10 {
		must(t, v.Write(ctx, uint64(offset), data[offset:offset+(128<<10)], false))
	}
	must(t, v.Trim(ctx, 0, 3*PageSize, false))
	clear(data[:3*PageSize])
	must(t, v.Write(ctx, 7*PageSize+33, []byte("delta"), false))
	copy(data[7*PageSize+33:], "delta")
	must(t, v.Flush())
	seq := v.log.state.Stable
	m := waitManifest(t, o, func(m Manifest) bool { return m.Recovery.LastSeq == seq })
	if m.Root != base || m.Recovery.Count < 4 || m.Recovery.Epoch != 1 {
		t.Fatal("expected multiple objects without a full checkpoint")
	}
	prev := base
	first := uint64(2)
	for j, key := range m.Recovery.Segments[:m.Recovery.Count] {
		raw, err := loadObject(ctx, store, key, maxRecoveryObject)
		must(t, err)
		header, _, err := decodeRecovery(raw, key)
		must(t, err)
		if header.PrevChainDigest != prev || len(raw) > o.MicroSegmentBytes || header.FirstSeq != first || header.Number != uint32(j+1) {
			t.Fatal("segment order or bounds")
		}
		prev, first = key, header.LastSeq+1
	}
	must(t, v.Close())
	must(t, os.RemoveAll(o.Directory))
	if _, err := os.Lstat(o.Directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("WAL still exists")
	}
	o.Directory, o.WriterEpoch, o.Create = t.TempDir(), 2, false
	o.MicroSegmentInterval = new(time.Duration)
	o.CachePages, o.AutoSeal = 8, false
	next := mount(t, o)
	checkData(t, next, data)
	if next.log.seq != seq || next.log.state.Stable != seq || next.log.state.Epoch != 2 || next.root != base {
		t.Fatal("recovered state mismatch")
	}
	t.Logf("removed original WAL: %d bytes, %d objects, seq %d, epoch 1 -> 2, all bytes and TRIMs recovered", len(data), m.Recovery.Count, seq)
	must(t, next.Close())
	next = mount(t, o)
	checkData(t, next, data)
	must(t, next.Write(ctx, PageSize+2, []byte("new epoch"), true))
	copy(data[PageSize+2:], "new epoch")
	root := seal(t, next)
	got, err := store.Current(ctx, o.VolumeID)
	must(t, err)
	if got.Root != root || got.Recovery != (RecoveryHead{}) || next.log.end != 0 {
		t.Fatal("did not consolidate recovered data")
	}
	o.Directory, o.WriterEpoch = t.TempDir(), 3
	checkData(t, mount(t, o), data)
}

func makeRecoveryChain(t *testing.T) (*ReferenceBackend, Options, Manifest) {
	t.Helper()
	b := NewMemoryBackend()
	o := options(t, b, 1)
	o.MicroSegmentInterval = new(time.Duration)
	v := mount(t, o)
	for j := range 3 {
		must(t, v.Write(t.Context(), uint64(j*PageSize), bytes.Repeat([]byte{byte(j + 1)}, PageSize), true))
		_, _, err := v.uploadNext()
		must(t, err)
	}
	must(t, v.Close())
	m, err := b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Count != 3 || m.Recovery.LastSeq != 3 {
		t.Fatal("incorrect test fixture")
	}
	o.Create = false
	return b, o, m
}

func TestRecoveryRejectsBrokenChain(t *testing.T) {
	for _, fault := range []string{"missing", "bit", "link", "gap", "order", "identity", "epoch", "frame-crc", "header-crc", "trailing", "tip", "drop", "duplicate", "count", "length", "genesis"} {
		t.Run(fault, func(t *testing.T) {
			b, o, m := makeRecoveryChain(t)
			r := &m.Recovery
			key := r.Segments[1]
			path := objectName(key)
			switch fault {
			case "missing":
				delete(b.files, path)
			case "bit":
				b.files[path][recoveryOverhead+25] ^= 1
			case "order":
				r.Segments[0], r.Segments[1] = r.Segments[1], r.Segments[0]
			case "drop":
				r.Segments[1], r.Segments[2], r.Count = r.Segments[2], Digest{}, 2
			case "duplicate":
				r.Segments[1] = r.Segments[0]
			case "tip":
				r.Chain[0] ^= 1
			case "count":
				r.Count = MaxRecoverySegments + 1
			case "length":
				r.LastSeq++
			default:
				// Re-address every modified object and repair later object
				// links so each independent structural fault has to be caught.
				start := 1
				if fault == "genesis" {
					start = 0
				}
				for j := start; j < int(r.Count); j++ {
					k := r.Segments[j]
					h, p, err := decodeRecovery(bytes.Clone(b.files[objectName(k)]), k)
					must(t, err)
					if j == start {
						switch fault {
						case "link", "genesis":
							h.PrevChainDigest[0] ^= 1
						case "gap":
							h.FirstSeq++
							h.LastSeq++
						case "epoch":
							h.Epoch++
						case "identity":
							h.ID[0] ^= 1
						case "frame-crc":
							p[len(p)-1] ^= 1
						case "trailing":
							p = append(p, 1)
						}
					} else {
						h.PrevChainDigest = r.Segments[j-1]
					}
					raw := encodeRecovery(h, p)
					if fault == "header-crc" && j == start {
						raw[len(raw)-1] ^= 1
					}
					key = sha256.Sum256(raw)
					b.files[objectName(key)] = raw
					r.Segments[j] = key
				}
			}
			b.files[headName(o.VolumeID)] = m.record()
			o.WriterEpoch, o.Directory = 2, t.TempDir()
			refuse(t, o)
			if entries, err := os.ReadDir(o.Directory); err != nil || len(entries) != 0 {
				t.Fatal("failed mount published a partial WAL", entries, err)
			}
			if _, err := PlanGC(t.Context(), b, GCPolicy{Grace: time.Minute}); err == nil {
				t.Fatal("GC accepted incomplete recovery chain")
			}
		})
	}
}

func TestRecoveryLocalSuffix(t *testing.T) {
	b, o, m := makeRecoveryChain(t)
	ctx := t.Context()
	v := mount(t, o)
	want := make([]byte, 3*PageSize)
	for i := range 3 {
		copy(want[i*PageSize:], bytes.Repeat([]byte{byte(i + 1)}, PageSize))
	}
	must(t, v.Write(ctx, 9, []byte("local suffix"), true))
	copy(want[9:], "local suffix")
	must(t, v.Trim(ctx, PageSize, PageSize, true))
	clear(want[PageSize : 2*PageSize])
	must(t, v.Close())
	v = mount(t, o)
	checkData(t, v, want)
	if v.log.seq != 5 || v.shipping.head != m.Recovery || v.shipping.offset != 3*(PageSize+frameOverhead) {
		t.Fatal("wrong prefix position")
	}
	_, _, err := v.uploadNext()
	must(t, err)
	last, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	if last.Recovery.LastSeq != 5 || last.Recovery.Count != 4 || m.Recovery.Tip() != last.Recovery.Segments[2] {
		t.Fatal("suffix publication lost earlier link")
	}
	if err = b.CompareAndSwapHead(ctx, o.VolumeID, m, m.Root, m.Recovery); !errors.Is(err, ErrConflict) {
		t.Fatal("stale tip accepted", err)
	}
	// Same-root legacy CAS cannot silently clear a newer recovery tip.
	if err = b.CompareAndSwapManifest(ctx, o.VolumeID, 1, m.Root, sha256.Sum256(want)); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	o.Directory, o.WriterEpoch = t.TempDir(), 2
	checkData(t, mount(t, o), want)
}

func TestRecoveryReachability(t *testing.T) {
	b, o, m := makeRecoveryChain(t)
	ctx := t.Context()
	now := time.Now().Add(2 * time.Hour)
	plan := func() *GCPlan {
		g, err := planGC(ctx, b, GCPolicy{Grace: time.Hour}, func() time.Time { return now })
		must(t, err)
		return g
	}
	if len(plan().Candidates()) != 0 {
		t.Fatal("active recovery objects collectible")
	}
	v := mount(t, o)
	seal(t, v)
	g := plan()
	keys := g.Candidates()
	if len(keys) != 3 {
		t.Fatal("expected three retired objects", keys)
	}
	for _, k := range m.Recovery.Segments[:3] {
		if !slices.Contains(keys, k) {
			t.Fatal("missing retired object")
		}
	}
	now = now.Add(2 * time.Hour)
	n, err := g.Sweep(ctx, 10)
	must(t, err)
	if n != 3 {
		t.Fatal("wrong sweep count", n)
	}
	o.Directory, o.WriterEpoch = t.TempDir(), 2
	checkData(t, mount(t, o), bytes.Repeat([]byte{1}, PageSize))
}

func TestRecoveryRejectsDivergentLocalPrefix(t *testing.T) {
	b, o, _ := makeRecoveryChain(t)
	// An independent WAL can have the same ID, writer epoch, root and
	// sequence numbers. Its valid local checksums cannot prove agreement.
	other := options(t, NewMemoryBackend(), 1)
	other.MicroSegmentInterval = new(time.Duration)
	v := mount(t, other)
	for i := range 4 {
		must(t, v.Write(t.Context(), uint64(i*PageSize), pagePattern(1), true))
	}
	must(t, v.Close())
	o.Backend, o.Directory = b, other.Directory
	before := directoryImage(t, o.Directory)
	if v, err := Open(t.Context(), o); !errors.Is(err, ErrCorrupt) {
		if v != nil {
			v.Close()
		}
		t.Fatal("divergent local prefix accepted", err)
	}
	if !reflect.DeepEqual(before, directoryImage(t, o.Directory)) {
		t.Fatal("misaligned WAL was rewritten")
	}
}

func TestRecoveryCheckpointKeepsRacingSuffix(t *testing.T) {
	b, o, m := makeRecoveryChain(t)
	v := mount(t, o)
	ctx := t.Context()
	// Race an overwrite and discard with the full publication of a
	// recovered prefix. Both mutations belong to the next generation.
	b.SetFaults(Faults{BeforeCAS: func() error {
		if err := v.Write(ctx, 3, []byte("after cut"), true); err != nil {
			return err
		}
		return v.Trim(ctx, PageSize, PageSize, true)
	}})
	root := seal(t, v)
	b.SetFaults(Faults{})
	after, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	if after.Recovery != (RecoveryHead{}) || after.Root != root || v.log.state.Base != m.Recovery.LastSeq || v.log.seq != 5 || v.shipping.offset != 0 {
		t.Fatal("incorrect WAL cut")
	}
	_, _, err = v.uploadNext()
	must(t, err)
	after, err = b.Current(ctx, o.VolumeID)
	must(t, err)
	if after.Root != root || after.Recovery.Count != 1 || after.Recovery.LastSeq != 5 {
		t.Fatal("lost racing suffix")
	}
	must(t, v.Close())
	want := bytes.Repeat([]byte{1}, 3*PageSize)
	copy(want[3:], "after cut")
	clear(want[PageSize : 2*PageSize])
	copy(want[2*PageSize:], bytes.Repeat([]byte{3}, PageSize))
	o.Directory, o.WriterEpoch = t.TempDir(), 2
	checkData(t, mount(t, o), want)
}
