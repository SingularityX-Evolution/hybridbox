package bds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// Count actual immutable object traffic separately from head transactions.
type objectMeter struct {
	ObjectBackend
	puts, gets, heads atomic.Int32
}

func (b *objectMeter) Head(ctx context.Context, key Digest) (int64, error) {
	b.heads.Add(1)
	return b.ObjectBackend.Head(ctx, key)
}

func (b *objectMeter) PutImmutable(ctx context.Context, key Digest, data []byte) error {
	b.puts.Add(1)
	return b.ObjectBackend.PutImmutable(ctx, key, data)
}

func (b *objectMeter) GetRange(ctx context.Context, key Digest, off, n int64) ([]byte, error) {
	b.gets.Add(1)
	return b.ObjectBackend.GetRange(ctx, key, off, n)
}

func TestInlineSeal(t *testing.T) {
	ctx := t.Context()
	store := NewMemoryBackend()
	b := &objectMeter{ObjectBackend: store}
	v := mount(t, options(t, b, 1))
	data := pagePattern(4)
	must(t, v.Write(ctx, 0, data, true))
	must(t, v.Trim(ctx, 4*PageSize, 2*PageSize, false))
	root := seal(t, v)
	if b.puts.Load() != 1 || b.gets.Load() != 1 || len(v.index.inline) != 4 || len(v.index.segments) != 0 {
		t.Fatalf("unexpected publication: %d PUT, %d GET, %d inline", b.puts.Load(), b.gets.Load(), len(v.index.inline))
	}
	must(t, v.Close())
	b.gets.Store(0)
	cold := mount(t, options(t, b, 2))
	checkData(t, cold, append(bytes.Clone(data), make([]byte, 2*PageSize)...))
	if b.gets.Load() != 1 || len(cold.index.Pages) != 6 || cold.root != root {
		t.Fatal("cold read missed inline tail or tombstones")
	}
	t.Logf("4 pages + 2 TRIMs: %d PUT, cold open %d root GET, 0 data GET", b.puts.Load(), b.gets.Load())
	// A new generation never mutates the inline data of a retained root.
	must(t, cold.Write(ctx, PageSize+3, []byte("patch"), false))
	must(t, cold.Trim(ctx, 2*PageSize, PageSize, true))
	seal(t, cold)
	copy(data[PageSize+3:], "patch")
	clear(data[2*PageSize : 3*PageSize])
	checkData(t, cold, data)
	if len(cold.index.inline) != 3 || b.puts.Load() != 2 {
		t.Fatal("failed to reuse inline pages")
	}
	compact, err := cold.Compact(ctx)
	must(t, err)
	if len(cold.index.inline) != 0 || len(cold.index.segments) != 1 {
		t.Fatal("compaction did not move inline values")
	}
	checkData(t, mount(t, options(t, b, 3)), data)
	now := time.Now().Add(2 * time.Hour)
	plan, err := planGC(ctx, store, GCPolicy{Grace: time.Hour, Retain: []Digest{root}}, func() time.Time { return now })
	must(t, err)
	if len(plan.candidates) != 1 || !plan.candidates[root].IsZero() || !plan.candidates[compact].IsZero() {
		t.Fatal("incorrect inline root retention")
	}
}

func TestInlineSpill(t *testing.T) {
	for _, auto := range []bool{false, true} {
		o := options(t, &objectMeter{ObjectBackend: NewMemoryBackend()}, 1)
		o.AutoSeal = auto
		o.CachePages = 1
		v := mount(t, o)
		data := pagePattern(16)
		for i := range 16 {
			must(t, v.Write(t.Context(), uint64(i*PageSize), data[i*PageSize:(i+1)*PageSize], false))
			if !auto {
				seal(t, v)
			}
			want := i + 1
			if auto {
				want--
			}
			if len(v.index.inline) != want%16 {
				t.Fatalf("wrong inline count at page %d, auto=%t, count=%d", i, auto, len(v.index.inline))
			}
		}
		seal(t, v)
		if len(v.index.inline) != 0 || string(v.index.Header.Magic[:]) != indexMagic || len(v.index.segments) != 1 ||
			o.Backend.(*objectMeter).puts.Load() != 17 {
			t.Fatal("64 KiB must spill once")
		}
		checkData(t, mount(t, options(t, o.Backend, 2)), data)
	}
}

func TestInlineDecodeRejectsMalformedTails(t *testing.T) {
	b := NewMemoryBackend()
	v := mount(t, options(t, b, 1))
	must(t, v.Write(t.Context(), 0, pagePattern(2), true))
	root := seal(t, v)
	raw := b.files[objectName(root)]
	m, err := b.Current(t.Context(), v.opts.VolumeID)
	must(t, err)
	for _, mutate := range []func([]byte) []byte{
		func(d []byte) []byte { return d[:len(d)-1] },
		func(d []byte) []byte { return d[:len(d)-PageSize] },
		func(d []byte) []byte { return append(d, zeroPage[:]...) },
		func(d []byte) []byte { return append(d, make([]byte, 14*PageSize)...) },
		func(d []byte) []byte { d[len(d)-1] ^= 1; return d },
		func(d []byte) []byte { copy(d, indexMagic); return d },
		func(d []byte) []byte { copy(d, "BDSIDX03"); return d },
	} {
		bad := mutate(bytes.Clone(raw))
		m.Root = sha256.Sum256(bad) // exercise structural checks even with a valid outer digest
		if _, err := decodeIndex(m, bad); !errors.Is(err, ErrCorrupt) {
			t.Fatal("invalid inline payload accepted", err)
		}
	}
}
