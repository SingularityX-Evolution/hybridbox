package bds

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestCompactConcurrentRecovery(t *testing.T) {
	for _, lost := range []bool{true, false} {
		ctx := t.Context()
		b := NewMemoryBackend()
		o := options(t, b, 1)
		v := mount(t, o)
		want := bytes.Repeat([]byte{5}, 4*PageSize)
		must(t, v.Write(ctx, 0, want, true))
		seal(t, v)
		old := v.index.Pages[0].Segment
		must(t, v.Trim(ctx, PageSize, PageSize, false))
		clear(want[PageSize : 2*PageSize])
		must(t, v.Write(ctx, 2*PageSize, []byte("new"), true))
		copy(want[2*PageSize:], "new")
		seal(t, v)
		// No pending writes. A successful repack must keep the WAL generation.
		if lost {
			v.opts.Backend = lostReply{b}
		}
		ready, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		b.SetFaults(Faults{BeforeCAS: func() error { close(ready); <-release; return nil }})
		done := make(chan error, 1)
		go func() { _, err := v.Compact(ctx); done <- err }()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("no CAS")
		}
		must(t, v.Write(ctx, 0, []byte("suffix"), true))
		copy(want, "suffix")
		must(t, v.Trim(ctx, 3*PageSize, PageSize, true))
		clear(want[3*PageSize:])
		unblock()
		if err := <-done; errors.Is(err, os.ErrDeadlineExceeded) != lost || (!lost && err != nil) {
			t.Fatal(err)
		}
		must(t, v.Close())
		o.Create = false
		b.SetFaults(Faults{})
		v = mount(t, o)
		checkData(t, v, want)
		if v.index.Pages[0].Segment == old || v.index.Pages[1].Slot != 0 || len(v.dirty) != 2 {
			t.Fatal("compaction lost hole or suffix")
		}
		_, err := v.Compact(ctx)
		must(t, err)
		checkData(t, mount(t, options(t, b, 2)), want)
	}
}

func TestCompactGCTwoPhase(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	v := mount(t, segmentOptions(t, b, 1))
	must(t, v.Write(ctx, 0, []byte("retained"), false))
	retained := seal(t, v)
	keep := v.index.Pages[0].Segment
	reused := bytes.Repeat([]byte{7}, PageSize)
	must(t, v.Write(ctx, 0, reused, false))
	retired := seal(t, v)
	old := v.index.Pages[0].Segment
	must(t, v.Trim(ctx, 0, PageSize, false))
	active, err := v.Compact(ctx)
	must(t, err)
	now := time.Now().Add(3 * time.Hour)
	recent, err := putMissing(ctx, b, []byte("recent"))
	must(t, err)
	b.updated[objectName(recent)] = now.Add(-time.Hour)
	plan, err := planGC(ctx, b, GCPolicy{Grace: time.Hour, Retain: []Digest{retained}}, func() time.Time { return now })
	must(t, err)
	keys := plan.Candidates()
	if len(keys) != 2 || !slices.Contains(keys, old) || !slices.Contains(keys, retired) {
		t.Fatal("invalid candidate set")
	}
	now = now.Add(time.Hour)
	if n, e := plan.Sweep(ctx, 1); e != nil || n != 0 {
		t.Fatal("swept at grace boundary", n, e)
	}
	// A different active head in the same namespace can adopt an old segment.
	other := segmentOptions(t, b, 1)
	other.VolumeID = "other"
	w := mount(t, other)
	must(t, w.Write(ctx, 0, reused, true))
	seal(t, w)
	if w.index.Pages[0].Segment != old {
		t.Fatal("expected the same segment")
	}
	now = now.Add(time.Second)
	if n, e := plan.Sweep(ctx, 1); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if n, e := plan.Sweep(ctx, 10); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	for _, key := range []Digest{old, recent, retained, keep, active} {
		if _, e := b.Head(ctx, key); e != nil {
			t.Fatal("lost protected blob", e)
		}
	}
	if _, err = b.Head(ctx, retired); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missed orphan")
	}
	if _, err = PlanGC(ctx, b, GCPolicy{Grace: time.Hour, Retain: []Digest{retired}}); err == nil {
		t.Fatal("incomplete retention accepted")
	}
}

func TestCompactGCConcurrentAdoption(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	v := mount(t, options(t, b, 1))
	must(t, v.Write(ctx, 0, []byte("new"), false))
	pending, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	b.SetFaults(Faults{BeforeCAS: func() error { close(pending); <-release; return nil }})
	result := make(chan error, 1)
	go func() { _, err := v.Compact(ctx); result <- err }()
	select {
	case <-pending:
	case <-time.After(3 * time.Second):
		t.Fatal("no CAS")
	}
	now := time.Now().Add(3 * time.Hour)
	plan, err := planGC(ctx, b, GCPolicy{Grace: time.Hour}, func() time.Time { return now })
	must(t, err)
	now = now.Add(2 * time.Hour)
	if n, e := plan.Sweep(ctx, 1); n != 1 || e != nil {
		t.Fatal(n, e)
	}
	unblock()
	if err = <-result; err == nil {
		t.Fatal("published a missing blob")
	}
	m, err := b.Current(ctx, "disk")
	must(t, err)
	if m.Root != (Digest{}) {
		t.Fatal("dangling head")
	}
}
