package bds

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWriterEpochFence(t *testing.T) {
	b := NewMemoryBackend()
	ctx := t.Context()
	o := options(t, b, 1)
	a := mount(t, o)
	must(t, a.Write(ctx, 0, []byte("old"), true))
	parent := seal(t, a)
	current := mount(t, options(t, b, 2))
	refuse(t, options(t, b, 2))
	// Check the epoch independently while the expected root still matches.
	if !errors.Is(b.CompareAndSwapManifest(ctx, o.VolumeID, 1, parent, parent), ErrConflict) {
		t.Fatal("accepted old epoch")
	}
	must(t, current.Write(ctx, 0, []byte("new"), true))
	head := seal(t, current)
	if !errors.Is(b.CompareAndSwapManifest(ctx, o.VolumeID, 2, parent, parent), ErrConflict) {
		t.Fatal("accepted old parent")
	}
	objects := len(b.files)
	must(t, a.Write(ctx, 0, []byte("stale"), true))
	var attempts atomic.Int32
	b.SetFaults(Faults{BeforeCAS: func() error { attempts.Add(1); return nil }})
	if _, err := a.Seal(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale CAS: %v", err)
	}
	if attempts.Load() != 1 || len(b.files) <= objects || len(a.dirty) != 1 || a.log.end == 0 {
		t.Fatal("stale seal did not retain its orphan and pins")
	}
	m, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	if m.Root != head || m.WriterEpoch != 2 {
		t.Fatal("stale writer changed head")
	}
	checkData(t, current, []byte("new"))
	checkData(t, mount(t, options(t, b, 3)), []byte("new"))
	must(t, a.Close())
	o.Create = false
	refuse(t, o)
}

type lostReply struct{ ObjectBackend }

func (b lostReply) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, root Digest) error {
	if err := b.ObjectBackend.CompareAndSwapManifest(ctx, id, epoch, parent, root); err != nil {
		return err
	}
	return os.ErrDeadlineExceeded
}

func TestConcurrentSealRecovery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		lost, torn bool
	}{
		{"success", false, false},
		{"lost-reply", true, false},
		{"lost-reply-torn-tail", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			b := NewMemoryBackend()
			o := options(t, b, 1)
			o.CachePages = 1 // force suffix lookups through rebased WAL offsets
			if tc.lost {
				o.Backend = lostReply{b}
			}
			v := mount(t, o)
			must(t, v.Write(ctx, 0, []byte("one"), false))
			must(t, v.Write(ctx, PageSize, []byte("old"), false))
			ready, resume := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(resume) })
			defer unblock()
			b.SetFaults(Faults{BeforeCAS: func() error {
				close(ready)
				select {
				case <-resume:
					return nil
				case <-time.After(10 * time.Second):
					return errors.New("seal stalled")
				}
			}})
			done := make(chan error, 1)
			go func() { _, err := v.Seal(ctx); done <- err }()
			select {
			case <-ready:
			case err := <-done:
				t.Fatalf("early seal: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("CAS never reached")
			}
			must(t, v.Write(ctx, 0, []byte("two"), true))
			must(t, v.Trim(ctx, PageSize, PageSize, true))
			stableEnd := v.log.end
			must(t, v.Write(ctx, 2*PageSize, []byte("end"), false))
			unblock()
			err := <-done
			if tc.lost {
				if !errors.Is(err, os.ErrDeadlineExceeded) || v.Flush() == nil {
					t.Fatal("ambiguous publication accepted further barriers")
				}
			} else {
				must(t, err)
				if v.dirty[0].frame != 0 || v.dirty[1].frame != frameOverhead+PageSize {
					t.Fatal("live suffix offsets did not follow rotation")
				}
				checkData(t, v, []byte("two"))
			}
			must(t, v.Close())
			if tc.torn {
				path := filepath.Join(o.Directory, v.log.state.name())
				must(t, os.Truncate(path, stableEnd+frameHeader+PageSize/2))
			}
			o.Create = false
			o.Backend = b
			v = mount(t, o)
			wantSeq := uint64(5)
			if tc.torn {
				wantSeq = 4
			}
			if v.log.state.Base != 2 || v.log.state.Stable != 4 || v.log.seq != wantSeq || len(v.dirty) != int(wantSeq-2) {
				t.Fatalf("bad generation: %+v", v.log.state)
			}
			want := make([]byte, o.Size)
			copy(want, "two")
			if !tc.torn {
				copy(want[2*PageSize:], "end")
			}
			checkData(t, v, want)
			if tc.torn {
				// A second open must see exactly the two durable suffix frames.
				must(t, v.Close())
				v = mount(t, o)
				if v.log.end != 2*(PageSize+frameOverhead) || v.log.seq != 4 {
					t.Fatalf("replayed torn generation: end=%d seq=%d", v.log.end, v.log.seq)
				}
				checkData(t, v, want)
			}
			b.SetFaults(Faults{})
			seal(t, v)
			if v.log.end != 0 || len(v.dirty) != 0 {
				t.Fatal("sealed pins leaked")
			}
			checkData(t, mount(t, options(t, b, 2)), want)
		})
	}
}

func TestConcurrentPagingAndEviction(t *testing.T) {
	b := NewMemoryBackend()
	ctx := t.Context()
	v := mount(t, segmentOptions(t, b, 1))
	data := make([]byte, v.opts.Size)
	for j := range 4 {
		data[j*PageSize] = byte(j + 1)
	}
	must(t, v.Write(ctx, 0, data, false))
	seal(t, v)
	o := options(t, b, 2)
	o.CachePages = 2
	o.ReadAheadBytes = new(int) // exercise single-page LRU ordering
	cold := mount(t, o)
	var calls atomic.Int32
	started := make(chan struct{})
	resume := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	b.SetFaults(Faults{Range: func(k Digest, off int64, p []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-resume:
			case <-time.After(5 * time.Second):
				return nil, os.ErrDeadlineExceeded
			}
		}
		return p, nil
	}})
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			dst := make([]byte, PageSize)
			if err := cold.Read(ctx, 0, dst); err != nil || !bytes.Equal(dst, data[:PageSize]) {
				t.Errorf("miss: %v", err)
			}
		})
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no read")
	}
	unblock()
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate misses: %d", calls.Load())
	}
	read := func(p int) {
		var dst [1]byte
		must(t, cold.Read(ctx, uint64(p*PageSize), dst[:]))
		if dst[0] != byte(p+1) {
			t.Fatal("bad page")
		}
	}
	read(1)
	read(0)
	read(2)
	if cold.cache.clean.byPage[1] != nil || cold.cache.clean.Len() != 2 || calls.Load() != 3 {
		t.Fatal("incorrect LRU")
	}
	must(t, cold.Trim(ctx, 0, PageSize, false))
	read(3)
	must(t, cold.Write(ctx, PageSize, bytes.Repeat([]byte{9}, PageSize), false))
	if cold.cache.clean.Len()+cold.cache.hot.Len() > 2 || len(cold.dirty) != 2 {
		t.Fatal("cache exceeded capacity")
	}
	must(t, cold.Trim(ctx, 2*PageSize, PageSize, false))
	must(t, cold.Flush())
	read(3)
	checkData(t, cold, make([]byte, PageSize))
	if len(cold.dirty) != 3 || cold.cache.clean.Len()+cold.cache.hot.Len() > 2 {
		t.Fatal("WAL positions or cache budget lost")
	}
	b.SetFaults(Faults{})
	seal(t, cold)
	if len(cold.dirty) != 0 {
		t.Fatal("seal did not release pins")
	}
}

func TestVerifyBeforeCAS(t *testing.T) {
	b := NewMemoryBackend()
	ctx := t.Context()
	o := options(t, b, 1)
	o.Size = (pagesPerSegment + 1) * PageSize
	v := mount(t, o)
	data := bytes.Repeat([]byte{17}, int(o.Size))
	must(t, v.Write(ctx, 0, data, false))
	var attempts atomic.Int32
	for _, magic := range []string{segmentMagic, indexMagic} {
		b.SetFaults(Faults{Range: func(k Digest, off int64, p []byte) ([]byte, error) {
			if bytes.HasPrefix(p, []byte(magic)) {
				p[12] ^= 1
			}
			return p, nil
		}, BeforeCAS: func() error { attempts.Add(1); return nil }})
		if _, err := v.Seal(ctx); !errors.Is(err, ErrCorrupt) || attempts.Load() != 0 ||
			len(v.dirty) != pagesPerSegment+1 || v.root != (Digest{}) || len(v.index.Pages) != 0 {
			t.Fatalf("%s verification failed open: %v", magic, err)
		}
	}
	b.SetFaults(Faults{})
	root := seal(t, v)
	if v.index.Pages[0].Segment == v.index.Pages[pagesPerSegment].Segment {
		t.Fatal("segment limit ignored")
	}
	b.SetFaults(Faults{Range: func(k Digest, off int64, p []byte) ([]byte, error) {
		if k == root {
			return p[:len(p)-1], nil
		}
		return p, nil
	}})
	o.Directory = t.TempDir()
	o.WriterEpoch = 2
	o.Create = false
	refuse(t, o)
	b.SetFaults(Faults{})
	o.WriterEpoch = 3
	checkData(t, mount(t, o), data)
}

func TestConcurrentDirectoryClaims(t *testing.T) {
	dir := t.TempDir()
	a, err := NewDirectoryBackend(dir)
	must(t, err)
	b, err := NewDirectoryBackend(dir)
	must(t, err)
	ctx := t.Context()
	_, err = a.Claim(ctx, "disk", PageSize, 1, true)
	must(t, err)
	results := make(chan error, 2)
	for _, store := range []*ReferenceBackend{a, b} {
		go func() { _, err := store.Claim(ctx, "disk", PageSize, 2, false); results <- err }()
	}
	x, y := <-results, <-results
	if !((x == nil && errors.Is(y, ErrConflict)) || (y == nil && errors.Is(x, ErrConflict))) {
		t.Fatalf("claims %v, %v", x, y)
	}
}

func TestSpaceAdmission(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.MinFreeBytes = ^uint64(0)
	v := mount(t, o)
	if !errors.Is(v.Trim(t.Context(), 0, PageSize, false), ErrFull) || !errors.Is(v.Flush(), ErrFull) || v.log.end != 0 {
		t.Fatal("reserve bypassed")
	}
	dir := t.TempDir()
	b, err := NewDirectoryBackend(dir)
	must(t, err)
	o = options(t, b, 1)
	o.Directory = dir
	refuse(t, o)
}

func TestConcurrentPartialWrites(t *testing.T) {
	b := NewMemoryBackend()
	ctx := t.Context()
	o := options(t, b, 1)
	v := mount(t, o)
	const writers = 16
	const width = PageSize / writers
	start := make(chan struct{})
	want := make([]byte, PageSize)
	var wg sync.WaitGroup
	for i := range writers {
		off := i * width
		pattern := bytes.Repeat([]byte{byte(i + 1)}, width)
		copy(want[off:], pattern)
		wg.Go(func() {
			<-start
			if err := v.Write(ctx, uint64(off), pattern, false); err != nil {
				t.Error(err)
				return
			}
			dst := make([]byte, width)
			if err := v.Read(ctx, uint64(off), dst); err != nil || !bytes.Equal(dst, pattern) {
				t.Errorf("page mutation at %d: %v", off, err)
			}
		})
	}
	close(start)
	wg.Wait()
	must(t, v.Flush())
	if v.log.state.Stable != writers || v.coverage != 1 {
		t.Fatal("bad write sequence or page count")
	}
	checkData(t, v, want)
	must(t, v.Close())
	o.Create = false
	v = mount(t, o)
	checkData(t, v, want)
	seal(t, v)
	checkData(t, mount(t, options(t, b, 2)), want)
}

func TestSealAndCloseFencesConcurrentMutations(t *testing.T) {
	b := NewMemoryBackend()
	v := mount(t, options(t, b, 1))
	must(t, v.Write(t.Context(), 0, []byte("durable"), false))
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	b.SetFaults(Faults{BeforeCAS: func() error { close(entered); <-resume; return nil }})
	done := make(chan error, 1)
	go func() { _, err := v.SealAndClose(t.Context()); done <- err }()
	<-entered
	if !errors.Is(v.Write(t.Context(), 0, []byte("late"), true), ErrFenced) || !errors.Is(v.Trim(t.Context(), 0, PageSize, true), ErrFenced) {
		t.Fatal("late mutation accepted")
	}
	unblock()
	must(t, <-done)
	b.SetFaults(Faults{})
	next := mount(t, options(t, b, 2))
	out := make([]byte, 7)
	must(t, next.Read(t.Context(), 0, out))
	if string(out) != "durable" {
		t.Fatal("lost final write")
	}
}
