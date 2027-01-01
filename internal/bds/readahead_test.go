package bds

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestColdRangeRequests(t *testing.T) {
	b, _ := emulate(t)
	o := options(t, b, 1)
	o.Size = 64 * PageSize
	v := mount(t, o)
	data := pagePattern(64)
	must(t, v.Write(t.Context(), 0, data, true))
	root := seal(t, v)
	must(t, v.Close())

	var heads, indexes, ranges atomic.Int32
	wire := b.transport
	b.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "HEAD" {
			heads.Add(1)
		}
		if r.Method == "GET" && r.Header.Get("Range") != "" {
			if strings.HasSuffix(r.URL.Path, blobKey(root)) {
				indexes.Add(1)
			} else {
				ranges.Add(1)
			}
		}
		return wire.RoundTrip(r)
	})
	defer func() { b.transport = wire }()
	o.Directory, o.Create, o.WriterEpoch = t.TempDir(), false, 2
	cold := mount(t, o)
	openHeads := heads.Swap(0)
	var page [PageSize]byte
	for p := range 64 {
		must(t, cold.Read(t.Context(), uint64(p*PageSize), page[:]))
		if !bytes.Equal(page[:], data[p*PageSize:(p+1)*PageSize]) {
			t.Fatal("wrong page", p)
		}
	}
	// A random pass within the same window must hit the verified pages.
	for _, p := range rand.New(rand.NewSource(87)).Perm(64) {
		must(t, cold.Read(t.Context(), uint64(p*PageSize), page[:]))
		if !bytes.Equal(page[:], data[p*PageSize:(p+1)*PageSize]) {
			t.Fatal("wrong cached page", p)
		}
	}
	t.Logf("mount HEAD=%d index GET=%d, 64 page reads HEAD=%d Range GET=%d", openHeads, indexes.Load(), heads.Load(), ranges.Load())
	if openHeads != 1 || indexes.Load() != 1 || heads.Load() != 0 || ranges.Load() != 1 {
		t.Fatal("redundant cold requests")
	}
}

func pagePattern(n int) []byte {
	data := make([]byte, n*PageSize)
	rand.New(rand.NewSource(836)).Read(data)
	return data
}

func sealedPages(t *testing.T, pages int) (*ReferenceBackend, Options, []byte) {
	t.Helper()
	b := NewMemoryBackend()
	o := segmentOptions(t, b, 1)
	o.Size = uint64(pages * PageSize)
	v := mount(t, o)
	data := pagePattern(pages)
	must(t, v.Write(t.Context(), 0, data, true))
	seal(t, v)
	must(t, v.Close())
	o.Create, o.WriterEpoch, o.Directory = false, 2, t.TempDir()
	return b, o, data
}

// Exercise the real scoped HTTP adapter. The reference store stands in for
// the controller and counts the requests sent by the node.
func TestPinnedIndexAndRetirement(t *testing.T) {
	b, o, data := sealedPages(t, 256)
	m, err := b.Current(t.Context(), o.VolumeID)
	must(t, err)
	var heads, indexes, ranges atomic.Int32
	o.Backend = &ProxyBackend{ManifestStore: b, Lease: "test", Path: "/objects", Do: func(r *http.Request) (*http.Response, error) {
		key, ok := parseDigest(strings.TrimPrefix(r.URL.Path, "/objects/"))
		if !ok {
			return nil, ErrRange
		}
		size, err := b.Head(r.Context(), key)
		if err != nil {
			return nil, err
		}
		if r.Method == "HEAD" {
			heads.Add(1)
			return &http.Response{StatusCode: 200, ContentLength: size, Body: http.NoBody}, nil
		}
		var first, last int64
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &first, &last); err != nil {
			return nil, err
		}
		if key == m.Root {
			indexes.Add(1)
		} else {
			ranges.Add(1)
		}
		raw, err := b.GetRange(r.Context(), key, first, last-first+1)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 206, ContentLength: int64(len(raw)),
			Header: http.Header{"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", first, last, size)}},
			Body:   io.NopCloser(bytes.NewReader(raw))}, nil
	}}
	o.CachePages = 1
	v := mount(t, o)
	old := v.index.Pages[0].Segment
	if len(v.index.segments) != 1 || heads.Swap(0) != 1 || ranges.Load() != 0 {
		t.Fatal("expected only the root at cold open")
	}
	rng := rand.New(rand.NewSource(124))
	for _, p := range rng.Perm(255) {
		off := (p+1)*PageSize - 11
		var dst [53]byte
		must(t, v.Read(t.Context(), uint64(off), dst[:]))
		if !bytes.Equal(dst[:], data[off:off+len(dst)]) {
			t.Fatal("cross-page read", p)
		}
	}
	t.Logf("255 random cross-page reads, index GETs including mount=%d, data ranges=%d, extra HEADs=%d", indexes.Load(), ranges.Load(), heads.Load())
	if indexes.Load() != 1 || ranges.Load() < 200 || heads.Load() != 0 {
		t.Fatal("index was not pinned or too few genuine cache misses")
	}
	// Switch the fixture back to its underlying store for publication.
	v.opts.Backend = b
	must(t, v.Trim(t.Context(), 0, PageSize, true))
	clear(data[:PageSize])
	_, err = v.Compact(t.Context())
	must(t, err)
	if len(v.index.segments) != 1 || v.index.segments[old] != nil || v.index.Header.Count != 256 || v.cache.clean.Len() != 0 {
		t.Fatal("retired segment survived compaction")
	}
	checkData(t, v, data)
}

func TestReadAheadLimits(t *testing.T) {
	for _, n := range []int{-1, PageSize, 128<<10 + 1, 1<<20 + PageSize} {
		o := options(t, NewMemoryBackend(), 1)
		o.ReadAheadBytes = &n
		if _, err := Open(t.Context(), o); !errors.Is(err, ErrRange) {
			t.Fatal("invalid window", n, err)
		}
	}
	for _, n := range []int{0, 128 << 10, 132 << 10, 1 << 20} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			b, o, data := sealedPages(t, 257)
			o.ReadAheadBytes = &n
			v := mount(t, o)
			if v.opts.CachePages*PageSize != 128<<20 {
				t.Fatal("unexpected default cache size")
			}
			var calls atomic.Int32
			b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
				calls.Add(1)
				if off != segmentHeader || len(raw) != max(PageSize, n) {
					return nil, ErrRange
				}
				return raw, nil
			}})
			checkData(t, v, data[:max(n, PageSize)])
			if calls.Load() != 1 {
				t.Fatal("window was not coalesced")
			}
		})
	}
}

func TestReadAheadBoundaries(t *testing.T) {
	for _, op := range []string{"write", "trim", "sealed-write", "sealed-trim", "slot"} {
		t.Run(op, func(t *testing.T) {
			b, o, data := sealedPages(t, 64)
			v := mount(t, o)
			switch op {
			case "write", "sealed-write":
				must(t, v.Write(t.Context(), 4*PageSize, bytes.Repeat([]byte{3}, PageSize), false))
			case "trim", "sealed-trim":
				must(t, v.Trim(t.Context(), 4*PageSize, PageSize, false))
			case "slot":
				// A legal sparse map need not list slots in physical order.
				v.index.Pages[4], v.index.Pages[5] = v.index.Pages[5], v.index.Pages[4]
			}
			if strings.HasPrefix(op, "sealed") {
				seal(t, v)
			}
			b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
				if off != segmentHeader || len(raw) != 4*PageSize {
					return nil, ErrRange
				}
				return raw, nil
			}})
			checkData(t, v, data[:4*PageSize])
			if v.cache.clean.Len() != 4 {
				t.Fatal("read ahead crossed an override")
			}
		})
	}
}

func TestReadAheadOverlappingFlights(t *testing.T) {
	for _, first := range []int{0, 32} {
		t.Run(fmt.Sprint(first), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, o, data := sealedPages(t, 64)
				v := mount(t, o)
				release := make(chan struct{})
				type interval struct{ off, size int64 }
				calls := make(chan interval, 32)
				b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
					calls <- interval{off, int64(len(raw))}
					<-release
					return raw, nil
				}})
				var wg sync.WaitGroup
				read := func(p int) {
					wg.Go(func() {
						var dst [PageSize]byte
						if err := v.Read(t.Context(), uint64(p*PageSize), dst[:]); err != nil || !bytes.Equal(dst[:], data[p*PageSize:(p+1)*PageSize]) {
							t.Errorf("page %d: %v", p, err)
						}
					})
					synctest.Wait()
				}
				read(first)
				for _, p := range []int{0, 7, 13, 31, 32, 49, 55, 63} {
					read(p)
				}
				close(release)
				wg.Wait()
				close(calls)
				want := []interval{{segmentHeader + int64(first*PageSize), int64((64 - first) * PageSize)}}
				if first != 0 {
					want = append(want, interval{segmentHeader, int64(first * PageSize)})
				}
				for got := range calls {
					if len(want) == 0 || got != want[0] {
						t.Fatal("overlapping or repeated request", got)
					}
					want = want[1:]
				}
				if len(want) != 0 || len(v.cache.loading) != 0 {
					t.Fatal("incomplete window")
				}
			})
		})
	}
}

func TestReadAheadConcurrentMutation(t *testing.T) {
	for _, publish := range []bool{false, true} {
		t.Run(fmt.Sprint(publish), func(t *testing.T) {
			b, o, data := sealedPages(t, 64)
			v := mount(t, o)
			entered, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			var blocked atomic.Bool
			b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
				if off == segmentHeader && len(raw) == 64*PageSize && blocked.CompareAndSwap(false, true) {
					close(entered)
					<-release
				}
				return raw, nil
			}})
			got := make([]byte, len(data))
			done := make(chan error, 1)
			go func() { done <- v.Read(t.Context(), 0, got) }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("merged read never started")
			}
			patch := bytes.Repeat([]byte{9}, PageSize)
			mutations := make(chan error, 1)
			go func() {
				err := v.Write(t.Context(), 6*PageSize, patch, false)
				if err == nil {
					err = v.Trim(t.Context(), 17*PageSize, PageSize, false)
				}
				if err == nil {
					err = v.Flush()
				}
				if err == nil && publish {
					_, err = v.Seal(t.Context())
				}
				mutations <- err
			}()
			select {
			case err := <-mutations:
				must(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("read held the volume lock during network I/O")
			}
			copy(data[6*PageSize:], patch)
			clear(data[17*PageSize : 18*PageSize])
			resume()
			must(t, <-done)
			if !bytes.Equal(data, got) {
				t.Fatal("torn read or stale data after concurrent write and TRIM")
			}
			for _, p := range []uint64{6, 17} {
				if el := v.cache.clean.byPage[p]; el != nil && !bytes.Equal(el.Value.(cachedPage).data, data[p*PageSize:(p+1)*PageSize]) {
					t.Fatal("stale speculative page cached", p)
				}
			}
			checkData(t, v, data)
			seal(t, v)
			checkData(t, v, data)
		})
	}
}

func TestReadAheadReusedSegment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, o, data := sealedPages(t, 64)
		v := mount(t, o)
		old := v.index.Pages[1]
		release := make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		defer resume()
		b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
			if off == segmentHeader && len(raw) == len(data) {
				<-release
			}
			return raw, nil
		}})
		done := make(chan error, 1)
		var got [PageSize]byte
		go func() { done <- v.Read(t.Context(), 0, got[:]) }()
		synctest.Wait()
		if len(v.cache.loading) != 64 {
			t.Fatal("missing reservations")
		}
		// Write identical bytes and repack while the request is blocked.
		// The segment, slot and page hash alone cannot detect this write.
		must(t, v.Write(t.Context(), PageSize, data[PageSize:2*PageSize], false))
		_, err := v.Compact(t.Context())
		must(t, err)
		resume()
		must(t, <-done)
		if !bytes.Equal(got[:], data[:PageSize]) || v.index.Pages[1] != old ||
			v.cache.clean.byPage[1] != nil || v.cache.clean.Len() != 63 {
			t.Fatal("stale reservation survived a write and reuse of the very same slot")
		}
		checkData(t, v, data)
	})
}

func TestReadAheadCorruption(t *testing.T) {
	for _, mode := range []string{"short", "extra", "target", "neighbor"} {
		t.Run(mode, func(t *testing.T) {
			b, o, data := sealedPages(t, 64)
			v := mount(t, o)
			const neighbor = 5
			b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
				switch mode {
				case "short":
					return raw[:len(raw)-1], nil
				case "extra":
					return append(raw, 1), nil
				case "target":
					raw[0] ^= 1
				case "neighbor":
					i := neighbor*PageSize + segmentHeader - off
					if i >= 0 && i < int64(len(raw)) {
						raw[i] ^= 1
					}
				}
				return raw, nil
			}})
			p := connect(t, v)
			var target uint64
			if mode == "neighbor" {
				got := p.command(cmdRead, 0, 0, PageSize, nil, 0)
				if !bytes.Equal(got, data[:PageSize]) || v.Quarantined() || v.cache.clean.byPage[neighbor] != nil || v.cache.clean.Len() != 63 {
					t.Fatal("bad neighbor spoiled the requested page or reached cache")
				}
				target = neighbor
			}
			p.command(cmdRead, 0, target*PageSize, PageSize, nil, nbdEIO)
			p.disconnect()
			if !v.Quarantined() || v.cache.clean.byPage[target] != nil {
				t.Fatal("invalid target page accepted")
			}
		})
	}
}

func TestReadAheadShutdown(t *testing.T) {
	type listenerKey struct{}
	for _, mode := range []string{"close", "seal-timeout", "direct", "listener"} {
		t.Run(mode, func(t *testing.T) {
			b, o, _ := sealedPages(t, 64)
			entered, canceled := make(chan context.Context, 1), make(chan struct{})
			o.Backend = &contextHookBackend{ObjectBackend: b, onGet: func(ctx context.Context, _ Digest, off, n int64) ([]byte, bool, error) {
				if off != segmentHeader || n != 64*PageSize {
					return nil, false, nil
				}
				entered <- ctx
				<-ctx.Done()
				close(canceled)
				return nil, true, ctx.Err()
			}}
			o.Fence = NewLeaseFence(o.WriterEpoch, time.Minute)
			v := mount(t, o)
			listenerCtx, stopListener := context.WithCancel(context.WithValue(context.Background(), listenerKey{}, mode))
			defer stopListener()
			if mode == "direct" {
				go func() { _ = v.Read(context.Background(), 0, make([]byte, PageSize)) }()
			} else {
				l, err := v.ListenNBD(listenerCtx)
				must(t, err)
				p := listenerPeer(t, l)
				p.option(optName, []byte(l.token))
				p.read(10)
				if mode == "seal-timeout" {
					p.submit(cmdWrite, 0, 0, 512, make([]byte, 512))
				} else {
					p.submit(cmdRead, 0, 0, 512, nil)
				}
			}
			select {
			case request := <-entered:
				if mode != "direct" && request.Value(listenerKey{}) != mode {
					t.Fatal("listener context values lost")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("merged read not in flight")
			}
			start := time.Now()
			if mode == "seal-timeout" {
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				if _, err := v.SealAndClose(ctx); err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
					t.Fatal("admitted partial write was not drained until timeout", err)
				}
			} else if mode == "listener" {
				// The listener alone must interrupt its request even while
				// the volume itself remains open.
				stopListener()
				if v.ioCtx.Err() != nil {
					t.Fatal("listener cancellation stopped the volume")
				}
			} else {
				must(t, v.Close())
			}
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("request context still live")
			}
			elapsed := time.Since(start)
			t.Logf("shutdown and request cancellation took %v", elapsed)
			if elapsed >= 250*time.Millisecond || v.Quarantined() {
				t.Fatal("shutdown failed to promptly interrupt read")
			}
		})
	}
}

func TestPinnedSegmentLength(t *testing.T) {
	b, _ := emulate(t)
	o := options(t, b, 1)
	o.Size = 64 * PageSize
	o.ReadAheadBytes = new(int)
	v := mount(t, o)
	data := pagePattern(64)
	must(t, v.Write(t.Context(), 0, data, true))
	seal(t, v)
	old := v.index.Pages[0].Segment
	must(t, v.Trim(t.Context(), 16*PageSize, 48*PageSize, true))
	seal(t, v)
	must(t, v.Close())
	o.Directory, o.Create, o.WriterEpoch = t.TempDir(), false, 2
	cold := mount(t, o)
	bounds := cold.index.segments[old]
	if bounds == nil || bounds.minimum != segmentHeader+16*PageSize || bounds.total.Load() != 0 {
		t.Fatal("lost live slot bound or fetched segment eagerly")
	}
	checkData(t, cold, data[:PageSize])
	if bounds.total.Load() != segmentHeader+64*PageSize {
		t.Fatal("discarded tail slots changed the physical length")
	}
	// A different, aligned length still covers all live slots. It must
	// nevertheless be rejected after the first observation.
	wire := b.transport
	b.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := wire.RoundTrip(r)
		if err == nil && r.Method == "GET" && strings.HasSuffix(r.URL.Path, blobKey(old)) {
			interval, _, _ := strings.Cut(resp.Header.Get("Content-Range"), "/")
			resp.Header.Set("Content-Range", fmt.Sprintf("%s/%d", interval, segmentHeader+32*PageSize))
		}
		return resp, err
	})
	defer func() { b.transport = wire }()
	if err := cold.Read(t.Context(), PageSize, make([]byte, 1)); !errors.Is(err, ErrCorrupt) || cold.cache.clean.byPage[1] != nil {
		t.Fatal("accepted changed segment length", err)
	}
}

func TestReadAcrossWindowsIsAtomic(t *testing.T) {
	b, o, data := sealedPages(t, 128)
	v := mount(t, o)
	blocked, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	b.SetFaults(Faults{Range: func(_ Digest, off int64, raw []byte) ([]byte, error) {
		if off == segmentHeader+64*PageSize {
			close(blocked)
			<-release
		}
		return raw, nil
	}})
	got := make([]byte, len(data))
	done := make(chan error, 1)
	go func() { done <- v.Read(t.Context(), 0, got) }()
	select {
	case <-blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("second window not reached")
	}
	// The first page of this atomic write has already been copied to dst.
	patch := bytes.Repeat([]byte{17}, 2*PageSize)
	must(t, v.Write(t.Context(), 63*PageSize, patch, false))
	copy(data[63*PageSize:], patch)
	resume()
	must(t, <-done)
	if !bytes.Equal(got, data) {
		t.Fatal("read mixed different versions of a two-page write")
	}
}

func TestReadAheadAtDirtyCapacity(t *testing.T) {
	b, o, data := sealedPages(t, 128)
	o.CachePages = 64
	v := mount(t, o)
	patch := bytes.Repeat([]byte{32}, 64*PageSize)
	must(t, v.Write(t.Context(), 64*PageSize, patch, false))
	copy(data[64*PageSize:], patch)
	var calls atomic.Int32
	b.SetFaults(Faults{Range: func(_ Digest, _ int64, raw []byte) ([]byte, error) {
		calls.Add(1)
		return raw, nil
	}})
	for p := range 64 {
		var dst [PageSize]byte
		must(t, v.Read(t.Context(), uint64(p*PageSize), dst[:]))
		if !bytes.Equal(dst[:], data[p*PageSize:(p+1)*PageSize]) {
			t.Fatal("wrong page", p)
		}
		checkHotLimit(t, v)
	}
	if calls.Load() != 1 || len(v.dirty) != 64 {
		t.Fatalf("GETs=%d dirty positions=%d", calls.Load(), len(v.dirty))
	}
	checkData(t, v, data)
}
