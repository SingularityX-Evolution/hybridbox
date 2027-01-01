package bds

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// Only intercept the page range. Mount still reads the sealed index.
type pageSource struct {
	ObjectBackend
	segment Digest
	fetch   func(context.Context) ([]byte, error)
}

func (s pageSource) GetRange(ctx context.Context, key Digest, off, n int64) ([]byte, error) {
	if key == s.segment {
		return s.fetch(ctx)
	}
	return s.ObjectBackend.GetRange(ctx, key, off, n)
}

func coldPage(t *testing.T, fetch func(context.Context) ([]byte, error)) *Volume {
	t.Helper()
	b := NewMemoryBackend()
	parent := mount(t, segmentOptions(t, b, 1))
	must(t, parent.Write(t.Context(), 0, []byte{42}, false))
	seal(t, parent)
	return mount(t, options(t, pageSource{b, parent.index.Pages[0].Segment, fetch}, 2))
}

func validPage() []byte {
	p := make([]byte, PageSize)
	p[0] = 42
	return p
}

// Wait for the reader to join its flight before changing any inputs.
func readPage(v *Volume, ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() {
		var dst [1]byte
		err := v.Read(ctx, 0, dst[:])
		if err == nil && dst[0] != 42 {
			err = errors.New("unexpected page contents")
		}
		result <- err
	}()
	synctest.Wait()
	return result
}

func TestFlightLeaderCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		calls := 0
		v := coldPage(t, func(ctx context.Context) ([]byte, error) {
			calls++
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return validPage(), nil
			}
		})
		ctx, cancel := context.WithCancel(t.Context())
		leader := readPage(v, ctx)
		follower := readPage(v, t.Context())
		cancel()
		if err := <-leader; err != context.Canceled {
			t.Fatalf("leader: %v", err)
		}
		close(release)
		must(t, <-follower)
		must(t, <-readPage(v, t.Context()))
		if calls != 1 || v.Quarantined() || v.cache.clean.byPage[0] == nil {
			t.Fatalf("calls=%d, quarantined=%v", calls, v.Quarantined())
		}
	})
}

func TestFlightAllCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		canceled, retire, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		calls := 0
		v := coldPage(t, func(ctx context.Context) ([]byte, error) {
			calls++
			if calls == 1 {
				<-ctx.Done()
				close(canceled)
				<-retire
				return nil, os.ErrNotExist
			}
			<-release
			return validPage(), nil
		})
		ctx1, cancel1 := context.WithCancel(t.Context())
		ctx2, cancel2 := context.WithCancel(t.Context())
		first := readPage(v, ctx1)
		second := readPage(v, ctx2)
		old := v.cache.loading[0]
		cancel2()
		if err := <-second; err != context.Canceled {
			t.Fatalf("follower: %v", err)
		}
		synctest.Wait()
		select {
		case <-canceled:
			t.Fatal("canceled with a live waiter")
		default:
		}
		cancel1()
		if err := <-first; err != context.Canceled {
			t.Fatalf("leader: %v", err)
		}
		<-canceled
		// An abandoned request must neither evict its replacement nor
		// publish a failure after the last reader released the mapping.
		next := readPage(v, t.Context())
		close(retire)
		<-old.done
		if old.err != context.Canceled || v.Quarantined() {
			t.Fatalf("abandoned request: %v", old.err)
		}
		joined := readPage(v, t.Context())
		close(release)
		must(t, <-next)
		must(t, <-joined)
		if calls != 2 || v.Quarantined() {
			t.Fatalf("calls=%d, quarantined=%v", calls, v.Quarantined())
		}
	})
}

func TestFlightCorruptionAtDeadline(t *testing.T) {
	for _, fault := range []string{"corrupt", "missing"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				release := make(chan struct{})
				v := coldPage(t, func(ctx context.Context) ([]byte, error) {
					calls++
					if calls == 3 {
						<-release
					}
					if fault == "missing" {
						return nil, os.ErrNotExist
					}
					return make([]byte, PageSize), nil
				})
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				leader := readPage(v, ctx)
				follower := readPage(v, t.Context())
				// Advance virtual time only once the last attempt is in flight.
				synctest.Sleep(time.Second)
				if err := <-leader; err != context.DeadlineExceeded {
					t.Fatalf("leader: %v", err)
				}
				close(release)
				want := ErrCorrupt
				if fault == "missing" {
					want = os.ErrNotExist
				}
				if err := <-follower; !errors.Is(err, want) || !v.Quarantined() || calls != 3 {
					t.Fatalf("err=%v quarantined=%v calls=%d", err, v.Quarantined(), calls)
				}
				if err := v.Flush(); !errors.Is(err, ErrQuarantined) {
					t.Fatalf("flush: %v", err)
				}
			})
		})
	}
}

func TestFlightCanceledAfterVerification(t *testing.T) {
	// Stop exactly between verification and taking the cache lock. The
	// last waiter has detached by the time the failure is published.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	source := pageSource{fetch: func(context.Context) ([]byte, error) {
		calls++
		return nil, os.ErrNotExist
	}}
	f := &flight{ctx: ctx, done: make(chan struct{})}
	f.data, f.err = getVerified(ctx, source, Digest{}, 0, PageSize, Digest{}, nil)
	if calls != 3 || !errors.Is(f.err, os.ErrNotExist) {
		t.Fatalf("calls=%d err=%v", calls, f.err)
	}
	cancel()
	v := &Volume{cache: newCache(1)}
	v.finishFlight(f)
	if !v.Quarantined() {
		t.Fatal("lost a confirmed failure on the last cancellation")
	}
}
