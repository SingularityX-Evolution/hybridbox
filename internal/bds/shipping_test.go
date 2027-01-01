package bds

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type shippingStore struct {
	*ReferenceBackend
	onPut func(context.Context, Digest, []byte) error
	lose  atomic.Bool
}

func (s *shippingStore) PutImmutable(ctx context.Context, key Digest, data []byte) error {
	if s.onPut != nil && bytes.HasPrefix(data, []byte(recoveryMagic)) {
		if err := s.onPut(ctx, key, data); err != nil {
			return err
		}
	}
	return s.ReferenceBackend.PutImmutable(ctx, key, data)
}

func (s *shippingStore) CompareAndSwapHead(ctx context.Context, id string, before Manifest, root Digest, next RecoveryHead) error {
	err := s.ReferenceBackend.CompareAndSwapHead(ctx, id, before, root, next)
	if err == nil && s.lose.Swap(false) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func TestRecoveryLargeFrameAndLostReply(t *testing.T) {
	b := &shippingStore{ReferenceBackend: NewMemoryBackend()}
	b.lose.Store(true)
	var puts atomic.Int32
	armed, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	b.onPut = func(ctx context.Context, _ Digest, data []byte) error {
		if len(data) > 1<<20 {
			return ErrRange
		}
		if puts.Add(1) == 2 {
			close(armed)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	o := options(t, b, 1)
	o.Size, o.CachePages = 4<<20, 8
	interval := time.Hour
	o.MicroSegmentInterval, o.MicroSegmentBytes = &interval, 1<<20
	v := mount(t, o)
	data := pagePattern(768)
	// A single unaligned 3 MiB WAL frame requires four bounded objects.
	must(t, v.Write(t.Context(), 1, data, false))
	if puts.Load() != 0 {
		t.Fatal("published before FLUSH")
	}
	must(t, v.Flush())
	select {
	case <-armed:
	case <-time.After(5 * time.Second):
		t.Fatal("threshold did not wake uploader")
	}
	m, err := b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Count != 0 {
		t.Fatal("partial large request was published")
	}
	unblock()
	m = waitManifest(t, o, func(m Manifest) bool { return m.Recovery.LastSeq == 1 })
	if m.Recovery.Count != 4 || m.Root != (Digest{}) {
		t.Fatal("fragmented request not atomic", m.Recovery.Count)
	}
	v.sealMu.Lock()
	applied := v.shipping.head == m.Recovery && v.shipping.offset == v.log.end
	v.sealMu.Unlock()
	if !applied {
		t.Fatal("lost CAS acknowledgement was not reconciled")
	}
	must(t, v.Close())
	o.WriterEpoch, o.Directory, o.Create = 2, t.TempDir(), false
	next := mount(t, o)
	checkData(t, next, append([]byte{0}, data...))
	if b.lose.Load() {
		t.Fatal("missing lost reply")
	}
	// A different epoch cannot extend an epoch-bound BDS1 hash. Consolidate
	// that prefix on the next durable mutation before appending a new chain.
	must(t, next.Write(t.Context(), 0, []byte("new"), true))
	_, merge, err := next.uploadNext()
	must(t, err)
	if !merge {
		t.Fatal("extended a previous writer's log")
	}
	seal(t, next)
	must(t, next.Write(t.Context(), 0, []byte("newer"), true))
	_, merge, err = next.uploadNext()
	must(t, err)
	if merge {
		t.Fatal("unexpected checkpoint")
	}
	m, err = b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Epoch != 2 || m.Recovery.Count != 1 || m.Recovery.LastSeq != 3 {
		t.Fatal("new recovery log not anchored at checkpoint")
	}
}

func TestRecoveryAutomaticConsolidation(t *testing.T) {
	b := NewMemoryBackend()
	o := options(t, b, 1)
	interval := 20 * time.Millisecond
	o.MicroSegmentInterval, o.MaxMicroSegments = &interval, 2
	v := mount(t, o)
	data := pagePattern(2)
	must(t, v.Write(t.Context(), 0, data[:PageSize], false))
	// The periodic worker must never read beyond the durable witness.
	time.Sleep(3 * interval)
	m, err := b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Count != 0 {
		t.Fatal("shipped unstable frame")
	}
	must(t, v.Flush())
	waitManifest(t, o, func(m Manifest) bool { return m.Recovery.Count == 1 })
	must(t, v.Write(t.Context(), PageSize, data[PageSize:], true))
	m = waitManifest(t, o, func(m Manifest) bool { return m.Root != (Digest{}) })
	if m.Recovery != (RecoveryHead{}) {
		t.Fatal("published a covered chain")
	}
	must(t, v.Close())
	if v.log.end != 0 || len(v.dirty) != 0 || v.shipping.offset != 0 {
		t.Fatal("retained old WAL positions")
	}
	o.WriterEpoch, o.Directory, o.Create = 2, t.TempDir(), false
	checkData(t, mount(t, o), data)
}

func TestRecoveryFenceAndShutdown(t *testing.T) {
	for _, mode := range []string{"close", "timeout", "takeover", "seal"} {
		t.Run(mode, func(t *testing.T) {
			b := &shippingStore{ReferenceBackend: NewMemoryBackend()}
			entry, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var attempts atomic.Int32
			b.onPut = func(ctx context.Context, _ Digest, _ []byte) error {
				if attempts.Add(1) != 1 {
					return nil
				}
				close(entry)
				defer close(finished)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-release:
					return nil
				}
			}
			o := options(t, b, 1)
			period := 10 * time.Millisecond
			o.MicroSegmentInterval = &period
			o.Fence = NewLeaseFence(1, time.Minute)
			v := mount(t, o)
			data := pagePattern(3)
			must(t, v.Write(t.Context(), 0, data, true))
			select {
			case <-entry:
			case <-time.After(3 * time.Second):
				t.Fatal("no upload")
			}
			// Publication owns the fd but cannot block local writes or FLUSH.
			barrier := make(chan error, 1)
			go func() {
				err := v.Write(t.Context(), PageSize+11, []byte("racing"), true)
				if err == nil {
					err = v.Trim(t.Context(), 2*PageSize, PageSize, false)
				}
				if err == nil {
					err = v.Flush()
				}
				barrier <- err
			}()
			select {
			case err := <-barrier:
				must(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("foreground barrier waited on network")
			}
			copy(data[PageSize+11:], "racing")
			clear(data[2*PageSize:])
			checkData(t, v, data)
			switch mode {
			case "takeover":
				_, err := b.Claim(t.Context(), o.VolumeID, o.Size, 2, false)
				must(t, err)
				unblock()
				select {
				case <-v.shipping.done:
				case <-time.After(3 * time.Second):
					t.Fatal("worker was not fenced")
				}
				if !errors.Is(v.Flush(), ErrFenced) || !errors.Is(o.Fence.CheckWrite(1), ErrFenced) || !v.Quarantined() || attempts.Load() != 1 {
					t.Fatal("stale writer kept running")
				}
				m, err := b.Current(t.Context(), o.VolumeID)
				must(t, err)
				if m.WriterEpoch != 2 || m.Recovery.Count != 0 {
					t.Fatal("old writer published")
				}
			case "seal":
				result := make(chan error, 1)
				go func() { _, err := v.Seal(t.Context()); result <- err }()
				unblock()
				select {
				case err := <-result:
					must(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("seal blocked")
				}
				must(t, v.Close())
				o.Fence = nil
				o.WriterEpoch, o.Directory, o.Create = 2, t.TempDir(), false
				checkData(t, mount(t, o), data)
			default:
				start := time.Now()
				if mode == "close" {
					must(t, v.Close())
				} else {
					ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
					defer cancel()
					if _, err := v.SealAndClose(ctx); err == nil {
						t.Fatal("timed out seal succeeded")
					}
				}
				select {
				case <-finished:
				default:
					t.Fatal("background request survived shutdown")
				}
				t.Logf("%s interrupted upload in %v", mode, time.Since(start))
				if time.Since(start) >= 250*time.Millisecond {
					t.Fatal("slow cancellation")
				}
			}
		})
	}
}

func TestRecoveryConfiguration(t *testing.T) {
	for _, change := range []func(*Options){
		func(o *Options) { d := -time.Second; o.MicroSegmentInterval = &d },
		func(o *Options) { o.MicroSegmentBytes = (1 << 20) - 1 },
		func(o *Options) { o.MicroSegmentBytes = (4 << 20) + 1 },
		func(o *Options) { o.MaxMicroSegments = -1 },
		func(o *Options) { o.MaxMicroSegments = MaxRecoverySegments + 1 },
		func(o *Options) {
			o.Backend = &objectMeter{ObjectBackend: o.Backend}
			d := time.Second
			o.MicroSegmentInterval = &d
		},
	} {
		o := options(t, NewMemoryBackend(), 1)
		change(&o)
		if v, err := Open(t.Context(), o); !errors.Is(err, ErrRange) {
			if v != nil {
				v.Close()
			}
			t.Fatal("invalid configuration accepted", err)
		}
	}
	o := options(t, NewMemoryBackend(), 1)
	o.MicroSegmentInterval = new(time.Duration)
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, pagePattern(1), true))
	if v.shipping.wake != nil || v.shipping.done != nil {
		t.Fatal("disabled worker started")
	}
}

func TestRecoveryRejectsCorruptLocalFrame(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.MicroSegmentInterval = new(time.Duration)
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, pagePattern(2), true))
	if _, err := v.log.file.WriteAt([]byte("broken"), frameHeader); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.uploadNext(); !errors.Is(err, ErrCorrupt) {
		t.Fatal("published damaged local WAL", err)
	}
	m, err := o.Backend.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Count != 0 {
		t.Fatal("advanced damaged prefix")
	}
}

func TestRecoveryNativeS3(t *testing.T) {
	b, _ := emulate(t)
	o := options(t, b, 1)
	o.MicroSegmentInterval = new(time.Duration)
	v := mount(t, o)
	data := pagePattern(4)
	must(t, v.Write(t.Context(), 0, data, true))
	_, _, err := v.uploadNext()
	must(t, err)
	m, err := b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Count != 1 {
		t.Fatal("no native head")
	}
	key := m.Recovery.Tip()
	now := time.Now().Add(2 * time.Hour)
	g, err := planGC(t.Context(), b, GCPolicy{Grace: time.Hour}, func() time.Time { return now })
	must(t, err)
	if len(g.Candidates()) != 0 {
		t.Fatal("live object marked unreachable")
	}
	must(t, v.Close())
	o.Directory, o.WriterEpoch, o.Create = t.TempDir(), 2, false
	next := mount(t, o)
	checkData(t, next, data)
	seal(t, next)
	m, err = b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if m.Recovery.Count != 0 {
		t.Fatal("S3 did not retire log")
	}
	g, err = planGC(t.Context(), b, GCPolicy{Grace: time.Hour}, func() time.Time { return now })
	must(t, err)
	keys := g.Candidates()
	if len(keys) != 1 || keys[0] != key {
		t.Fatal("wrong retired set", keys)
	}
	now = now.Add(2 * time.Hour)
	n, err := g.Sweep(t.Context(), 1)
	must(t, err)
	if n != 1 {
		t.Fatal("did not sweep")
	}
	if _, err = b.Head(t.Context(), key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestRecoveryDefaultInterval(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	v := mount(t, o)
	if v.shipping.interval != 1500*time.Millisecond || v.shipping.size != 2<<20 || v.shipping.limit != MaxRecoverySegments {
		t.Fatal("wrong defaults")
	}
	must(t, v.Write(t.Context(), 0, pagePattern(1), false))
	must(t, v.Flush())
	start := time.Now()
	m := waitManifest(t, o, func(m Manifest) bool { return m.Recovery.Count != 0 })
	if m.Root != (Digest{}) || m.Recovery.LastSeq != 1 || m.Recovery.Count != 1 {
		t.Fatal("small durable write did not use the periodic worker")
	}
	t.Logf("default timer: 4 KiB FLUSH to visible recovery point in %v", time.Since(start))
}

func TestRecoveryStaleReaderAfterFence(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.Fence, o.AllowStaleReads = NewLeaseFence(1, time.Minute), true
	period := time.Hour
	o.MicroSegmentInterval = &period
	v := mount(t, o)
	data := pagePattern(1)
	must(t, v.Write(t.Context(), 0, data, true))
	must(t, o.Fence.Renew(2, time.Minute))
	v.shipping.wake <- struct{}{}
	select {
	case <-v.shipping.done:
	case <-time.After(5 * time.Second):
		t.Fatal("fenced uploader did not stop")
	}
	must(t, o.Fence.CheckWrite(2))
	if !errors.Is(v.Flush(), ErrFenced) || !errors.Is(v.Trim(t.Context(), 0, PageSize, true), ErrFenced) {
		t.Fatal("old writer accepted a mutation")
	}
	checkData(t, v, data)
}

func TestRecoveryRetriesFailedUpload(t *testing.T) {
	var attempts atomic.Int32
	b := &shippingStore{ReferenceBackend: NewMemoryBackend()}
	b.onPut = func(_ context.Context, _ Digest, _ []byte) error {
		if attempts.Add(1) == 1 {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	o := options(t, b, 1)
	period := 20 * time.Millisecond
	o.MicroSegmentInterval = &period
	v := mount(t, o)
	data := pagePattern(1)
	must(t, v.Write(t.Context(), 0, data, true))
	m := waitManifest(t, o, func(m Manifest) bool { return m.Recovery.LastSeq == 1 })
	if m.Recovery.Count != 1 || attempts.Load() != 2 || v.Quarantined() {
		t.Fatal("transient failure changed the recovery prefix", attempts.Load())
	}
	must(t, v.Close())
	checkData(t, mount(t, options(t, b, 2)), data)
}
