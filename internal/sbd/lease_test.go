package sbd

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLeaseFenceMonotonic(t *testing.T) {
	var elapsed time.Duration
	f := newLeaseFence(3, time.Second, func() time.Duration { return elapsed })
	if f.Renew(2, time.Hour) == nil || f.Renew(3, time.Second) == nil || f.CheckRead(4) == nil {
		t.Fatal("regression accepted")
	}
	elapsed = time.Second / 2
	must(t, f.Renew(3, time.Second))
	elapsed = time.Second
	must(t, f.CheckWrite(3))
	session, _, err := f.binding(3)
	must(t, err)
	must(t, f.Renew(4, time.Second))
	if session.Err() == nil || f.CheckWrite(3) == nil {
		t.Fatal("epoch transition")
	}
	elapsed = 2 * time.Second
	if f.CheckWrite(4) == nil || f.CheckRead(4) == nil || f.Renew(5, time.Hour) == nil {
		t.Fatal("expired lease revived")
	}
	elapsed = 0
	if f.CheckWrite(4) == nil || f.Renew(5, time.Hour) == nil {
		t.Fatal("clock rollback revived expired lease")
	}
	f = NewLeaseFence(1, time.Hour)
	f.Revoke()
	f.Revoke()
	if f.CheckWrite(1) == nil || f.Renew(2, time.Hour) == nil {
		t.Fatal("revocation reversed")
	}
}

func TestLeaseFenceWireExpiry(t *testing.T) {
	var now atomic.Int64
	o := options(t, NewMemoryBackend(), 1)
	o.Fence = newLeaseFence(1, time.Hour, func() time.Duration { return time.Duration(now.Load()) })
	v := mount(t, o)
	p := connect(t, v)
	p.command(cmdWrite, 0, 0, 1, []byte{1}, 0)
	before := directoryImage(t, o.Directory)
	now.Store(int64(time.Hour))
	p.command(cmdWrite, flagFUA, 0, 1, []byte{2}, nbdEIO)
	p.command(cmdTrim, flagFUA, 0, 1, nil, nbdEIO)
	p.command(cmdFlush, 0, 0, 0, nil, nbdEIO)
	p.command(cmdRead, 0, 0, 1, nil, nbdEIO)
	if _, err := v.Seal(t.Context()); !errors.Is(err, ErrFenced) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, directoryImage(t, o.Directory)) {
		t.Fatal("fenced I/O changed durable state")
	}
	p.disconnect()
}

func TestLeaseFenceConcurrentRevoke(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	o := options(t, b, 1)
	o.Fence = NewLeaseFence(1, time.Hour)
	v := mount(t, o)
	p := connect(t, v)
	must(t, v.Write(ctx, 0, []byte("one"), true))
	pending, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	b.SetFaults(Faults{BeforeCAS: func() error { close(pending); <-release; return nil }})
	result := make(chan error, 1)
	go func() { _, err := v.Seal(ctx); result <- err }()
	select {
	case <-pending:
	case <-time.After(3 * time.Second):
		t.Fatal("no seal")
	}
	var wg sync.WaitGroup
	for _, op := range []func() error{
		func() error { return v.Write(ctx, 0, []byte("two"), true) },
		func() error { return v.Trim(ctx, PageSize, PageSize, true) }, v.Flush,
	} {
		wg.Go(func() {
			if err := op(); err != nil && !errors.Is(err, ErrFenced) {
				t.Error(err)
			}
			<-release
			if !errors.Is(op(), ErrFenced) {
				t.Error("success after revocation")
			}
		})
	}
	o.Fence.Revoke()
	unblock()
	wg.Wait()
	if err := <-result; !errors.Is(err, ErrFenced) {
		t.Fatal(err)
	}
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("session still open")
	}
	m, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	if m.Root != (Digest{}) {
		t.Fatal("published while revoked")
	}
}

type revokeAfterCAS struct {
	ObjectBackend
	fence *LeaseFence
}

func (b revokeAfterCAS) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, root Digest) error {
	err := b.ObjectBackend.CompareAndSwapManifest(ctx, id, epoch, parent, root)
	b.fence.Revoke()
	return err
}

func TestLeaseFenceLostAck(t *testing.T) {
	f := NewLeaseFence(1, time.Hour)
	b := NewMemoryBackend()
	o := options(t, revokeAfterCAS{b, f}, 1)
	o.Fence = f
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, []byte("durable"), true))
	before := directoryImage(t, o.Directory)
	if _, err := v.Seal(t.Context()); !errors.Is(err, ErrFenced) {
		t.Fatal("acknowledged after revoke", err)
	}
	if !reflect.DeepEqual(before, directoryImage(t, o.Directory)) {
		t.Fatal("checkpoint after revoke")
	}
	must(t, v.Close())
	o.Create, o.Fence, o.Backend = false, NewLeaseFence(1, time.Hour), b
	checkData(t, mount(t, o), []byte("durable"))
}

func TestLeaseFenceWitnessBoundary(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.Fence = NewLeaseFence(1, time.Hour)
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, []byte("stable"), true))
	before := directoryImage(t, o.Directory)
	check := v.log.check
	// Lose ownership between the WAL sync and the witness rename.
	v.log.check = func() error {
		if v.log.seq > v.log.state.Stable {
			o.Fence.Revoke()
		}
		return check()
	}
	if err := v.Trim(t.Context(), 0, PageSize, true); !errors.Is(err, ErrFenced) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, directoryImage(t, o.Directory)) {
		t.Fatal("advanced an unacknowledged witness")
	}
	must(t, v.Close())
	o.Create, o.Fence = false, NewLeaseFence(1, time.Hour)
	checkData(t, mount(t, o), []byte("stable"))
}
