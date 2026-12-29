package bds

import (
	"context"
	"errors"
	"net"
	"os"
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

func TestLeaseFenceAllowStaleReads(t *testing.T) {
	for _, stage := range []string{"expired", "revoke", "append", "witness", "flush"} {
		t.Run(stage, func(t *testing.T) {
			var now time.Duration
			o := options(t, NewMemoryBackend(), 1)
			o.Fence = newLeaseFence(1, time.Hour, func() time.Duration { return now })
			o.AllowStaleReads = true
			v := mount(t, o)
			ctx := t.Context()
			must(t, v.Write(ctx, 0, []byte("stable"), true))
			if stage == "flush" {
				must(t, v.Write(ctx, PageSize, []byte("pending"), false))
			}
			before := directoryImage(t, o.Directory)
			end, seq := v.log.end, v.log.seq
			switch stage {
			case "expired":
				now = time.Hour
			case "revoke":
				o.Fence.Revoke()
			default:
				check := v.log.check
				v.log.check = func() error {
					if stage == "append" || v.log.seq > v.log.state.Stable {
						now = time.Hour
					}
					return check()
				}
				var err error
				if stage == "flush" {
					err = v.Flush()
				} else {
					err = v.Write(ctx, 0, []byte("new"), true)
				}
				if !errors.Is(err, ErrFenced) || now != time.Hour {
					t.Fatal("missed fence boundary", err)
				}
			}
			checkData(t, v, []byte("stable"))
			if stage == "flush" {
				buf := make([]byte, 7)
				must(t, v.Read(ctx, PageSize, buf))
				if string(buf) != "pending" {
					t.Fatal("lost admitted write")
				}
			}
			if !errors.Is(v.Write(ctx, 0, []byte("new"), true), ErrFenced) ||
				!errors.Is(v.Trim(ctx, 0, PageSize, true), ErrFenced) ||
				!errors.Is(v.Flush(), ErrFenced) {
				t.Fatal("accepted a mutation after lease loss")
			}
			if _, err := v.Seal(ctx); !errors.Is(err, ErrFenced) {
				t.Fatal(err)
			}
			if v.log.end != end || v.log.seq != seq || !reflect.DeepEqual(before, directoryImage(t, o.Directory)) {
				t.Fatal("changed WAL or witness on clean rejection")
			}
			checkData(t, v, []byte("stable"))
		})
	}
}

func TestLeaseFenceStaleReadsRequireHealthyMount(t *testing.T) {
	for _, stage := range []string{"append", "truncate", "lostCAS"} {
		t.Run(stage, func(t *testing.T) {
			o := options(t, lostReply{NewMemoryBackend()}, 1)
			o.Fence, o.AllowStaleReads = NewLeaseFence(1, time.Hour), true
			v := mount(t, o)
			must(t, v.Write(t.Context(), 0, []byte("stable"), true))
			var err error
			if stage == "lostCAS" {
				_, err = v.Seal(t.Context())
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			} else {
				check := v.log.check
				v.log.check = func() error {
					if stage == "append" || v.log.seq > v.log.state.Stable {
						must(t, v.log.file.Close())
						if stage == "truncate" {
							o.Fence.Revoke()
						}
					}
					return check()
				}
				err = v.Trim(t.Context(), 0, PageSize, true)
				must(t, v.log.open())
				if !errors.Is(err, os.ErrClosed) || (stage == "truncate" && !errors.Is(err, ErrFenced)) {
					t.Fatal(err)
				}
			}
			if v.fatal == nil || !errors.Is(v.Read(t.Context(), 0, make([]byte, 1)), v.fatal) {
				t.Fatal("stale reads masked a storage failure")
			}
		})
	}
}

type deadlineConn struct {
	net.Conn
	deadlines chan time.Time
}

func (c deadlineConn) SetWriteDeadline(d time.Time) error {
	c.deadlines <- d
	return c.Conn.SetWriteDeadline(d)
}

func TestLeaseFenceStaleReadDeadline(t *testing.T) {
	var now atomic.Int64
	o := options(t, NewMemoryBackend(), 1)
	o.Fence = newLeaseFence(1, time.Hour, func() time.Duration { return time.Duration(now.Load()) })
	o.AllowStaleReads = true
	v := mount(t, o)
	server, client := net.Pipe()
	defer client.Close()
	must(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	p := &peer{t: t, Conn: client, done: make(chan error, 1)}
	deadlines := make(chan time.Time, 3)
	go func() { p.done <- v.ServeConn(t.Context(), deadlineConn{server, deadlines}) }()
	p.read(18)
	p.send(uint32(3))
	p.option(optName, nil)
	p.read(10)
	p.command(cmdWrite, flagFUA, 0, 1, []byte{7}, 0)
	if (<-deadlines).IsZero() {
		t.Fatal("missing write lease deadline")
	}
	now.Store(int64(time.Hour))
	if got := p.command(cmdRead, 0, 0, 1, nil, 0); got[0] != 7 || !(<-deadlines).IsZero() {
		t.Fatal("stale read inherited a write deadline")
	}
	p.command(cmdWrite, flagFUA, 0, 1, []byte{8}, nbdEIO)
	o.Fence.Revoke()
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("stale reader survived revocation")
	}
}
