package bds

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type testKernel map[int]*testSlot
type testSlot struct {
	checks int
	owner  atomic.Int32
	stage  string
	ops    []string
	stop   chan struct{}
	socket net.Conn
}

type kernelPeer struct {
	net.Conn
	bound bool
}

func (p *kernelPeer) Close() error {
	if p.bound {
		return nil
	}
	return p.Conn.Close()
}
func (k testKernel) pair() (net.Conn, net.Conn, error) {
	a, b := net.Pipe()
	return a, &kernelPeer{Conn: b}, nil
}
func (k testKernel) lock(n int) (kernelSlot, error) {
	s := k[n]
	if s == nil {
		return nil, ErrBusy
	}
	s.stop = make(chan struct{})
	s.ops = append(s.ops, "lock")
	return s, nil
}
func (s *testSlot) Rdev() uint64      { return 43<<8 | 3 }
func (s *testSlot) pid() (int, error) { return int(s.owner.Load()), nil }
func (s *testSlot) capacityReady(size uint64) (bool, error) {
	if size != 16*PageSize || s.owner.Load() != 7 {
		return false, ErrRange
	}
	s.checks++
	return s.stage != "zero" && (s.stage != "delayed" || s.checks >= 3), nil
}
func (s *testSlot) bind(c net.Conn) error {
	s.ops = append(s.ops, "bind")
	if s.stage == "busy" {
		return ErrBusy
	}
	p := c.(*kernelPeer)
	p.bound = true
	s.socket = p.Conn
	return nil
}
func (s *testSlot) configure(block, blocks, flags, seconds uint64) error {
	s.ops = append(s.ops, "configure")
	if s.stage == "configure" || block != 4096 || blocks != 16 || flags != 45 || seconds != 30 {
		return ErrRange
	}
	return nil
}
func (s *testSlot) run(started chan<- int) error {
	if s.stage == "run" {
		return ErrRange
	}
	s.owner.Store(7)
	started <- 7
	<-s.stop
	return nil
}
func (s *testSlot) flush() error      { return nil }
func (s *testSlot) disconnect() error { s.ops = append(s.ops, "disconnect"); return nil }
func (s *testSlot) clear() error {
	s.ops = append(s.ops, "clear")
	close(s.stop)
	return s.socket.Close()
}
func (s *testSlot) closeDevice() error {
	s.ops = append(s.ops, "close")
	if s.socket != nil && s.stage != "stuck" {
		s.owner.Store(0)
	}
	return nil
}
func (s *testSlot) Close() error { s.ops = append(s.ops, "unlock"); return nil }

func TestKernelLifecycle(t *testing.T) {
	for _, stage := range []string{"configure", "run", "stuck", "cancel", "revoke", "success"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o := options(t, NewMemoryBackend(), 1)
			o.Fence = NewLeaseFence(1, time.Hour)
			v := mount(t, o)
			k := testKernel{1: {}, 2: {stage: "busy"}, 3: {stage: stage}}
			k[1].owner.Store(42)
			wait := time.Second
			if stage == "stuck" {
				wait = 100 * time.Millisecond
			}
			a, err := attachKernel(ctx, v, KernelConfig{Slots: []int{0, 1, 2, 3}}, k, wait)
			if k[1].owner.Load() != 42 || !slices.Equal(k[1].ops, []string{"lock", "close", "unlock"}) || !slices.Equal(k[2].ops, []string{"lock", "bind", "close", "unlock"}) {
				t.Fatal("touched a foreign slot")
			}
			if stage == "configure" || stage == "run" {
				if a != nil || err == nil {
					t.Fatal("no rollback")
				}
			} else {
				must(t, err)
				if a.Path() != "/dev/nbd3" || a.Rdev() != k[3].Rdev() {
					t.Fatal(a.Path())
				}
				if stage == "cancel" || stage == "revoke" {
					if stage == "cancel" {
						cancel()
					} else {
						o.Fence.Revoke()
					}
					select {
					case <-a.Done():
					case <-time.After(2 * time.Second):
						t.Fatal("stalled cleanup")
					}
				}
				for range 2 {
					err = a.Disconnect()
					if stage == "stuck" {
						if !errors.Is(err, ErrStuck) {
							t.Fatal("claimed stuck slot was free")
						}
					} else {
						must(t, err)
					}
				}
			}
			if !slices.Equal(k[3].ops, []string{"lock", "bind", "configure", "disconnect", "clear", "close", "unlock"}) {
				t.Fatal(k[3].ops)
			}
		})
	}
}

func TestKernelValidateSlotsBeforeLock(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.Fence = NewLeaseFence(1, time.Hour)
	v := mount(t, o)
	for _, n := range []int{-1, 65536} {
		k := testKernel{1: {}}
		a, err := attachKernel(t.Context(), v, KernelConfig{Slots: []int{1, n}}, k, time.Second)
		if a != nil || !errors.Is(err, ErrRange) || len(k[1].ops) != 0 {
			t.Fatal("opened a device with invalid slot policy", n, err)
		}
	}
	must(t, (KernelConfig{Slots: []int{0, 65535}}).Validate())
}

func TestKernelRemoteSocket(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.Fence = NewLeaseFence(1, time.Minute)
	v := mount(t, o)
	slots := testKernel{1: {}, 2: {}}
	slots[1].owner.Store(12)
	dialed := 0
	done := make(chan struct{})
	source := kernelSource{size: o.Size, dial: func() (net.Conn, error) {
		dialed++
		server, client, err := slots.pair()
		if err != nil {
			return nil, err
		}
		go func() { defer close(done); _ = v.ServeConn(t.Context(), server) }()
		return client, nil
	}}
	a, err := attachSource(t.Context(), source, KernelConfig{Slots: []int{1, 2}}, slots, time.Second)
	must(t, err)
	if dialed != 1 || a.Path() != "/dev/nbd2" {
		t.Fatal("connected before acquiring idle device")
	}
	must(t, a.Disconnect())
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("remote NBD connection leaked")
	}
}

func TestKernelCapacityPublication(t *testing.T) {
	for _, stage := range []string{"delayed", "zero"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := options(t, NewMemoryBackend(), 1)
				o.Fence = NewLeaseFence(1, time.Hour)
				v := mount(t, o)
				slot := &testSlot{stage: stage}
				start := time.Now()
				wait := 75 * time.Millisecond
				a, err := attachKernel(t.Context(), v, KernelConfig{Slots: []int{1}}, testKernel{1: slot}, wait)
				if stage == "delayed" {
					must(t, err)
					if slot.checks != 3 || time.Since(start) < 20*time.Millisecond {
						t.Fatal("exposed device before capacity was published", slot.checks)
					}
					must(t, a.Disconnect())
				} else if a != nil || err == nil || time.Since(start) != wait || slot.checks < 2 {
					t.Fatal("missing capacity did not time out", err, slot.checks)
				}
				if !slices.Equal(slot.ops, []string{"lock", "bind", "configure", "disconnect", "clear", "close", "unlock"}) {
					t.Fatal("incomplete device cleanup", slot.ops)
				}
			})
		})
	}
}
