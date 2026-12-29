package sbd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

var (
	ErrBusy  = errors.New("sbd: no free NBD slot")
	ErrStuck = errors.New("sbd: NBD slot release unconfirmed")
)

// KernelConfig restricts allocation to an administrator-supplied set.
type KernelConfig struct {
	Slots          []int
	RequestTimeout time.Duration
}

// Validate checks the entire slot list before any device is opened.
func (cfg KernelConfig) Validate() error {
	if len(cfg.Slots) == 0 || cfg.RequestTimeout < 0 || cfg.RequestTimeout > 5*time.Minute {
		return ErrRange
	}
	for _, n := range cfg.Slots {
		if n < 0 || n > 65535 {
			return ErrRange
		}
	}
	return nil
}

// kernelSlot holds a separate advisory lock until after the block descriptor
// closes. Linux removes the pid attribute only on the final config put.
type kernelSlot interface {
	io.Closer
	Rdev() uint64
	pid() (int, error)
	bind(net.Conn) error
	configure(block, blocks, flags, seconds uint64) error
	run(started chan<- int) error
	disconnect() error
	clear() error
	closeDevice() error
}

type kernelOps interface {
	lock(int) (kernelSlot, error)
	pair() (net.Conn, net.Conn, error)
}

type Attachment struct {
	path           string
	slot           kernelSlot
	timeout        time.Duration
	cancel         context.CancelFunc
	served, exited chan struct{}
	runErr         error
	once           sync.Once
	done           chan struct{}
	err            error
}

// Rdev is the device number verified on the locked block descriptor.
func (a *Attachment) Rdev() uint64          { return a.slot.Rdev() }
func (a *Attachment) Path() string          { return a.path }
func (a *Attachment) Done() <-chan struct{} { return a.done }

// Export the default name on the already bound private socketpair. The
// kernel receives only a transmission-phase socket.
func handshake(c net.Conn, size uint64) error {
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var hello struct {
		Magic, Options uint64
		Flags          uint16
	}
	if err := binary.Read(c, order, &hello); err != nil {
		return err
	}
	if hello.Magic != nbdMagic || hello.Options != optionMagic || hello.Flags != fixedNewstyle|noZeroes {
		return errProtocol
	}
	buf := order.AppendUint32(nil, fixedNewstyle|noZeroes)
	buf = order.AppendUint64(buf, optionMagic)
	buf = order.AppendUint32(buf, optName)
	buf = order.AppendUint32(buf, 0)
	if _, err := c.Write(buf); err != nil {
		return err
	}
	var export struct {
		Size  uint64
		Flags uint16
	}
	if err := binary.Read(c, order, &export); err != nil {
		return err
	}
	if export.Size != size || export.Flags != exportFlags {
		return errProtocol
	}
	return c.SetDeadline(time.Time{})
}

func attachKernel(ctx context.Context, v *Volume, cfg KernelConfig, k kernelOps, timeout time.Duration) (*Attachment, error) {
	if v == nil || v.opts.Fence == nil || cfg.Validate() != nil {
		return nil, ErrRange
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 30 * time.Second
	}
	for _, n := range cfg.Slots {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v.mu.RLock()
		err := v.healthy()
		v.mu.RUnlock()
		if err != nil {
			return nil, err
		}
		if err := v.opts.check(false); err != nil {
			return nil, err
		}
		slot, err := k.lock(n)
		if errors.Is(err, ErrBusy) {
			continue
		}
		if err != nil {
			return nil, err
		}
		a := &Attachment{path: fmt.Sprintf("/dev/nbd%d", n), slot: slot, timeout: timeout, done: make(chan struct{})}
		err = a.start(ctx, v, k, uint64((cfg.RequestTimeout+time.Second-1)/time.Second))
		if err == nil {
			return a, nil
		}
		if cleanup := a.Disconnect(); cleanup != nil {
			return nil, errors.Join(err, cleanup)
		}
		if !errors.Is(err, ErrBusy) {
			return nil, err
		}
	}
	return nil, ErrBusy
}

func (a *Attachment) start(ctx context.Context, v *Volume, k kernelOps, seconds uint64) error {
	pid, err := a.slot.pid()
	if err != nil {
		return err
	}
	if pid != 0 {
		return ErrBusy
	}
	server, client, err := k.pair()
	if err != nil {
		return err
	}
	defer client.Close()
	serveCtx, cancel := context.WithCancel(context.Background())
	a.served = make(chan struct{})
	go func() { defer close(a.served); _ = v.ServeConn(serveCtx, server) }()
	a.cancel = cancel
	if err = handshake(client, v.opts.Size); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = v.opts.check(false); err != nil {
		return err
	}
	if err = a.slot.bind(client); err != nil {
		return err
	}
	// From here on we own the kernel socket, even on partial setup failure.
	a.exited = make(chan struct{})
	if err = a.slot.configure(PageSize, v.opts.Size/PageSize, uint64(exportFlags), seconds); err != nil {
		close(a.exited)
		return err
	}
	started := make(chan int, 1)
	go func() {
		defer close(a.exited)
		a.runErr = a.slot.run(started)
	}()
	timer := time.NewTimer(a.timeout)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	tid := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.exited:
			return errors.Join(errors.New("sbd: NBD_DO_IT ended during setup"), a.runErr)
		case <-a.served:
			return errors.New("sbd: NBD server ended during setup")
		case <-timer.C:
			return errors.New("sbd: kernel attachment timed out")
		case tid = <-started:
		case <-tick.C:
		}
		pid, err = a.slot.pid()
		if err != nil {
			return err
		}
		if pid == 0 || tid == 0 {
			continue
		}
		if pid != tid {
			return errors.New("sbd: unexpected NBD owner")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.exited:
			return errors.Join(errors.New("sbd: NBD_DO_IT failed"), a.runErr)
		case <-a.served:
			return errors.New("sbd: server disconnected")
		default:
		}
		if err = v.opts.check(false); err != nil {
			return err
		}
		go func() {
			select {
			case <-ctx.Done():
			case <-a.exited:
			case <-a.served:
			case <-a.done:
				return
			}
			_ = a.Disconnect()
		}()
		return nil
	}
}

func (a *Attachment) Disconnect() error {
	a.once.Do(func() {
		defer close(a.done)
		var errs []error
		if a.exited != nil {
			errs = append(errs, a.slot.disconnect(), a.slot.clear())
		}
		if a.cancel != nil {
			a.cancel()
		}
		ctx, cancel := context.WithTimeout(context.Background(), a.timeout)
		defer cancel()
		wait := func(ch chan struct{}) bool {
			if ch == nil {
				return true
			}
			select {
			case <-ch:
				return true
			case <-ctx.Done():
				errs = append(errs, ErrStuck)
				return false
			}
		}
		if wait(a.exited) {
			errs = append(errs, a.runErr)
		}
		wait(a.served)
		errs = append(errs, a.slot.closeDevice())
		if a.exited != nil {
			for {
				pid, err := a.slot.pid()
				if err != nil || ctx.Err() != nil {
					errs = append(errs, ErrStuck, err)
					break
				}
				if pid == 0 {
					break
				}
				select {
				case <-ctx.Done():
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		a.err = errors.Join(append(errs, a.slot.Close())...)
	})
	return a.err
}
