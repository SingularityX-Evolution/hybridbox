package bds

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"time"
)

// Listener exposes exactly one writer epoch. The URL is a bearer capability
// and must never be logged or persisted with machine configuration.
type Listener struct {
	ln      net.Listener
	token   string
	cancel  context.CancelFunc
	done    chan struct{}
	handoff sync.Mutex
	retire  func()
}

func (l *Listener) URL() string           { return "nbd://" + l.ln.Addr().String() + "/" + l.token }
func (l *Listener) Port() int             { return l.ln.Addr().(*net.TCPAddr).Port }
func (l *Listener) Done() <-chan struct{} { return l.done }

func (l *Listener) interrupt() {
	l.cancel()
	l.ln.Close()
}

// Close stops admission, interrupts handshakes and joins every transmission.
func (l *Listener) Close() {
	l.interrupt()
	<-l.done
}

func (v *Volume) ListenNBD(parent context.Context) (*Listener, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closing || v.owner == nil || parent.Err() != nil || v.opts.Fence == nil {
		return nil, ErrFenced
	}
	v.listenerMu.Lock()
	busy := v.listener != nil || v.listenerRetired
	v.listenerMu.Unlock()
	if busy {
		return nil, ErrFenced
	}
	lease, _, err := v.opts.Fence.binding(v.opts.WriterEpoch)
	if err != nil {
		return nil, err
	}
	var token [16]byte
	rand.Read(token[:])
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	l := &Listener{ln: ln, token: hex.EncodeToString(token[:]), cancel: cancel, done: make(chan struct{})}
	v.listenerMu.Lock()
	if v.listener != nil || v.listenerRetired {
		v.listenerMu.Unlock()
		cancel()
		ln.Close()
		return nil, ErrFenced
	}
	v.listener = l
	v.listenerMu.Unlock()
	go l.serve(ctx, lease, v)
	return l, nil
}

func (l *Listener) serve(ctx, lease context.Context, v *Volume) {
	defer close(l.done)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer l.cancel()
	defer l.ln.Close()
	wg.Go(func() {
		defer l.cancel()
		defer l.ln.Close()
		for {
			_, ttl, err := v.opts.Fence.binding(v.opts.WriterEpoch)
			if err != nil {
				return
			}
			timer := time.NewTimer(ttl)
			select {
			case <-lease.Done():
				timer.Stop()
				return
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	})
	pending := make(chan struct{}, 16)
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		select {
		case pending <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-pending }()
			l.connection(ctx, v, c)
		})
	}
}

func (l *Listener) connection(parent context.Context, v *Volume, c net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	defer close(done)
	defer cancel()
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	// INFO, unknown tokens and stalled clients cannot evict a writer. Serialize
	// only authenticated GO/EXPORT_NAME, before acknowledging the new export.
	acquire := func() error {
		l.handoff.Lock()
		defer l.handoff.Unlock()
		if ctx.Err() != nil || v.opts.check(false) != nil {
			return ErrFenced
		}
		if l.retire != nil {
			l.retire()
		}
		if ctx.Err() != nil || v.opts.check(false) != nil {
			return ErrFenced
		}
		l.retire = func() { cancel(); c.Close(); <-done }
		return nil
	}
	if ok, err := v.negotiate(c, l.token, acquire); !ok || err != nil {
		return
	}
	if c.SetDeadline(time.Time{}) != nil {
		return
	}
	_ = v.transmit(ctx, c)
}
