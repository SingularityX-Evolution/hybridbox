package egress

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// The uint16 prefix is a length (1..16 KiB), an empty heartbeat, or a
// delivery acknowledgement. Each direction can have at most one window of
// unacknowledged data. A full window pauses only payload reads from the
// application, leaving room on the wire for heartbeats and acknowledgements.
const (
	// The creator writes OK before the compute side can start its frame
	// loop. Only that first header needs a full round trip plus scheduling.
	// No proxy request can exist until the first payload is delivered.
	creatorFirstHeader = 500 * time.Millisecond
	pulseInterval      = 80 * time.Millisecond
	pulseTimeout       = 250 * time.Millisecond
	localWriteTimeout  = 30 * time.Second
	maxPayload         = 16 << 10
	windowFrames       = 16
	delivered          = 0xffff
)

func bridgeStream(parent context.Context, wire, local net.Conn) {
	bridgeWithFirstHeader(parent, wire, local, pulseTimeout)
}

func bridgeWithFirstHeader(parent context.Context, wire, local net.Conn, initial time.Duration) {
	ctx, cancel := context.WithCancel(parent)
	defer diag.Mark(ctx, "stream_close")
	var workers sync.WaitGroup
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		local.Close()
		wire.Close()
		close(closed)
	})
	defer func() {
		cancel()
		<-closed
		workers.Wait()
	}()

	toLocal := make(chan []byte, windowFrames)
	fromLocal := make(chan []byte)
	sendAck := make(chan struct{}, windowFrames)
	gotAck := make(chan struct{}, windowFrames)

	workers.Go(func() {
		defer cancel()
		firstPulse, firstHeader := true, true
		var header [2]byte
		for ctx.Err() == nil {
			if wire.SetReadDeadline(time.Now().Add(initial)) != nil {
				return
			}
			start := time.Now()
			if _, err := io.ReadFull(wire, header[:]); err != nil {
				if ctx.Err() == nil {
					diag.Record(ctx, "wire_read", start, err, 0)
				}
				return
			}
			if firstHeader {
				firstHeader = false
				diag.Record(ctx, "first_frame", start, nil, 0)
				if initial != pulseTimeout {
					initial = pulseTimeout
					if wire.SetReadDeadline(time.Now().Add(pulseTimeout)) != nil {
						return
					}
				}
			}
			n := int(binary.BigEndian.Uint16(header[:]))
			switch n {
			case 0:
				if firstPulse {
					diag.Mark(ctx, "pulse")
					firstPulse = false
				}
				continue
			case delivered:
				select {
				case gotAck <- struct{}{}:
				default:
					return // More acks than the entire send window.
				}
				continue
			}
			if n > maxPayload {
				diag.Record(ctx, "wire_frame", start, io.ErrUnexpectedEOF, 0)
				return
			}
			data := make([]byte, n)
			if _, err := io.ReadFull(wire, data); err != nil {
				if ctx.Err() == nil {
					diag.Record(ctx, "wire_read", start, err, 0)
				}
				return
			}
			select {
			case toLocal <- data:
			default:
				return // Peer exceeded its receive window.
			}
		}
	})

	workers.Go(func() {
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case data := <-toLocal:
				if local.SetWriteDeadline(time.Now().Add(localWriteTimeout)) != nil {
					return
				}
				if ctx.Err() != nil {
					return
				}
				if n, err := local.Write(data); err != nil || n != len(data) {
					diag.Record(ctx, "local_write", time.Time{}, err, int64(n))
					return
				}
				select {
				case sendAck <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
		}
	})

	workers.Go(func() {
		defer close(fromLocal)
		for {
			frame := make([]byte, maxPayload+2)
			n, err := local.Read(frame[2:])
			if n > 0 {
				binary.BigEndian.PutUint16(frame, uint16(n))
				select {
				case fromLocal <- frame[:n+2]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				diag.Record(ctx, "local_read", time.Time{}, err, int64(n))
				if err != io.EOF {
					cancel()
				}
				return
			}
		}
	})

	// Only this goroutine writes to wire. On normal EOF wait for delivery of
	// the tail of a response. A failed read, timeout or revocation bypasses
	// draining and closes both connections even in the middle of a write.
	tick := time.NewTicker(pulseInterval)
	defer tick.Stop()
	pending := 0
	outbound := fromLocal
	for ctx.Err() == nil && (outbound != nil || pending != 0) {
		var frame []byte
		next := outbound
		if pending == windowFrames {
			next = nil
		}
		select {
		case <-ctx.Done():
			return
		case <-gotAck:
			if pending == 0 {
				return
			}
			pending--
			continue
		case <-sendAck:
			frame = binary.BigEndian.AppendUint16(nil, delivered)
		case frame = <-next:
			if frame == nil {
				outbound = nil
				continue
			}
			pending++
		case <-tick.C:
			frame = []byte{0, 0}
		}
		if wire.SetWriteDeadline(time.Now().Add(pulseTimeout)) != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if n, err := wire.Write(frame); err != nil || n != len(frame) {
			if err == nil {
				err = io.ErrShortWrite
			}
			diag.Record(ctx, "wire_write", time.Time{}, err, int64(n))
			return
		}
	}
}

var (
	ErrDenied         = errors.New("egress denied")
	ErrCreatorOffline = errors.New("creator daemon offline")
)

// Closing with unread data can reset the socket and discard the reply.
// Bound both bytes and time without resolving or forwarding the request.
func rejectCreator(guest net.Conn, cause error) {
	if guest.SetReadDeadline(time.Now().Add(pulseTimeout)) != nil {
		return
	}
	input := &io.LimitedReader{R: guest, N: 32 * 1024}
	reader := bufio.NewReader(input)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		greeting, err := reader.Peek(2)
		if err != nil {
			return
		}
		if _, err := reader.Discard(2 + int(greeting[1])); err != nil {
			return
		}
		if guest.SetWriteDeadline(time.Now().Add(pulseTimeout)) != nil {
			return
		}
		_, _ = guest.Write([]byte{5, 0xff})
		return
	}
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	// Preserve buffered body bytes and the header limit. Body.Close could
	// drain an arbitrarily large remainder, so let the caller close the socket.
	const maxDrain = 256 * 1024
	input.N = maxDrain
	_, _ = io.CopyN(io.Discard, req.Body, maxDrain)
	if guest.SetWriteDeadline(time.Now().Add(pulseTimeout)) != nil {
		return
	}
	writeCreatorError(guest, req, cause)
}

func writeCreatorError(guest net.Conn, req *http.Request, cause error) {
	status, code := http.StatusServiceUnavailable, "creator_daemon_unreachable"
	body := "Creator hbx daemon is unreachable. Start hbx daemon on your machine or choose another egress mode.\n"
	if errors.Is(cause, ErrCreatorOffline) {
		code = "creator_daemon_offline"
		body = "Creator hbx daemon is offline. Start hbx daemon on your machine or choose another egress mode.\n"
	} else if errors.Is(cause, ErrDenied) {
		status, code, body = http.StatusForbidden, "egress_denied", "Outbound request denied by policy.\n"
	}
	resp := http.Response{ProtoMajor: 1, ProtoMinor: 1, StatusCode: status, Close: true, Request: req,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Hbx-Egress-Error": {code}, "Cache-Control": {"no-store"}},
		ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
	_ = resp.Write(guest)
}

// A wire can die after admission but before the first HTTP response. The
// bridge has one reader and one writer. Close races both, so claim the first
// write exactly once and never inject diagnostics into an established tunnel.
type creatorGuest struct {
	net.Conn
	readFirst, wroteFirst bool
	httpSeen, claimed     atomic.Bool
}

func (g *creatorGuest) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if !g.readFirst && n > 0 {
		g.readFirst = true
		g.httpSeen.Store(p[0] >= 'A' && p[0] <= 'Z')
	}
	return n, err
}
func (g *creatorGuest) Write(p []byte) (int, error) {
	if !g.wroteFirst {
		if !g.claimed.CompareAndSwap(false, true) {
			return 0, net.ErrClosed
		}
		g.wroteFirst = true
	}
	return g.Conn.Write(p)
}
func (g *creatorGuest) Close() error {
	if g.httpSeen.Load() && g.claimed.CompareAndSwap(false, true) && g.Conn.SetWriteDeadline(time.Now().Add(100*time.Millisecond)) == nil {
		writeCreatorError(g.Conn, nil, net.ErrClosed)
	}
	return g.Conn.Close()
}

// ForwardCreator accepts already isolated guest streams. It has no host
// proxy, resolver or target dialer. Failure of admission closes that stream.
func ForwardCreator(ctx context.Context, l net.Listener, open func(context.Context) (net.Conn, error)) error {
	serve, err := PrepareCreator(l, open, nil)
	if err != nil {
		return err
	}
	return serve(ctx)
}

// PrepareCreator validates the original listener before the caller publishes
// the guest endpoint. Run the returned loop once. Admission covers each
// accepted stream from before grant acquisition through connection close.
func PrepareCreator(l net.Listener, open func(context.Context) (net.Conn, error), admit func() (func(), error)) (func(context.Context) error, error) {
	if err := validateUnixListener(l); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		defer l.Close()
		slots := make(chan struct{}, 32)
		for {
			guest, err := l.Accept()
			if err != nil {
				return err
			}
			select {
			case slots <- struct{}{}:
			default:
				guest.Close()
				continue
			}
			var release func()
			var denied bool
			if admit != nil {
				release, err = admit()
				denied = err != nil
			}
			go func() {
				defer func() { <-slots }()
				if release != nil && !denied {
					defer release()
				}
				defer guest.Close()
				if denied {
					rejectCreator(guest, ErrDenied)
					return
				}
				stream, cancel := context.WithCancel(diag.Flow(ctx))
				defer cancel()
				start := time.Now()
				wire, err := open(stream)
				diag.Record(stream, "dial", start, err, 0)
				if err != nil {
					rejectCreator(guest, err)
					return
				}
				bridgeStream(stream, wire, &creatorGuest{Conn: guest})
			}()
		}
	}, nil
}

// The creator never binds a local proxy port. Only the authenticated stream
// can reach this one-connection HTTP server, including on Windows.
type streamListener struct {
	ctx      context.Context
	cancel   context.CancelFunc
	conn     net.Conn
	accepted bool
}

func (l *streamListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.ctx.Done()
	return nil, net.ErrClosed
}
func (l *streamListener) Close() error   { l.cancel(); return l.conn.Close() }
func (l *streamListener) Addr() net.Addr { return l.conn.LocalAddr() }

func serveStream(parent context.Context, c Config, wire net.Conn) error {
	return servePreparedStream(parent, c, wire, nil)
}

// Start both frame loops immediately after admission. The bounded pipe
// backpressures guest data until material and DNS checks have succeeded.
func servePreparedStream(parent context.Context, c Config, wire net.Conn, prepare func(context.Context, *Config) error) error {
	defer countStream(parent)()
	ctx, cancel := context.WithCancel(parent)
	app, local := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); defer cancel(); bridgeWithFirstHeader(ctx, wire, local, creatorFirstHeader) }()
	defer func() { cancel(); app.Close(); <-done }()
	if prepare != nil {
		if err := prepare(ctx, &c); err != nil {
			return err
		}
		if c.Upstream != nil && c.Policy != nil && c.Policy.EgressMode == protocol.EgressModeRelay {
			defer c.Upstream.Clear()
		}
	}
	cfg, err := normalize(c)
	if err != nil {
		return err
	}
	s := serve(ctx, cfg, &streamListener{ctx: ctx, cancel: cancel, conn: app})
	defer s.Close()
	<-ctx.Done()
	return nil
}
