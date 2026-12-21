package egress

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"
)

// The authenticated transport carries uint16 length frames. Empty frames
// signal liveness even for an idle CONNECT. Application bytes never double as
// control signals. Reads, writes and blocked downstreams are independently
// bounded, including one-way partitions with a busy sender.
const (
	pulseInterval = 80 * time.Millisecond
	pulseTimeout  = 250 * time.Millisecond
	maxPayload    = 16 << 10
)

func bridgeStream(parent context.Context, wire, local net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer wire.Close()
	defer local.Close()
	go func() {
		defer cancel()
		var header [2]byte
		buf := make([]byte, maxPayload)
		for {
			if wire.SetReadDeadline(time.Now().Add(pulseTimeout)) != nil {
				return
			}
			if _, err := io.ReadFull(wire, header[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(header[:]))
			if n == 0 {
				continue
			}
			if n > len(buf) {
				return
			}
			if _, err := io.ReadFull(wire, buf[:n]); err != nil {
				return
			}
			if local.SetWriteDeadline(time.Now().Add(pulseTimeout)) != nil {
				return
			}
			if _, err := local.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	// A single writer orders heartbeats and payload. A separate reader keeps
	// application idle deadlines independent of the wire heartbeat.
	frames := make(chan []byte)
	go func() {
		defer close(frames)
		for {
			frame := make([]byte, maxPayload+2)
			n, err := local.Read(frame[2:])
			if n > 0 {
				binary.BigEndian.PutUint16(frame, uint16(n))
				select {
				case frames <- frame[:n+2]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	stop := context.AfterFunc(ctx, func() { local.Close(); wire.Close() })
	defer stop()
	tick := time.NewTicker(pulseInterval)
	defer tick.Stop()
	for {
		var frame []byte
		select {
		case <-ctx.Done():
			return
		case frame = <-frames:
			if frame == nil {
				return
			}
		case <-tick.C:
			frame = []byte{0, 0}
		}
		if wire.SetWriteDeadline(time.Now().Add(pulseTimeout)) != nil {
			return
		}
		if _, err := wire.Write(frame); err != nil {
			return
		}
	}
}

// ForwardCreator accepts already isolated guest streams. It has no host
// proxy, resolver or target dialer. Failure of admission closes that stream.
func ForwardCreator(ctx context.Context, l net.Listener, open func(context.Context) (net.Conn, error)) error {
	if err := validateUnixListener(l); err != nil {
		return err
	}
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
		go func() {
			defer func() { <-slots }()
			defer guest.Close()
			stream, cancel := context.WithCancel(ctx)
			defer cancel()
			wire, err := open(stream)
			if err != nil {
				return
			}
			bridgeStream(stream, wire, guest)
		}()
	}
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
	cfg, err := normalize(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	app, local := net.Pipe()
	s := serve(ctx, cfg, &streamListener{ctx: ctx, cancel: cancel, conn: app})
	defer s.Close()
	bridgeStream(ctx, wire, local)
	return nil
}
