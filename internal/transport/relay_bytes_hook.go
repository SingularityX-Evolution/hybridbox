package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/derp"
	"tailscale.com/types/key"
)

const (
	defaultRelayUsageWindow      = 30 * time.Second
	defaultRelayUsageSinkTimeout = 5 * time.Second
	derpClientInfoHeaderBytes    = 1 + 4 + 32 // frame type + uint32 length + 32B node public key
	maxTrackedAdmittedPeers      = 16384
	admittedPeerTTL              = 24 * time.Hour
)

// relayBytesHook provides non-invasive, read-only bidirectional byte counting
// for EdgeRelay /derp connections and invokes RelayUsageSink on window ticks
// and connection close. When no sink is configured, EdgeRelay leaves the hook
// nil for zero extra overhead.
type relayBytesHook struct {
	relayID string
	window  time.Duration
	sink    func(context.Context, protocol.RelayUsageReport) error
	now     func() time.Time

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	conns    map[*relayCountingConn]struct{}
	admitted map[string]time.Time
	closed   bool

	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newRelayBytesHook(parent context.Context, relayID string, window time.Duration, sink func(context.Context, protocol.RelayUsageReport) error) *relayBytesHook {
	if sink == nil {
		return nil
	}
	if window <= 0 {
		window = defaultRelayUsageWindow
	}
	ctx, cancel := context.WithCancel(parent)
	h := &relayBytesHook{
		relayID:  relayID,
		window:   window,
		sink:     sink,
		now:      time.Now,
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(map[*relayCountingConn]struct{}),
		admitted: make(map[string]time.Time),
	}
	h.wg.Add(1)
	go h.flushLoop()
	return h
}

func (h *relayBytesHook) noteAdmitted(peerKey string) {
	if h == nil || !ValidPeerKey(peerKey) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if len(h.admitted) >= maxTrackedAdmittedPeers {
		for k, ts := range h.admitted {
			if now.Sub(ts) > admittedPeerTTL {
				delete(h.admitted, k)
			}
		}
		if len(h.admitted) >= maxTrackedAdmittedPeers {
			// Drop one arbitrary stale entry to keep memory strictly bounded.
			for k := range h.admitted {
				delete(h.admitted, k)
				break
			}
		}
	}
	h.admitted[peerKey] = now
}

func (h *relayBytesHook) isAdmitted(peerKey string) bool {
	if h == nil || !ValidPeerKey(peerKey) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	ts, ok := h.admitted[peerKey]
	if !ok {
		return false
	}
	if h.now().Sub(ts) > admittedPeerTTL {
		delete(h.admitted, peerKey)
		return false
	}
	return true
}

func (h *relayBytesHook) wrapResponseWriter(w http.ResponseWriter) http.ResponseWriter {
	if h == nil {
		return w
	}
	return &hijackCountingResponseWriter{ResponseWriter: w, hook: h}
}

func (h *relayBytesHook) wrapConn(base net.Conn, initialPeer string, requireAdmission bool) *relayCountingConn {
	now := h.now().UTC()
	c := &relayCountingConn{
		Conn:             base,
		hook:             h,
		requireAdmission: requireAdmission,
		windowStart:      now,
	}
	if ValidPeerKey(initialPeer) {
		c.peerKey = initialPeer
		c.sniffDone = true
	}
	h.mu.Lock()
	if !h.closed {
		h.conns[c] = struct{}{}
	}
	h.mu.Unlock()
	return c
}

func (h *relayBytesHook) unregister(c *relayCountingConn) {
	h.mu.Lock()
	delete(h.conns, c)
	h.mu.Unlock()
}

func (h *relayBytesHook) flushLoop() {
	defer h.wg.Done()
	ticker := time.NewTicker(h.window)
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
			h.flushAll()
		}
	}
}

func (h *relayBytesHook) flushAll() {
	h.mu.Lock()
	conns := make([]*relayCountingConn, 0, len(h.conns))
	for c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		c.flush()
	}
}

func (h *relayBytesHook) emit(report protocol.RelayUsageReport) {
	if h == nil || h.sink == nil {
		return
	}
	if report.BytesUp <= 0 && report.BytesDown <= 0 {
		return
	}
	// Never pass invalid or unredacted peer identifiers to downstream sinks.
	if report.PeerKey != "" && !ValidPeerKey(report.PeerKey) {
		report.PeerKey = ""
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(h.ctx), defaultRelayUsageSinkTimeout)
	defer cancel()
	defer func() {
		_ = recover()
	}()
	_ = h.sink(ctx, report)
}

func (h *relayBytesHook) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		conns := make([]*relayCountingConn, 0, len(h.conns))
		for c := range h.conns {
			conns = append(conns, c)
		}
		h.mu.Unlock()
		h.cancel()
		for _, c := range conns {
			c.flush()
		}
		h.wg.Wait()
	})
}

type hijackCountingResponseWriter struct {
	http.ResponseWriter
	hook *relayBytesHook
}

func (w *hijackCountingResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *hijackCountingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *hijackCountingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	wrapped := w.hook.wrapConn(conn, "", true)
	if brw != nil && brw.Reader != nil {
		if buffered := brw.Reader.Buffered(); buffered > 0 {
			wrapped.bytesUp.Add(int64(buffered))
			peekLen := buffered
			if peekLen > derpClientInfoHeaderBytes {
				peekLen = derpClientInfoHeaderBytes
			}
			if peeked, err := brw.Reader.Peek(peekLen); err == nil {
				wrapped.sniffClientKey(peeked)
			}
		}
		if brw.Reader.Buffered() == 0 {
			return wrapped, bufio.NewReadWriter(bufio.NewReader(wrapped), bufio.NewWriter(wrapped)), nil
		}
		return wrapped, bufio.NewReadWriter(brw.Reader, bufio.NewWriter(wrapped)), nil
	}
	return wrapped, brw, nil
}

type relayCountingConn struct {
	net.Conn
	hook             *relayBytesHook
	requireAdmission bool

	bytesUp   atomic.Int64
	bytesDown atomic.Int64

	mu          sync.Mutex
	peerKey     string
	sniffBuf    [derpClientInfoHeaderBytes]byte
	sniffLen    int
	sniffDone   bool
	windowStart time.Time

	closeOnce sync.Once
}

func (c *relayCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytesUp.Add(int64(n))
		c.sniffClientKey(p[:n])
	}
	return n, err
}

func (c *relayCountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.bytesDown.Add(int64(n))
	}
	return n, err
}

func (c *relayCountingConn) sniffClientKey(data []byte) {
	if len(data) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sniffDone {
		return
	}
	need := derpClientInfoHeaderBytes - c.sniffLen
	if need > len(data) {
		need = len(data)
	}
	copy(c.sniffBuf[c.sniffLen:c.sniffLen+need], data[:need])
	c.sniffLen += need
	if c.sniffLen < derpClientInfoHeaderBytes {
		return
	}
	c.sniffDone = true
	if derp.FrameType(c.sniffBuf[0]) != derp.FrameClientInfo {
		return
	}
	frameLen := binary.BigEndian.Uint32(c.sniffBuf[1:5])
	if frameLen < 32 {
		return
	}
	var pub key.NodePublic
	if err := pub.UnmarshalText([]byte("nodekey:" + hex.EncodeToString(c.sniffBuf[5:37]))); err == nil && !pub.IsZero() {
		c.peerKey = pub.String()
	}
}

func (c *relayCountingConn) flush() {
	c.mu.Lock()
	peer := c.peerKey
	start := c.windowStart
	end := c.hook.now().UTC()
	if end.Before(start) {
		end = start
	}
	if c.requireAdmission && (peer == "" || !c.hook.isAdmitted(peer)) {
		c.mu.Unlock()
		return
	}
	up := c.bytesUp.Swap(0)
	down := c.bytesDown.Swap(0)
	if up <= 0 && down <= 0 {
		c.mu.Unlock()
		return
	}
	c.windowStart = end
	c.mu.Unlock()

	c.hook.emit(protocol.RelayUsageReport{
		ReportID:    protocol.NewID("rur"),
		RelayID:     c.hook.relayID,
		PeerKey:     peer,
		BytesUp:     up,
		BytesDown:   down,
		WindowStart: start,
		WindowEnd:   end,
	})
}

func (c *relayCountingConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		c.hook.unregister(c)
		c.flush()
	})
	return err
}
