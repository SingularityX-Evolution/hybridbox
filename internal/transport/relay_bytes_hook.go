package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netutil"
	"tailscale.com/net/wsconn"
	"tailscale.com/types/key"
)

const (
	defaultRelayUsageWindow            = 30 * time.Second
	defaultRelayUsageSinkTimeout       = 5 * time.Second
	defaultRelayUsageCloseDrainTimeout = 2 * time.Second
	defaultRelayUsageQueueSize         = 256
	defaultRelayUsageMaxAttempts       = 3
	defaultRelayUsageRetryDelay        = 100 * time.Millisecond
	derpFrameHeaderBytes               = 5 // 1-byte type + 4-byte uint32 length
	derpClientInfoHeaderBytes          = derpFrameHeaderBytes + 32
)

// RelayUsageHookStats exposes non-sensitive counters for asynchronous relay
// usage delivery.
type RelayUsageHookStats struct {
	Enqueued         uint64
	Delivered        uint64
	Retried          uint64
	DroppedQueueFull uint64
	DeliveryFailed   uint64
	PanicsRecovered  uint64
}

type relayUsageHookConfig struct {
	window            time.Duration
	sinkTimeout       time.Duration
	closeDrainTimeout time.Duration
	queueSize         int
	maxAttempts       int
	retryDelay        time.Duration
	now               func() time.Time
}

type usageQueueItem struct {
	report protocol.RelayUsageReport
	conn   *relayCountingConn
}

// relayBytesHook provides non-invasive, read-only bidirectional byte counting
// at the authenticated DERP connection boundary (for both HTTP DERP upgrade
// and WebSocket upgrade). Attribution binds strictly to each connection's own
// verified handshake (FrameClientInfo + server-emitted FrameServerInfo after
// /verify admission), never using a global admission cache.
//
// DERP operates at authenticated node PeerKey granularity; SandboxID remains
// empty at the relay layer so downstream metering maps PeerKey to project/node.
type relayBytesHook struct {
	relayID string
	cfg     relayUsageHookConfig
	sink    func(context.Context, protocol.RelayUsageReport) error

	ctx         context.Context
	cancel      context.CancelFunc
	drainCtx    context.Context
	drainCancel context.CancelFunc
	queue       chan usageQueueItem
	workerStop  chan struct{}
	workerDone  chan struct{}
	flushWG     sync.WaitGroup
	startOnce   sync.Once
	closeOnce   sync.Once

	mu     sync.Mutex
	conns  map[*relayCountingConn]struct{}
	closed bool

	enqueued         atomic.Uint64
	delivered        atomic.Uint64
	retried          atomic.Uint64
	droppedQueueFull atomic.Uint64
	deliveryFailed   atomic.Uint64
	panicsRecovered  atomic.Uint64
}

func newRelayBytesHook(parent context.Context, relayID string, window time.Duration, sink func(context.Context, protocol.RelayUsageReport) error) *relayBytesHook {
	return newRelayBytesHookWithConfig(parent, relayID, relayUsageHookConfig{window: window}, sink)
}

func newRelayBytesHookWithConfig(parent context.Context, relayID string, cfg relayUsageHookConfig, sink func(context.Context, protocol.RelayUsageReport) error) *relayBytesHook {
	if sink == nil {
		return nil
	}
	if cfg.window <= 0 {
		cfg.window = defaultRelayUsageWindow
	}
	if cfg.sinkTimeout <= 0 {
		cfg.sinkTimeout = defaultRelayUsageSinkTimeout
	}
	if cfg.closeDrainTimeout <= 0 {
		cfg.closeDrainTimeout = defaultRelayUsageCloseDrainTimeout
	}
	if cfg.queueSize <= 0 {
		cfg.queueSize = defaultRelayUsageQueueSize
	}
	if cfg.maxAttempts <= 0 {
		cfg.maxAttempts = defaultRelayUsageMaxAttempts
	}
	if cfg.retryDelay <= 0 {
		cfg.retryDelay = defaultRelayUsageRetryDelay
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	ctx, cancel := context.WithCancel(parent)
	drainCtx, drainCancel := context.WithCancel(context.Background())
	return &relayBytesHook{
		relayID:     relayID,
		cfg:         cfg,
		sink:        sink,
		ctx:         ctx,
		cancel:      cancel,
		drainCtx:    drainCtx,
		drainCancel: drainCancel,
		queue:       make(chan usageQueueItem, cfg.queueSize),
		workerStop:  make(chan struct{}),
		workerDone:  make(chan struct{}),
		conns:       make(map[*relayCountingConn]struct{}),
	}
}

func (h *relayBytesHook) Start() {
	if h == nil {
		return
	}
	h.startOnce.Do(func() {
		h.flushWG.Add(1)
		go h.flushLoop()
		go h.deliveryLoop()
	})
}

func (h *relayBytesHook) Stats() RelayUsageHookStats {
	if h == nil {
		return RelayUsageHookStats{}
	}
	return RelayUsageHookStats{
		Enqueued:         h.enqueued.Load(),
		Delivered:        h.delivered.Load(),
		Retried:          h.retried.Load(),
		DroppedQueueFull: h.droppedQueueFull.Load(),
		DeliveryFailed:   h.deliveryFailed.Load(),
		PanicsRecovered:  h.panicsRecovered.Load(),
	}
}

// derpHandler wraps both HTTP DERP upgrades and WebSocket DERP upgrades so
// every byte read/written (including FastStart pre-buffered reads) passes
// exactly once through relayCountingConn beneath derpServer.Accept.
func (h *relayBytesHook) derpHandler(s *derpserver.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := strings.ToLower(r.Header.Get("Upgrade"))
		if up == "websocket" && strings.Contains(r.Header.Get("Sec-Websocket-Protocol"), "derp") {
			h.serveWebSocket(s, w, r)
			return
		}
		h.serveDERPUpgrade(s, w, r)
	})
}

func (h *relayBytesHook) serveWebSocket(s *derpserver.Server, w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{"derp"},
		OriginPatterns:  []string{"*"},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer c.Close(websocket.StatusInternalError, "closing")
	if c.Subprotocol() != "derp" {
		c.Close(websocket.StatusPolicyViolation, "client must speak the derp subprotocol")
		return
	}
	wc := wsconn.NetConn(r.Context(), c, websocket.MessageBinary, r.RemoteAddr)
	wrapped := h.wrapDERPConn(wc)
	brw := bufio.NewReadWriter(bufio.NewReader(wrapped), bufio.NewWriter(wrapped))
	s.Accept(r.Context(), wrapped, brw, r.RemoteAddr)
}

func (h *relayBytesHook) serveDERPUpgrade(s *derpserver.Server, w http.ResponseWriter, r *http.Request) {
	up := strings.ToLower(r.Header.Get("Upgrade"))
	if up != "websocket" && up != "derp" {
		http.Error(w, "DERP requires connection upgrade", http.StatusUpgradeRequired)
		return
	}
	fastStart := r.Header.Get(derp.FastStartHeader) == "1"
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP does not support general TCP support", http.StatusInternalServerError)
		return
	}
	netConn, brw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "HTTP does not support general TCP support", http.StatusInternalServerError)
		return
	}
	if !fastStart {
		_ = netConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		pubKey := s.PublicKey()
		if _, err := fmt.Fprintf(netConn, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: DERP\r\n"+
			"Connection: Upgrade\r\n"+
			"Derp-Version: %v\r\n"+
			"Derp-Public-Key: %s\r\n\r\n",
			derp.ProtocolVersion,
			pubKey.UntypedHexString()); err != nil {
			_ = netConn.Close()
			return
		}
	}
	ctx := context.Background()
	if v := r.Header.Get(derp.IdealNodeHeader); v != "" {
		ctx = derpserver.IdealNodeContextKey.WithValue(ctx, v)
	}
	// Drain any pre-buffered bytes (such as FastStart auth frames) INSIDE the
	// counting wrapper so every byte is read and counted exactly once, and no
	// raw bufio.Reader bypass is ever exposed to derpserver.
	baseConn := netConn
	if brw != nil && brw.Reader != nil && brw.Reader.Buffered() != 0 {
		baseConn = netutil.NewDrainBufConn(netConn, brw.Reader)
	}
	wrapped := h.wrapDERPConn(baseConn)
	derpBRW := bufio.NewReadWriter(bufio.NewReaderSize(wrapped, 1<<10), nil)
	go func() {
		defer func() {
			if recover() != nil {
				_ = wrapped.Close()
			}
		}()
		s.Accept(ctx, wrapped, derpBRW, netConn.RemoteAddr().String())
	}()
}

// wrapDERPConn wraps a post-upgrade DERP connection whose PeerKey becomes
// trusted only after this exact connection completes handshake + /verify
// admission (signaled by derpserver emitting FrameServerInfo).
func (h *relayBytesHook) wrapDERPConn(base net.Conn) *relayCountingConn {
	return h.wrapConn(base, "", true)
}

// wrapConn wraps a connection for bidirectional byte counting. When
// requireHandshake is false, initialPeer must be an already-authenticated
// peer key (used in unit tests).
func (h *relayBytesHook) wrapConn(base net.Conn, initialPeer string, requireHandshake bool) *relayCountingConn {
	now := h.cfg.now().UTC()
	c := &relayCountingConn{
		Conn:             base,
		hook:             h,
		requireHandshake: requireHandshake,
		windowStart:      now,
	}
	if !requireHandshake && ValidPeerKey(initialPeer) {
		c.authenticatedPeer = initialPeer
		c.authenticated = true
		c.clientParseDone = true
		c.serverParseDone = true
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
	defer h.flushWG.Done()
	ticker := time.NewTicker(h.cfg.window)
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
			h.flushAll(false)
		}
	}
}

func (h *relayBytesHook) flushAll(final bool) {
	h.mu.Lock()
	conns := make([]*relayCountingConn, 0, len(h.conns))
	for c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		c.flush(final)
	}
}

func (h *relayBytesHook) enqueue(report protocol.RelayUsageReport, conn *relayCountingConn) bool {
	if h == nil || h.sink == nil {
		return false
	}
	if report.BytesUp <= 0 && report.BytesDown <= 0 {
		return true
	}
	if !ValidPeerKey(report.PeerKey) {
		return false
	}
	select {
	case <-h.workerStop:
		h.droppedQueueFull.Add(1)
		return false
	default:
	}
	select {
	case h.queue <- usageQueueItem{report: report, conn: conn}:
		h.enqueued.Add(1)
		return true
	default:
		h.droppedQueueFull.Add(1)
		return false
	}
}

func (h *relayBytesHook) deliveryLoop() {
	defer close(h.workerDone)
	for {
		select {
		case item := <-h.queue:
			h.deliverWithRetry(item, h.drainCtx)
		case <-h.workerStop:
			h.drainQueue(h.drainCtx)
			return
		}
	}
}

func (h *relayBytesHook) drainQueue(drainCtx context.Context) {
	for {
		if drainCtx.Err() != nil {
			return
		}
		select {
		case item := <-h.queue:
			h.deliverWithRetry(item, drainCtx)
		default:
			return
		}
	}
}

func (h *relayBytesHook) deliverWithRetry(item usageQueueItem, parent context.Context) {
	// Keep the exact same ReportID across retries so downstream sinks remain idempotent.
	for attempt := 0; attempt < h.cfg.maxAttempts; attempt++ {
		if attempt > 0 {
			h.retried.Add(1)
			timer := time.NewTimer(h.cfg.retryDelay)
			select {
			case <-timer.C:
			case <-parent.Done():
				timer.Stop()
				h.handleDeliveryFailure(item)
				return
			}
		}
		if err := h.invokeSink(parent, item.report); err == nil {
			h.delivered.Add(1)
			return
		}
		if parent.Err() != nil {
			break
		}
	}
	h.handleDeliveryFailure(item)
}

func (h *relayBytesHook) handleDeliveryFailure(item usageQueueItem) {
	h.deliveryFailed.Add(1)
	if item.conn != nil {
		item.conn.creditBackIfOpen(item.report.BytesUp, item.report.BytesDown, item.report.WindowStart)
	}
}

func (h *relayBytesHook) invokeSink(parent context.Context, report protocol.RelayUsageReport) (err error) {
	ctx, cancel := context.WithTimeout(parent, h.cfg.sinkTimeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			h.panicsRecovered.Add(1)
			err = errors.New("relay usage sink panic")
		}
	}()
	return h.sink(ctx, report)
}

func (h *relayBytesHook) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		// Ensure worker was started or never started.
		started := false
		h.startOnce.Do(func() {
			// Hook was never started; nothing to drain.
			started = true
			close(h.workerStop)
			close(h.workerDone)
		})
		h.mu.Lock()
		h.closed = true
		conns := make([]*relayCountingConn, 0, len(h.conns))
		for c := range h.conns {
			conns = append(conns, c)
		}
		h.mu.Unlock()

		h.cancel()
		h.flushWG.Wait()
		if started {
			h.drainCancel()
			return
		}
		for _, c := range conns {
			c.flush(true)
		}
		close(h.workerStop)

		// Single unified drain bound so a slow or ctx-ignoring sink never hangs Close().
		timer := time.NewTimer(h.cfg.closeDrainTimeout)
		defer timer.Stop()
		select {
		case <-h.workerDone:
			h.drainCancel()
		case <-timer.C:
			h.drainCancel()
		}
	})
}

func addInt64Saturating(a *atomic.Int64, delta int64) {
	if delta <= 0 {
		return
	}
	for {
		cur := a.Load()
		var next int64
		if cur > math.MaxInt64-delta {
			next = math.MaxInt64
		} else {
			next = cur + delta
		}
		if a.CompareAndSwap(cur, next) {
			return
		}
	}
}

type relayCountingConn struct {
	net.Conn
	hook             *relayBytesHook
	requireHandshake bool

	bytesUp   atomic.Int64
	bytesDown atomic.Int64

	mu                sync.Mutex
	closed            bool
	windowStart       time.Time
	candidatePeer     string
	authenticatedPeer string
	authenticated     bool

	// Client->Server FrameClientInfo (0x02) header accumulator.
	clientHdr       [derpClientInfoHeaderBytes]byte
	clientHdrLen    int
	clientParseDone bool

	// Server->Client handshake frame tracker: FrameServerKey (0x01) followed
	// by FrameServerInfo (0x03) proves this exact connection passed /verify.
	serverFrameHdr  [derpFrameHeaderBytes]byte
	serverHdrLen    int
	serverSkipBytes uint64
	serverFrameNum  int
	serverParseDone bool

	closeOnce sync.Once
}

func (c *relayCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		addInt64Saturating(&c.bytesUp, int64(n))
		c.observeClientRead(p[:n])
	}
	return n, err
}

func (c *relayCountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		addInt64Saturating(&c.bytesDown, int64(n))
		c.observeServerWrite(p[:n])
	}
	return n, err
}

func (c *relayCountingConn) observeClientRead(data []byte) {
	if len(data) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clientParseDone {
		return
	}
	need := derpClientInfoHeaderBytes - c.clientHdrLen
	if need > len(data) {
		need = len(data)
	}
	copy(c.clientHdr[c.clientHdrLen:c.clientHdrLen+need], data[:need])
	c.clientHdrLen += need
	if c.clientHdrLen < derpClientInfoHeaderBytes {
		return
	}
	c.clientParseDone = true
	if derp.FrameType(c.clientHdr[0]) != derp.FrameClientInfo {
		return
	}
	frameLen := binary.BigEndian.Uint32(c.clientHdr[1:5])
	if frameLen < 32 {
		return
	}
	var pub key.NodePublic
	if err := pub.UnmarshalText([]byte("nodekey:" + hex.EncodeToString(c.clientHdr[5:37]))); err == nil && !pub.IsZero() {
		c.candidatePeer = pub.String()
	}
}

// observeServerWrite tracks the server's initial DERP frames on this exact
// connection: Frame 0 is FrameServerKey (0x01); Frame 1 is FrameServerInfo
// (0x03), which derpserver emits strictly after cryptographic client key
// verification and /verify admission succeed for this connection.
func (c *relayCountingConn) observeServerWrite(data []byte) {
	if len(data) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.serverParseDone {
		return
	}
	for len(data) > 0 && !c.serverParseDone {
		if c.serverSkipBytes > 0 {
			skip := uint64(len(data))
			if skip > c.serverSkipBytes {
				skip = c.serverSkipBytes
			}
			c.serverSkipBytes -= skip
			data = data[skip:]
			continue
		}
		need := derpFrameHeaderBytes - c.serverHdrLen
		if need > len(data) {
			need = len(data)
		}
		copy(c.serverFrameHdr[c.serverHdrLen:c.serverHdrLen+need], data[:need])
		c.serverHdrLen += need
		data = data[need:]
		if c.serverHdrLen < derpFrameHeaderBytes {
			return
		}
		frameType := derp.FrameType(c.serverFrameHdr[0])
		frameLen := binary.BigEndian.Uint32(c.serverFrameHdr[1:5])
		c.serverHdrLen = 0
		switch c.serverFrameNum {
		case 0:
			if frameType != derp.FrameServerKey {
				c.serverParseDone = true
				return
			}
			c.serverFrameNum = 1
			c.serverSkipBytes = uint64(frameLen)
		case 1:
			c.serverParseDone = true
			if frameType == derp.FrameServerInfo && ValidPeerKey(c.candidatePeer) {
				c.authenticatedPeer = c.candidatePeer
				c.authenticated = true
			}
			return
		default:
			c.serverParseDone = true
			return
		}
	}
}

func (c *relayCountingConn) creditBackIfOpen(up, down int64, prevStart time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	addInt64Saturating(&c.bytesUp, up)
	addInt64Saturating(&c.bytesDown, down)
	if !prevStart.IsZero() && prevStart.Before(c.windowStart) {
		c.windowStart = prevStart
	}
}

func (c *relayCountingConn) flush(final bool) {
	c.mu.Lock()
	if !c.authenticated || !ValidPeerKey(c.authenticatedPeer) {
		c.mu.Unlock()
		return
	}
	peer := c.authenticatedPeer
	now := c.hook.cfg.now().UTC()
	start := c.windowStart
	// Clamp window against backward clock steps so WindowStart <= WindowEnd <= now.
	if start.IsZero() || start.After(now) {
		start = now
	}
	end := now
	up := c.bytesUp.Swap(0)
	down := c.bytesDown.Swap(0)
	if up <= 0 && down <= 0 {
		c.windowStart = end
		c.mu.Unlock()
		return
	}
	prevStart := c.windowStart
	c.windowStart = end
	c.mu.Unlock()

	report := protocol.RelayUsageReport{
		ReportID:    protocol.NewID("rur"),
		RelayID:     c.hook.relayID,
		PeerKey:     peer,
		BytesUp:     up,
		BytesDown:   down,
		WindowStart: start,
		WindowEnd:   end,
	}
	var target *relayCountingConn
	if !final {
		target = c
	}
	if !c.hook.enqueue(report, target) && !final {
		c.creditBackIfOpen(up, down, prevStart)
	}
}

func (c *relayCountingConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.hook.unregister(c)
		c.flush(true)
	})
	return err
}
