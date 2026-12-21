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
	defaultRelayUsageRetryDelay        = 100 * time.Millisecond
	defaultRelayUsageMaxRetryDelay     = 5 * time.Second
	maxRelayUsageWindowAge             = 24 * time.Hour
	relayUsageWindowHeadroom           = 5 * time.Minute
	derpFrameHeaderBytes               = 5 // 1-byte type + 4-byte uint32 length
	derpClientInfoHeaderBytes          = derpFrameHeaderBytes + 32
)

// RelayUsageHookStats exposes non-sensitive counters for asynchronous relay
// usage delivery and byte-conservation accounting.
type RelayUsageHookStats struct {
	Enqueued             uint64
	Delivered            uint64
	Retried              uint64
	DroppedQueueFull     uint64
	DeliveryFailed       uint64
	PanicsRecovered      uint64
	ClampedStaleWindows  uint64
	ExpiredWindows       uint64
	UndeliveredReports   uint64
	UndeliveredBytesUp   uint64
	UndeliveredBytesDown uint64
}

type relayUsageHookConfig struct {
	window            time.Duration
	sinkTimeout       time.Duration
	closeDrainTimeout time.Duration
	queueSize         int
	retryDelay        time.Duration
	maxRetryDelay     time.Duration
	now               func() time.Time
}

// pendingReport holds an immutable sealed RelayUsageReport decoupled from any
// connection lifecycle. Once sealed and queued for delivery, its ReportID,
// WindowStart, WindowEnd, and byte counts never mutate across retries so
// downstream M1-D control-plane idempotency guarantees zero double-billing.
type pendingReport struct {
	report      protocol.RelayUsageReport
	attempts    int
	nextAttempt time.Time
}

// inFlightEntry wraps the single active Sink invocation with a single-claim
// settled flag guarded by pendingMu so Close() timeout liquidation and late
// Sink returns can never double-settle the same report.
type inFlightEntry struct {
	report  protocol.RelayUsageReport
	settled bool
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

	ctx          context.Context
	cancel       context.CancelFunc
	drainCtx     context.Context
	drainCancel  context.CancelFunc
	wakeCh       chan struct{}
	workerStop   chan struct{}
	workerDone   chan struct{}
	flushWG      sync.WaitGroup
	startOnce    sync.Once
	shutdownOnce sync.Once
	closeOnce    sync.Once

	mu     sync.Mutex
	conns  map[*relayCountingConn]struct{}
	closed bool

	// pendingMu protects the bounded, connection-independent retry queue and
	// the currently in-flight immutable report for exact single-claim settlement.
	// Lock ordering invariant: relayCountingConn.mu -> relayBytesHook.pendingMu
	// (pendingMu must never acquire relayCountingConn.mu).
	pendingMu       sync.Mutex
	pending         []pendingReport
	inFlight        *inFlightEntry
	pendingSpaceC   chan struct{}
	stopping        bool
	shutdownStarted bool
	drainTimer      *time.Timer

	enqueued             atomic.Uint64
	delivered            atomic.Uint64
	retried              atomic.Uint64
	droppedQueueFull     atomic.Uint64
	deliveryFailed       atomic.Uint64
	panicsRecovered      atomic.Uint64
	clampedStaleWindows  atomic.Uint64
	expiredWindows       atomic.Uint64
	undeliveredReports   atomic.Uint64
	undeliveredBytesUp   atomic.Uint64
	undeliveredBytesDown atomic.Uint64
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
	if cfg.retryDelay <= 0 {
		cfg.retryDelay = defaultRelayUsageRetryDelay
	}
	if cfg.maxRetryDelay <= 0 {
		cfg.maxRetryDelay = defaultRelayUsageMaxRetryDelay
	}
	if cfg.maxRetryDelay < cfg.retryDelay {
		cfg.maxRetryDelay = cfg.retryDelay
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	ctx, cancel := context.WithCancel(parent)
	drainCtx, drainCancel := context.WithCancel(context.Background())
	return &relayBytesHook{
		relayID:       relayID,
		cfg:           cfg,
		sink:          sink,
		ctx:           ctx,
		cancel:        cancel,
		drainCtx:      drainCtx,
		drainCancel:   drainCancel,
		wakeCh:        make(chan struct{}, 1),
		workerStop:    make(chan struct{}),
		workerDone:    make(chan struct{}),
		pendingSpaceC: make(chan struct{}, 1),
		conns:         make(map[*relayCountingConn]struct{}),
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

// BeginShutdown starts the single shared shutdown drain deadline before
// EdgeRelay tears down active DERP connections so every connection's final
// flush shares one overall close bound rather than stacking per-connection waits.
func (h *relayBytesHook) BeginShutdown() {
	if h == nil {
		return
	}
	h.shutdownOnce.Do(func() {
		h.cancel()
		h.pendingMu.Lock()
		h.shutdownStarted = true
		h.drainTimer = time.AfterFunc(h.cfg.closeDrainTimeout, func() {
			h.drainCancel()
		})
		h.pendingMu.Unlock()
	})
}

func (h *relayBytesHook) Stats() RelayUsageHookStats {
	if h == nil {
		return RelayUsageHookStats{}
	}
	return RelayUsageHookStats{
		Enqueued:             h.enqueued.Load(),
		Delivered:            h.delivered.Load(),
		Retried:              h.retried.Load(),
		DroppedQueueFull:     h.droppedQueueFull.Load(),
		DeliveryFailed:       h.deliveryFailed.Load(),
		PanicsRecovered:      h.panicsRecovered.Load(),
		ClampedStaleWindows:  h.clampedStaleWindows.Load(),
		ExpiredWindows:       h.expiredWindows.Load(),
		UndeliveredReports:   h.undeliveredReports.Load(),
		UndeliveredBytesUp:   h.undeliveredBytesUp.Load(),
		UndeliveredBytesDown: h.undeliveredBytesDown.Load(),
	}
}

func (h *relayBytesHook) notifyWorker() {
	select {
	case h.wakeCh <- struct{}{}:
	default:
	}
}

func (h *relayBytesHook) notifySpace() {
	select {
	case h.pendingSpaceC <- struct{}{}:
	default:
	}
}

func (h *relayBytesHook) recordUndelivered(rep protocol.RelayUsageReport) {
	h.undeliveredReports.Add(1)
	if rep.BytesUp > 0 {
		h.undeliveredBytesUp.Add(uint64(rep.BytesUp))
	}
	if rep.BytesDown > 0 {
		h.undeliveredBytesDown.Add(uint64(rep.BytesDown))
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
	now := h.cfg.now().UTC().Truncate(time.Millisecond)
	c := &relayCountingConn{
		Conn:             base,
		hook:             h,
		requireHandshake: requireHandshake,
		windowStart:      now,
	}
	c.ioCond = sync.NewCond(&c.ioMu)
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

// enqueuePeriodic performs a strictly non-blocking enqueue while the caller
// still holds relayCountingConn.mu so periodic flushes can never lose bytes
// across a concurrent Close().
func (h *relayBytesHook) enqueuePeriodic(report protocol.RelayUsageReport) bool {
	if h == nil || h.sink == nil || (report.BytesUp <= 0 && report.BytesDown <= 0) {
		return true
	}
	if !ValidPeerKey(report.PeerKey) {
		return false
	}
	h.pendingMu.Lock()
	if h.stopping || h.shutdownStarted || len(h.pending) >= h.cfg.queueSize {
		h.pendingMu.Unlock()
		h.droppedQueueFull.Add(1)
		return false
	}
	h.pending = append(h.pending, pendingReport{report: report, nextAttempt: time.Time{}})
	h.pendingMu.Unlock()
	h.enqueued.Add(1)
	h.notifyWorker()
	return true
}

// enqueueFinal submits a closing connection's final immutable report to the
// connection-independent queue. During relay shutdown it shares the single
// global drainCtx deadline (never stacking per-connection waits); outside
// shutdown it bounds queue-full waits before explicitly recording undelivered
// bytes.
func (h *relayBytesHook) enqueueFinal(report protocol.RelayUsageReport) bool {
	if h == nil || h.sink == nil || (report.BytesUp <= 0 && report.BytesDown <= 0) {
		return true
	}
	if !ValidPeerKey(report.PeerKey) {
		return false
	}
	var waitCh <-chan time.Time
	var timer *time.Timer
	h.pendingMu.Lock()
	shuttingDown := h.shutdownStarted
	h.pendingMu.Unlock()
	if !shuttingDown {
		waitBound := h.cfg.closeDrainTimeout / 2
		if waitBound <= 0 {
			waitBound = 50 * time.Millisecond
		}
		timer = time.NewTimer(waitBound)
		defer timer.Stop()
		waitCh = timer.C
	}

	for {
		h.pendingMu.Lock()
		if len(h.pending) < h.cfg.queueSize && h.drainCtx.Err() == nil {
			h.pending = append(h.pending, pendingReport{report: report, nextAttempt: time.Time{}})
			h.pendingMu.Unlock()
			h.enqueued.Add(1)
			h.notifyWorker()
			return true
		}
		h.pendingMu.Unlock()

		select {
		case <-h.pendingSpaceC:
		case <-h.drainCtx.Done():
			h.droppedQueueFull.Add(1)
			h.recordUndelivered(report)
			return false
		case <-waitCh:
			h.droppedQueueFull.Add(1)
			h.recordUndelivered(report)
			return false
		}
	}
}

func (h *relayBytesHook) backoffDuration(attempts int) time.Duration {
	if attempts <= 1 {
		return h.cfg.retryDelay
	}
	shift := attempts - 1
	if shift > 6 {
		shift = 6
	}
	d := h.cfg.retryDelay * time.Duration(1<<shift)
	if d > h.cfg.maxRetryDelay || d <= 0 {
		d = h.cfg.maxRetryDelay
	}
	return d
}

// popNextReadyLocked finds the earliest ready pending report. If none are ready
// yet, it returns the earliest nextAttempt time so the worker can wait cleanly.
func (h *relayBytesHook) popNextReadyLocked(now time.Time) (item pendingReport, ok bool, nextWake time.Time) {
	if len(h.pending) == 0 {
		return pendingReport{}, false, time.Time{}
	}
	for i := range h.pending {
		if h.pending[i].nextAttempt.IsZero() || !h.pending[i].nextAttempt.After(now) {
			item = h.pending[i]
			h.pending = append(h.pending[:i], h.pending[i+1:]...)
			return item, true, time.Time{}
		}
		if nextWake.IsZero() || h.pending[i].nextAttempt.Before(nextWake) {
			nextWake = h.pending[i].nextAttempt
		}
	}
	return pendingReport{}, false, nextWake
}

func (h *relayBytesHook) deliveryLoop() {
	defer close(h.workerDone)
	var timer *time.Timer
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
		}
	}
	defer stopTimer()

	// Local copy of workerStop disabled (set to nil) once received so shutdown
	// backoff sleeps never spin in a busy loop.
	stopCh := h.workerStop

	for {
		nowMono := time.Now()
		h.pendingMu.Lock()
		item, ready, nextWake := h.popNextReadyLocked(nowMono)
		stopping := h.stopping
		pendingLen := len(h.pending)
		var entry *inFlightEntry
		if ready {
			// Re-check immutable window against current wall clock before
			// invoking Sink (both initial attempt and every retry).
			nowMs := h.cfg.now().UTC().Truncate(time.Millisecond)
			if item.report.WindowStart.Before(nowMs.Add(-maxRelayUsageWindowAge)) {
				// Window aged past 24h: drop from queue permanently without calling Sink.
				h.pendingMu.Unlock()
				h.notifySpace()
				h.expiredWindows.Add(1)
				h.recordUndelivered(item.report)
				continue
			}
			if item.report.WindowEnd.After(nowMs) {
				// Clock stepped backward after sealing (future window): defer
				// without calling Sink or mutating ReportID/Window until clock
				// catches up or drain deadline expires.
				if h.drainCtx.Err() != nil {
					h.pendingMu.Unlock()
					h.notifySpace()
					h.recordUndelivered(item.report)
					continue
				}
				item.nextAttempt = time.Now().Add(h.backoffDuration(item.attempts + 1))
				h.pending = append(h.pending, item)
				h.pendingMu.Unlock()
				continue
			}
			entry = &inFlightEntry{report: item.report}
			h.inFlight = entry
		}
		h.pendingMu.Unlock()

		if ready {
			stopTimer()
			h.notifySpace()
			err := h.invokeSink(h.drainCtx, entry.report)

			h.pendingMu.Lock()
			if h.inFlight == entry {
				h.inFlight = nil
			}
			// Single-claim settlement check: if Close() timeout already
			// liquidated this in-flight report, ignore the late Sink return.
			if entry.settled {
				h.pendingMu.Unlock()
				continue
			}
			if err == nil {
				entry.settled = true
				h.pendingMu.Unlock()
				h.delivered.Add(1)
				continue
			}
			h.deliveryFailed.Add(1)
			item.attempts++
			if h.drainCtx.Err() != nil {
				entry.settled = true
				h.pendingMu.Unlock()
				h.recordUndelivered(entry.report)
				continue
			}
			item.nextAttempt = time.Now().Add(h.backoffDuration(item.attempts))
			if len(h.pending) < h.cfg.queueSize {
				// Re-queue the EXACT SAME immutable report (same ReportID & window)
				// for retry; never refund to mutable connection accumulators.
				h.pending = append(h.pending, item)
				h.pendingMu.Unlock()
				h.retried.Add(1)
			} else {
				entry.settled = true
				h.pendingMu.Unlock()
				h.droppedQueueFull.Add(1)
				h.recordUndelivered(entry.report)
			}
			continue
		}

		if stopping && pendingLen == 0 {
			return
		}
		if h.drainCtx.Err() != nil {
			h.accountRemainingUndelivered()
			return
		}

		var timerCh <-chan time.Time
		if !nextWake.IsZero() {
			wait := time.Until(nextWake)
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			stopTimer()
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-h.wakeCh:
		case <-timerCh:
		case <-stopCh:
			stopCh = nil
		case <-h.drainCtx.Done():
			h.accountRemainingUndelivered()
			return
		}
	}
}

func (h *relayBytesHook) accountRemainingUndelivered() {
	h.pendingMu.Lock()
	rem := h.pending
	h.pending = nil
	entry := h.inFlight
	h.inFlight = nil
	var claimedInFlight *protocol.RelayUsageReport
	if entry != nil && !entry.settled {
		entry.settled = true
		rep := entry.report
		claimedInFlight = &rep
	}
	h.pendingMu.Unlock()

	if claimedInFlight != nil {
		h.recordUndelivered(*claimedInFlight)
	}
	for _, p := range rem {
		h.recordUndelivered(p.report)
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
		notStarted := false
		h.startOnce.Do(func() {
			notStarted = true
			close(h.workerStop)
			close(h.workerDone)
		})
		h.BeginShutdown()

		h.mu.Lock()
		h.closed = true
		conns := make([]*relayCountingConn, 0, len(h.conns))
		for c := range h.conns {
			conns = append(conns, c)
		}
		h.mu.Unlock()

		h.flushWG.Wait()
		if notStarted {
			h.pendingMu.Lock()
			if h.drainTimer != nil {
				h.drainTimer.Stop()
			}
			h.pendingMu.Unlock()
			h.drainCancel()
			h.accountRemainingUndelivered()
			return
		}

		for _, c := range conns {
			c.flush(true)
		}

		h.pendingMu.Lock()
		h.stopping = true
		h.pendingMu.Unlock()
		close(h.workerStop)
		h.notifyWorker()

		select {
		case <-h.workerDone:
			h.pendingMu.Lock()
			if h.drainTimer != nil {
				h.drainTimer.Stop()
			}
			h.pendingMu.Unlock()
			h.drainCancel()
		case <-h.drainCtx.Done():
			// Even if a slow/stuck sink ignores ctx cancellation, single-claim
			// liquidate all remaining queued + in-flight reports and return boundedly.
			h.accountRemainingUndelivered()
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

	// ioMu/ioCond/inFlightIO/closing serialize connection teardown against
	// in-flight Read/Write accounting so tail bytes are never missed by Close().
	ioMu       sync.Mutex
	ioCond     *sync.Cond
	inFlightIO int
	closing    bool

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

func (c *relayCountingConn) enterIO() bool {
	c.ioMu.Lock()
	if c.closing {
		c.ioMu.Unlock()
		return false
	}
	c.inFlightIO++
	c.ioMu.Unlock()
	return true
}

func (c *relayCountingConn) leaveIO() {
	c.ioMu.Lock()
	c.inFlightIO--
	if c.closing && c.inFlightIO == 0 {
		c.ioCond.Broadcast()
	}
	c.ioMu.Unlock()
}

func (c *relayCountingConn) Read(p []byte) (int, error) {
	if !c.enterIO() {
		return 0, net.ErrClosed
	}
	defer c.leaveIO()
	n, err := c.Conn.Read(p)
	if n > 0 {
		addInt64Saturating(&c.bytesUp, int64(n))
		c.observeClientRead(p[:n])
	}
	return n, err
}

func (c *relayCountingConn) Write(p []byte) (int, error) {
	if !c.enterIO() {
		return 0, net.ErrClosed
	}
	defer c.leaveIO()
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

// flush seals unsealed bytes into an immutable RelayUsageReport that strictly
// satisfies the M1-D millisecond window contract:
//
//	nowMs - 24h <= WindowStart < WindowEnd <= nowMs.
//
// For periodic flushes (final == false), c.mu is held across the non-blocking
// enqueuePeriodic (and immediate rollback on queue full) so Close() can never
// observe zero bytes and unregister while a periodic flush is unconfirmed.
func (c *relayCountingConn) flush(final bool) {
	c.mu.Lock()
	if !c.authenticated || !ValidPeerKey(c.authenticatedPeer) {
		c.mu.Unlock()
		return
	}
	if !final && c.closed {
		c.mu.Unlock()
		return
	}
	peer := c.authenticatedPeer
	nowMs := c.hook.cfg.now().UTC().Truncate(time.Millisecond)
	startMs := c.windowStart.UTC().Truncate(time.Millisecond)
	minStartMs := nowMs.Add(-maxRelayUsageWindowAge)
	clampedStartMs := nowMs.Add(-(maxRelayUsageWindowAge - relayUsageWindowHeadroom))

	if !final {
		if startMs.IsZero() || startMs.After(nowMs) {
			// Backward clock step: anchor windowStart to nowMs and defer sealing
			// until time advances by >= 1ms.
			c.windowStart = nowMs
			c.mu.Unlock()
			return
		}
		if !nowMs.After(startMs) {
			// Same millisecond: defer sealing so startMs < endMs holds strictly.
			c.mu.Unlock()
			return
		}
		if c.bytesUp.Load() <= 0 && c.bytesDown.Load() <= 0 {
			c.windowStart = nowMs
			c.mu.Unlock()
			return
		}
		if startMs.Before(minStartMs) {
			c.hook.clampedStaleWindows.Add(1)
			startMs = clampedStartMs
		}
		endMs := nowMs
		if !endMs.After(startMs) {
			startMs = endMs.Add(-time.Millisecond)
		}
		up := c.bytesUp.Swap(0)
		down := c.bytesDown.Swap(0)
		if up <= 0 && down <= 0 {
			c.windowStart = endMs
			c.mu.Unlock()
			return
		}
		report := protocol.RelayUsageReport{
			ReportID:    protocol.NewID("rur"),
			RelayID:     c.hook.relayID,
			PeerKey:     peer,
			BytesUp:     up,
			BytesDown:   down,
			WindowStart: startMs,
			WindowEnd:   endMs,
		}
		// Keep c.mu held across strictly non-blocking enqueuePeriodic so Close()
		// cannot race and see 0 bytes before enqueue succeeds or rolls back.
		if !c.hook.enqueuePeriodic(report) {
			addInt64Saturating(&c.bytesUp, up)
			addInt64Saturating(&c.bytesDown, down)
			c.mu.Unlock()
			return
		}
		c.windowStart = endMs
		c.mu.Unlock()
		return
	}

	// Final flush (connection closing): guarantee startMs < endMs <= nowMs
	// with headroom when clamping >24h stale starts.
	c.closed = true
	up := c.bytesUp.Swap(0)
	down := c.bytesDown.Swap(0)
	if up <= 0 && down <= 0 {
		c.windowStart = nowMs
		c.mu.Unlock()
		return
	}
	endMs := nowMs
	if startMs.IsZero() || !endMs.After(startMs) {
		startMs = endMs.Add(-time.Millisecond)
	}
	if startMs.Before(minStartMs) {
		c.hook.clampedStaleWindows.Add(1)
		startMs = clampedStartMs
		if !endMs.After(startMs) {
			startMs = endMs.Add(-time.Millisecond)
		}
	}
	c.windowStart = endMs
	c.mu.Unlock()

	report := protocol.RelayUsageReport{
		ReportID:    protocol.NewID("rur"),
		RelayID:     c.hook.relayID,
		PeerKey:     peer,
		BytesUp:     up,
		BytesDown:   down,
		WindowStart: startMs,
		WindowEnd:   endMs,
	}
	c.hook.enqueueFinal(report)
}

func (c *relayCountingConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		// 1. Mark closing so no new Read/Write enters after teardown begins.
		c.ioMu.Lock()
		c.closing = true
		c.ioMu.Unlock()

		// 2. Close underlying net.Conn to interrupt any blocked Read/Write.
		closeErr = c.Conn.Close()

		// 3. Wait until all in-flight Read/Write calls finish counting bytes.
		c.ioMu.Lock()
		for c.inFlightIO > 0 {
			c.ioCond.Wait()
		}
		c.ioMu.Unlock()

		// 4. Unregister and seal every remaining tail byte into the final report.
		c.hook.unregister(c)
		c.flush(true)
	})
	return closeErr
}
