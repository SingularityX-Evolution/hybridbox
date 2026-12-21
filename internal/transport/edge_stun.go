package transport

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/stun"
)

const (
	stunHeaderLen               = 20
	stunMagicCookie      uint32 = 0x2112a442
	stunBindingRequest   uint16 = 0x0001
	stunBindingSuccess   uint16 = 0x0101
	maxSTUNRequestBytes         = 512
	maxSTUNResponseBytes        = 44
	stunReadBufSize             = 2048

	defaultSTUNMaxPPS          = 20
	defaultSTUNBurst           = 40
	defaultSTUNGlobalMinPPS    = 1000
	defaultSTUNGlobalMult      = 50
	defaultSTUNMaxTrackedIPs   = 16384
	defaultSTUNEntryTTL        = 5 * time.Minute
	defaultSTUNMaxInFlight     = 64
	defaultSTUNEvictSweepLimit = 16
)

// STUNStats is a sanitized, public snapshot of edge STUN listener counters.
// It never includes peer IP addresses, node keys, or secrets.
type STUNStats struct {
	Enabled              bool
	ListenPort           int
	RequestsAccepted     uint64
	ResponsesSent        uint64
	DroppedMalformed     uint64
	DroppedAmplification uint64
	DroppedRateLimited   uint64
	DroppedGlobalLimit   uint64
	DroppedConcurrency   uint64
	TrackedSources       int
}

type edgeSTUNConfig struct {
	perIPMaxPPS   int
	perIPBurst    int
	globalMaxPPS  int
	globalBurst   int
	maxTrackedIPs int
	entryTTL      time.Duration
	maxInFlight   int
	now           func() time.Time
}

func normalizeEdgeSTUNConfig(opts EdgeRelayOptions) (edgeSTUNConfig, error) {
	if opts.STUNMaxPPS < 0 || opts.STUNBurst < 0 {
		return edgeSTUNConfig{}, errors.New("edge STUN rate limit parameters must be non-negative")
	}
	if opts.PublicSTUNPort < 0 || opts.PublicSTUNPort > 65535 {
		return edgeSTUNConfig{}, errors.New("invalid public STUN port")
	}
	perIPRate := opts.STUNMaxPPS
	perIPBurst := opts.STUNBurst
	if perIPRate == 0 {
		perIPRate = defaultSTUNMaxPPS
		if perIPBurst == 0 {
			perIPBurst = defaultSTUNBurst
		}
	} else if perIPBurst == 0 {
		perIPBurst = perIPRate
	}
	globalRate := perIPRate * defaultSTUNGlobalMult
	if globalRate < defaultSTUNGlobalMinPPS {
		globalRate = defaultSTUNGlobalMinPPS
	}
	if globalRate < perIPRate {
		globalRate = perIPRate
	}
	globalBurst := perIPBurst * defaultSTUNGlobalMult
	if globalBurst < globalRate {
		globalBurst = globalRate
	}
	return edgeSTUNConfig{
		perIPMaxPPS:   perIPRate,
		perIPBurst:    perIPBurst,
		globalMaxPPS:  globalRate,
		globalBurst:   globalBurst,
		maxTrackedIPs: defaultSTUNMaxTrackedIPs,
		entryTTL:      defaultSTUNEntryTTL,
		maxInFlight:   defaultSTUNMaxInFlight,
		now:           time.Now,
	}, nil
}

type stunIPBucket struct {
	addr       netip.Addr
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// stunRateLimiter enforces per-source-IP token buckets and a global PPS cap
// with bounded LRU+TTL memory to prevent reflection and state-exhaustion DoS.
type stunRateLimiter struct {
	mu           sync.Mutex
	perIPRate    float64
	perIPBurst   float64
	globalRate   float64
	globalBurst  float64
	globalTokens float64
	globalLast   time.Time
	maxEntries   int
	entryTTL     time.Duration
	now          func() time.Time
	entries      map[netip.Addr]*list.Element
	lru          *list.List
}

func newSTUNRateLimiter(cfg edgeSTUNConfig) *stunRateLimiter {
	nowFn := cfg.now
	if nowFn == nil {
		nowFn = time.Now
	}
	perIPRate := cfg.perIPMaxPPS
	if perIPRate <= 0 {
		perIPRate = defaultSTUNMaxPPS
	}
	perIPBurst := cfg.perIPBurst
	if perIPBurst <= 0 {
		perIPBurst = perIPRate
	}
	globalRate := cfg.globalMaxPPS
	if globalRate <= 0 {
		globalRate = defaultSTUNGlobalMinPPS
	}
	globalBurst := cfg.globalBurst
	if globalBurst <= 0 {
		globalBurst = globalRate
	}
	maxEntries := cfg.maxTrackedIPs
	if maxEntries <= 0 {
		maxEntries = defaultSTUNMaxTrackedIPs
	}
	ttl := cfg.entryTTL
	if ttl <= 0 {
		ttl = defaultSTUNEntryTTL
	}
	now := nowFn()
	return &stunRateLimiter{
		perIPRate:    float64(perIPRate),
		perIPBurst:   float64(perIPBurst),
		globalRate:   float64(globalRate),
		globalBurst:  float64(globalBurst),
		globalTokens: float64(globalBurst),
		globalLast:   now,
		maxEntries:   maxEntries,
		entryTTL:     ttl,
		now:          nowFn,
		entries:      make(map[netip.Addr]*list.Element),
		lru:          list.New(),
	}
}

func (l *stunRateLimiter) refillGlobalLocked(now time.Time) {
	if elapsed := now.Sub(l.globalLast).Seconds(); elapsed > 0 {
		l.globalTokens += elapsed * l.globalRate
		if l.globalTokens > l.globalBurst {
			l.globalTokens = l.globalBurst
		}
		l.globalLast = now
	}
}

// allow protects both existing buckets and global quota:
//   - For an already tracked IP, check per-IP quota first so a single flooding
//     source cannot drain the global budget of legitimate peers.
//   - For an unseen IP, verify global quota BEFORE allocating or evicting any
//     bucket so a spoofed-source flood cannot evict rate-limited buckets and
//     reset their burst allowances.
func (l *stunRateLimiter) allow(addr netip.Addr) (allowed bool, globalLimited bool) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.refillGlobalLocked(now)

	if elem, ok := l.entries[addr]; ok {
		bucket := elem.Value.(*stunIPBucket)
		l.lru.MoveToFront(elem)
		if now.Sub(bucket.lastSeen) > l.entryTTL {
			bucket.tokens = l.perIPBurst
			bucket.lastRefill = now
		} else if elapsed := now.Sub(bucket.lastRefill).Seconds(); elapsed > 0 {
			bucket.tokens += elapsed * l.perIPRate
			if bucket.tokens > l.perIPBurst {
				bucket.tokens = l.perIPBurst
			}
			bucket.lastRefill = now
		}
		bucket.lastSeen = now
		if bucket.tokens < 1.0 {
			return false, false
		}
		if l.globalTokens < 1.0 {
			return false, true
		}
		bucket.tokens -= 1.0
		l.globalTokens -= 1.0
		return true, false
	}

	if l.globalTokens < 1.0 {
		return false, true
	}

	l.evictExpiredLocked(now, defaultSTUNEvictSweepLimit)
	for len(l.entries) >= l.maxEntries {
		tail := l.lru.Back()
		if tail == nil {
			break
		}
		evicted := tail.Value.(*stunIPBucket)
		delete(l.entries, evicted.addr)
		l.lru.Remove(tail)
	}
	bucket := &stunIPBucket{
		addr:       addr,
		tokens:     l.perIPBurst - 1.0,
		lastRefill: now,
		lastSeen:   now,
	}
	elem := l.lru.PushFront(bucket)
	l.entries[addr] = elem
	l.globalTokens -= 1.0
	return true, false
}

func (l *stunRateLimiter) evictExpiredLocked(now time.Time, limit int) {
	for i := 0; i < limit; i++ {
		tail := l.lru.Back()
		if tail == nil {
			return
		}
		b := tail.Value.(*stunIPBucket)
		if now.Sub(b.lastSeen) <= l.entryTTL {
			return
		}
		delete(l.entries, b.addr)
		l.lru.Remove(tail)
	}
}

func (l *stunRateLimiter) trackedCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func isSTUNBindingHeader(pkt []byte) bool {
	if len(pkt) < stunHeaderLen || len(pkt) > maxSTUNRequestBytes {
		return false
	}
	// RFC 5389 Section 6: top two bits must be zero; type 0x0001 is Binding Request.
	if pkt[0]&0xc0 != 0 {
		return false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingRequest {
		return false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen%4 != 0 || stunHeaderLen+msgLen != len(pkt) {
		return false
	}
	return true
}

func validateSTUNBindingRequest(pkt []byte) (stun.TxID, bool) {
	if !isSTUNBindingHeader(pkt) {
		return stun.TxID{}, false
	}
	txID, err := stun.ParseBindingRequest(pkt)
	if err != nil {
		return stun.TxID{}, false
	}
	return txID, true
}

func packetAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		ap := ua.AddrPort()
		if !ap.IsValid() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil || !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

var stunReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, stunReadBufSize)
		return &b
	},
}

// protectedSTUNPacketConn wraps a net.PacketConn with strict RFC 5389 Binding
// Request filtering, per-IP/global token-bucket rate limiting, and egress
// anti-amplification bounds.
type protectedSTUNPacketConn struct {
	net.PacketConn
	limiter *stunRateLimiter

	accepted             atomic.Uint64
	responded            atomic.Uint64
	droppedMalformed     atomic.Uint64
	droppedAmplification atomic.Uint64
	droppedRateLimited   atomic.Uint64
	droppedGlobalLimit   atomic.Uint64
	droppedConcurrency   atomic.Uint64
}

func newProtectedSTUNPacketConn(base net.PacketConn, cfg edgeSTUNConfig) *protectedSTUNPacketConn {
	return &protectedSTUNPacketConn{
		PacketConn: base,
		limiter:    newSTUNRateLimiter(cfg),
	}
}

func (c *protectedSTUNPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := stunReadBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer stunReadBufPool.Put(bufPtr)

	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			if n > maxSTUNRequestBytes {
				// On Windows, oversized datagrams return WSAEMSGSIZE alongside
				// a truncated read; treat as a dropped malformed datagram.
				c.droppedMalformed.Add(1)
				continue
			}
			return 0, nil, err
		}
		pkt := buf[:n]
		if !isSTUNBindingHeader(pkt) {
			c.droppedMalformed.Add(1)
			continue
		}
		ap, ok := packetAddrPort(addr)
		if !ok {
			c.droppedMalformed.Add(1)
			continue
		}
		allowed, global := c.limiter.allow(ap.Addr())
		if !allowed {
			if global {
				c.droppedGlobalLimit.Add(1)
			} else {
				c.droppedRateLimited.Add(1)
			}
			continue
		}
		if _, ok := validateSTUNBindingRequest(pkt); !ok {
			c.droppedMalformed.Add(1)
			continue
		}
		if len(p) < len(pkt) {
			c.droppedMalformed.Add(1)
			continue
		}
		copy(p, pkt)
		c.accepted.Add(1)
		return len(pkt), addr, nil
	}
}

func (c *protectedSTUNPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) < stunHeaderLen || len(p) > maxSTUNResponseBytes {
		return 0, errors.New("stun response exceeds anti-amplification bound")
	}
	if binary.BigEndian.Uint16(p[0:2]) != stunBindingSuccess || binary.BigEndian.Uint32(p[4:8]) != stunMagicCookie {
		return 0, errors.New("refusing to transmit non-binding-response STUN packet")
	}
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil {
		c.responded.Add(1)
	}
	return n, err
}

func (c *protectedSTUNPacketConn) stats(listenPort int) STUNStats {
	return STUNStats{
		Enabled:              true,
		ListenPort:           listenPort,
		RequestsAccepted:     c.accepted.Load(),
		ResponsesSent:        c.responded.Load(),
		DroppedMalformed:     c.droppedMalformed.Load(),
		DroppedAmplification: c.droppedAmplification.Load(),
		DroppedRateLimited:   c.droppedRateLimited.Load(),
		DroppedGlobalLimit:   c.droppedGlobalLimit.Load(),
		DroppedConcurrency:   c.droppedConcurrency.Load(),
		TrackedSources:       c.limiter.trackedCount(),
	}
}

type edgeSTUNServer struct {
	conn       *protectedSTUNPacketConn
	listenPort int
	inFlight   chan struct{}
	ctx        context.Context
	cancel     context.CancelFunc
	startOnce  sync.Once
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

func newEdgeSTUN(parent context.Context, listenAddr string, cfg edgeSTUNConfig) (*edgeSTUNServer, error) {
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	return newEdgeSTUNOnConn(parent, pc, cfg)
}

func newEdgeSTUNOnConn(parent context.Context, base net.PacketConn, cfg edgeSTUNConfig) (*edgeSTUNServer, error) {
	ap, ok := packetAddrPort(base.LocalAddr())
	if !ok || ap.Port() == 0 {
		_ = base.Close()
		return nil, errors.New("edge STUN requires a bound UDP port")
	}
	maxInFlight := cfg.maxInFlight
	if maxInFlight <= 0 {
		maxInFlight = defaultSTUNMaxInFlight
	}
	ctx, cancel := context.WithCancel(parent)
	return &edgeSTUNServer{
		conn:       newProtectedSTUNPacketConn(base, cfg),
		listenPort: int(ap.Port()),
		inFlight:   make(chan struct{}, maxInFlight),
		ctx:        ctx,
		cancel:     cancel,
	}, nil
}

func startEdgeSTUN(parent context.Context, listenAddr string, cfg edgeSTUNConfig, onFatal func(error)) (*edgeSTUNServer, error) {
	s, err := newEdgeSTUN(parent, listenAddr, cfg)
	if err != nil {
		return nil, err
	}
	s.Start(onFatal)
	return s, nil
}

func startEdgeSTUNOnConn(parent context.Context, base net.PacketConn, cfg edgeSTUNConfig, onFatal func(error)) (*edgeSTUNServer, error) {
	s, err := newEdgeSTUNOnConn(parent, base, cfg)
	if err != nil {
		return nil, err
	}
	s.Start(onFatal)
	return s, nil
}

// Start launches the UDP read loop after all parent fields are initialized.
func (s *edgeSTUNServer) Start(onFatal func(error)) {
	s.startOnce.Do(func() {
		s.wg.Add(1)
		go s.serve(onFatal)
	})
}

func (s *edgeSTUNServer) serve(onFatal func(error)) {
	defer s.wg.Done()
	var buf [maxSTUNRequestBytes]byte
	for {
		n, addr, err := s.conn.ReadFrom(buf[:])
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				return
			}
			if onFatal != nil {
				go onFatal(err)
			}
			return
		}
		select {
		case s.inFlight <- struct{}{}:
		default:
			s.conn.droppedConcurrency.Add(1)
			continue
		}
		s.respond(buf[:n], addr)
		<-s.inFlight
	}
}

func (s *edgeSTUNServer) respond(pkt []byte, addr net.Addr) {
	txID, ok := validateSTUNBindingRequest(pkt)
	if !ok {
		return
	}
	ap, ok := packetAddrPort(addr)
	if !ok {
		return
	}
	res := stun.Response(txID, ap)
	// Enforce uniform dual-stack (IPv4 and IPv6) zero amplification: never emit
	// a response larger than the received request or maxSTUNResponseBytes.
	if len(res) == 0 || len(res) > maxSTUNResponseBytes || len(res) > len(pkt) {
		s.conn.droppedAmplification.Add(1)
		return
	}
	_, _ = s.conn.WriteTo(res, addr)
}

func (s *edgeSTUNServer) LocalAddr() net.Addr { return s.conn.LocalAddr() }
func (s *edgeSTUNServer) Port() int           { return s.listenPort }
func (s *edgeSTUNServer) Stats() STUNStats    { return s.conn.stats(s.listenPort) }

func (s *edgeSTUNServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.cancel()
		err = s.conn.Close()
		s.wg.Wait()
	})
	return err
}
