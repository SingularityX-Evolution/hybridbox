package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func sameRenewableScope(a, b protocol.Grant) bool {
	if b.Action != protocol.ActionSSHTunnel {
		return samePortForwardScope(a, b)
	}
	a.IssuedAt, a.ExpiresAt, a.PolicyRevision = b.IssuedAt, b.ExpiresAt, b.PolicyRevision
	return a == b && b.ValidSSHScope()
}

func (s *Server) extendStream(c net.Conn, g protocol.Grant) error {
	if g.Action == protocol.ActionSSHTunnel {
		guard := s.sshStreams[c]
		if guard == nil {
			return net.ErrClosed
		}
		return guard.extend(g.ExpiresAt)
	}
	return c.SetDeadline(g.ExpiresAt)
}

func SSHGrant(signed protocol.SignedGrant, now time.Time) (protocol.Grant, error) {
	return parseRenewableGrant(signed, now, protocol.ActionSSHTunnel)
}

// NewSSHSession shares only the byte-stream lifecycle. Each SSH capability
// can open one stream and renewals must address that stream explicitly.
func NewSSHSession(c *Client, signed protocol.SignedGrant) (*PortForwardSession, error) {
	g, err := SSHGrant(signed, time.Now())
	if err != nil {
		return nil, err
	}
	if c == nil || c.PeerKey() != g.SourcePeerKey {
		return nil, errors.New("SSH peer mismatch")
	}
	sess := &PortForwardSession{signed: signed, grant: g, active: map[*PortForwardConn]struct{}{}, closeCh: make(chan struct{}), requestTimeout: 10 * time.Second}
	var consumed atomic.Bool
	sess.openStream = func(ctx context.Context, sig protocol.SignedGrant) (*PortForwardConn, error) {
		if !consumed.CompareAndSwap(false, true) {
			return nil, errors.New("SSH grant already used, request another connection")
		}
		actual, e := SSHGrant(sig, time.Now())
		if e != nil || !sameRenewableScope(g, actual) {
			return nil, ErrPortForwardAuthorizationDenied
		}
		conn, e := c.openRenewable(ctx, sig, actual)
		if e == nil && !conn.Renewable() {
			conn.Close()
			return nil, errors.New("SSH renewal unsupported")
		}
		return conn, e
	}
	sess.renewStreams = func(ctx context.Context, sig protocol.SignedGrant, id string) error {
		actual, e := SSHGrant(sig, time.Now())
		if e != nil || !sameRenewableScope(g, actual) || !protocol.ValidID(id) {
			return ErrPortForwardAuthorizationDenied
		}
		return c.renewStream(ctx, sig, id)
	}
	return sess, nil
}

// SSHConfirmPolicy is owned by one server. Result classifies the batch and
// returns the retry delay (zero means stop) and whether failure was transient.
// All mutable policy calls are serialized under Server.mu and must not block.
type SSHConfirmPolicy interface {
	Window() time.Duration
	Timeout() time.Duration
	AllowOpen(idle bool) bool
	OnIdle()
	Result(err error, until time.Time) (retry time.Duration, transient bool)
}

// The transport server owns the admission gate independently of the upstream
// SSH handshake. Slow control RPCs cannot postpone either watchdog or Close.
type sshGuard struct {
	mu                            sync.Mutex
	ctx                           context.Context
	cancel                        context.CancelFunc
	client, upstream              net.Conn
	grantEnd, permitEnd, deadline time.Time
	windowEnd                     time.Time
	window                        time.Duration
	failure                       string
	established                   bool // protected by Server.mu
	check                         protocol.SSHCheck
	ready                         chan struct{}
	projection                    protocol.SSHProjection
	timer                         *time.Timer
}

func (g *sshGuard) stop(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failure == "" || reason == sshDenied {
		g.failure = reason
	}
	g.cancel()
}

func (g *sshGuard) refreshLocked() error {
	end := minTime(g.grantEnd, g.permitEnd)
	if g.ctx.Err() != nil || !time.Now().Before(end) {
		return net.ErrClosed
	}
	if e := g.client.SetDeadline(end); e != nil {
		return e
	}
	if g.upstream != nil {
		if e := g.upstream.SetDeadline(end); e != nil {
			return e
		}
	}
	g.deadline = end
	if g.timer != nil {
		g.timer.Stop()
	}
	g.timer = time.AfterFunc(time.Until(end), func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !time.Now().Before(g.deadline) {
			g.cancel()
		}
	})
	return nil
}

func (g *sshGuard) extend(end time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !time.Now().Before(g.deadline) {
		return net.ErrClosed
	}
	g.grantEnd = end
	return g.refreshLocked()
}

func (g *sshGuard) accept(start time.Time, p protocol.SSHPermit) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !time.Now().Before(g.deadline) || g.ctx.Err() != nil {
		g.cancel()
		return
	}
	g.windowEnd = start.Add(g.window)
	g.permitEnd = g.windowEnd
	if !p.LeaseExpiry.IsZero() {
		g.permitEnd = minTime(g.permitEnd, p.LeaseExpiry)
	}
	if g.refreshLocked() != nil {
		g.cancel()
		return
	}
	if g.check.Open {
		g.projection = p.Projection
		g.check.Open = false
		close(g.ready)
	} else if p.Projection.Slot != g.projection.Slot || p.Projection.Digest != g.projection.Digest {
		g.failure = sshDenied
		g.cancel()
	}
}

type guardedConn struct {
	net.Conn
	gate *sshGuard
}

func (c guardedConn) Write(b []byte) (int, error) {
	c.gate.mu.Lock()
	allowed := c.gate.ctx.Err() == nil && time.Now().Before(c.gate.deadline)
	c.gate.mu.Unlock()
	if !allowed {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c guardedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Preserve an existing cancellation reason if confirmation failed while a
// local policy check was in progress. Never run the callbacks under Server.mu.
func (s *Server) validateSSHAdmission(guard *sshGuard, g protocol.Grant, peer string) bool {
	if _, _, err := s.validate(guard.ctx, g, peer); err == nil {
		return true
	}
	s.mu.Lock()
	if !s.closed && guard.ctx.Err() == nil {
		guard.stop(sshDenied)
	}
	s.mu.Unlock()
	return false
}

func (s *Server) serveSSH(ctx context.Context, c net.Conn, b protocol.Sandbox, g protocol.Grant, pf *portForwardStream) {
	guard := &sshGuard{ctx: ctx, cancel: pf.cancel, client: c, ready: make(chan struct{}), grantEnd: g.ExpiresAt, check: protocol.SSHCheck{GrantID: g.ID, StreamID: pf.id, SessionID: protocol.NewID("session"), Open: true}}
	// No application data is accepted during this initial bounded wait.
	guard.window = protocol.SSHConfirmTTL
	if p := s.cfg.SSHConfirmPolicy; p != nil {
		guard.window = p.Window()
	}
	guard.windowEnd = time.Now().Add(guard.window)
	guard.permitEnd = guard.windowEnd
	if guard.refreshLocked() != nil {
		return
	}
	defer func() { guard.mu.Lock(); guard.cancel(); guard.timer.Stop(); guard.mu.Unlock() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	s.mu.Lock()
	if s.closed || ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	if s.revoked[g.ID] || s.revoked[g.LinkID] {
		s.mu.Unlock()
		_ = writeFrame(c, response{Error: "authorization denied", Denied: true})
		return
	}
	if p := s.cfg.SSHConfirmPolicy; p != nil && !p.AllowOpen(len(s.sshStreams) == 0 && !s.confirming) {
		s.mu.Unlock()
		_ = writeFrame(c, response{SSHStatus: sshUnreachable})
		return
	}
	if len(s.sshStreams) >= protocol.MaxSSHStreams {
		s.mu.Unlock()
		return
	}
	for other := range s.sshStreams {
		if s.active[other].ID == g.ID {
			s.mu.Unlock()
			return
		}
	}
	if s.sshStreams == nil {
		s.sshStreams = map[net.Conn]*sshGuard{}
	}
	s.sshStreams[c] = guard
	if !s.confirming {
		s.confirming = true
		go s.confirmSSHLoop()
	}
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return
	case <-guard.ready:
	}
	if !s.validateSSHAdmission(guard, g, pf.peer) {
		return
	}
	up, err := s.cfg.DialSSH(ctx, b, g, guard.projection)
	if err != nil {
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopUp()
	if !s.validateSSHAdmission(guard, g, pf.peer) {
		return
	}
	guard.mu.Lock()
	guard.upstream = up
	if time.Now().Before(guard.deadline) {
		err = guard.refreshLocked()
	} else {
		err = net.ErrClosed
	}
	guard.mu.Unlock()
	if err != nil {
		return
	}
	// A transient error may have arrived while the guest handshake ran.
	s.mu.Lock()
	if p := s.cfg.SSHConfirmPolicy; p != nil && !p.AllowOpen(false) {
		s.mu.Unlock()
		guard.stop(sshUnreachable)
		return
	}
	guard.established = true
	s.mu.Unlock()
	downstream := guardedConn{c, guard}
	if writeFrame(downstream, response{OK: true, StreamRenewal: true}) != nil {
		return
	}
	bridge(ctx, downstream, guardedConn{up, guard})
}

type sshPending struct {
	guard *sshGuard
	grant protocol.Grant
}

// Apply all explicit denials before performing any local lookups. Callers hold
// Server.mu. The registry permits only one stream per grant.
func (s *Server) finishSSHBatch(pending map[string]sshPending, reply protocol.SSHConfirmReply, err error, until time.Time) time.Duration {
	if err == nil {
		for id, item := range pending {
			g := item.grant
			p, ok := reply.Allowed[id]
			if !ok || p.Projection.SandboxID != g.TargetSandboxID || p.Projection.BootID != g.TargetBootID ||
				p.Projection.Revision != g.SSHKeyRevision || (g.TargetLeaseEpoch != 0 && p.LeaseExpiry.IsZero()) ||
				(!p.LeaseExpiry.IsZero() && !time.Now().Before(p.LeaseExpiry)) {
				s.revoked[g.ID] = true
				item.guard.stop(sshDenied)
				delete(pending, id)
			}
		}
	}
	var retry time.Duration
	var transient bool
	if policy := s.cfg.SSHConfirmPolicy; policy != nil {
		// A valid response proves connectivity even if it allows no sessions.
		retry, transient = policy.Result(err, until)
	}
	if err != nil {
		// Include opens queued while the request was in flight. Only an
		// already admitted stream can remain live after a transient error.
		for c, h := range s.sshStreams {
			if transient {
				if !h.established || retry == 0 {
					h.stop(sshUnreachable)
				}
			} else {
				s.revoked[s.active[c].ID] = true
				h.stop(sshDenied)
			}
		}
	}
	return retry
}

// A single goroutine per non-empty node registry batches all confirmations.
// Re-snapshot on every retry. Never replay a revoked stream or an ambiguous
// first Open (the control plane consumes it exactly once).
func (s *Server) confirmSSHLoop() {
	for {
		req := protocol.SSHConfirmRequest{Nonce: protocol.NewID("nonce")}
		pending := map[string]sshPending{}
		var until time.Time
		s.mu.Lock()
		for c, h := range s.sshStreams {
			if h.ctx.Err() != nil {
				continue
			}
			h.mu.Lock()
			if !time.Now().Before(h.deadline) {
				h.cancel()
				h.mu.Unlock()
				continue
			}
			check := h.check
			if h.established && (until.IsZero() || h.windowEnd.Before(until)) {
				until = h.windowEnd
			}
			h.mu.Unlock()
			req.Sessions = append(req.Sessions, check)
			pending[check.SessionID] = sshPending{h, s.active[c]}
		}
		if len(pending) == 0 || s.closed {
			if policy := s.cfg.SSHConfirmPolicy; len(pending) == 0 && policy != nil {
				policy.OnIdle()
			}
			s.confirming = false
			s.sshCancel = nil
			s.mu.Unlock()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		s.sshCancel = cancel
		s.mu.Unlock()

		start := time.Now()
		timeout := protocol.SSHConfirmTTL
		if policy := s.cfg.SSHConfirmPolicy; policy != nil {
			timeout = policy.Timeout()
		}
		deadline := start.Add(timeout)
		if !until.IsZero() {
			deadline = minTime(deadline, until)
		}
		call, finish := context.WithDeadline(ctx, deadline)
		reply, err := s.cfg.ConfirmSSH(call, req)
		if err == nil && reply.Nonce != req.Nonce {
			err = ErrSSHDenied
		}
		finish()

		s.mu.Lock()
		if ctx.Err() != nil {
			s.mu.Unlock()
			cancel()
			continue
		}
		// Renewal can have advanced the signed expiry while this RPC ran.
		for id, item := range pending {
			if latest, ok := s.active[item.guard.client]; ok {
				item.grant = latest
				pending[id] = item
			}
		}
		retry := s.finishSSHBatch(pending, reply, err, until)
		s.mu.Unlock()
		for id, item := range pending {
			h, g := item.guard, item.grant
			if h.ctx.Err() != nil {
				continue
			}
			if _, _, e := s.validate(h.ctx, g, g.SourcePeerKey); e != nil {
				h.stop(sshDenied)
				continue
			}
			if err == nil {
				h.accept(start, reply.Allowed[id])
			}
		}
		delay := time.Until(start.Add(250 * time.Millisecond))
		if err != nil {
			delay = retry
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		cancel()
	}
}
