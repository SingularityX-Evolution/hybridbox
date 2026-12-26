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

// The transport server owns the admission gate independently of the upstream
// SSH handshake. Slow control RPCs cannot postpone either watchdog or Close.
type sshGuard struct {
	mu                            sync.Mutex
	ctx                           context.Context
	cancel                        context.CancelFunc
	client, upstream              net.Conn
	grantEnd, permitEnd, deadline time.Time
	check                         protocol.SSHCheck
	ready                         chan struct{}
	projection                    protocol.SSHProjection
	timer                         *time.Timer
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
	g.permitEnd = start.Add(protocol.SSHConfirmTTL)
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

func (s *Server) serveSSH(ctx context.Context, c net.Conn, b protocol.Sandbox, g protocol.Grant, pf *portForwardStream) {
	guard := &sshGuard{ctx: ctx, cancel: pf.cancel, client: c, ready: make(chan struct{}), grantEnd: g.ExpiresAt, check: protocol.SSHCheck{GrantID: g.ID, StreamID: pf.id, SessionID: protocol.NewID("session"), Open: true}}
	// No application data is accepted during this initial bounded wait.
	guard.permitEnd = time.Now().Add(protocol.SSHConfirmTTL)
	if guard.refreshLocked() != nil {
		return
	}
	defer func() { guard.mu.Lock(); guard.cancel(); guard.timer.Stop(); guard.mu.Unlock() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	s.mu.Lock()
	if s.closed || s.revoked[g.ID] || ctx.Err() != nil || len(s.sshStreams) >= protocol.MaxSSHStreams {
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
	if _, _, err := s.validate(ctx, g, pf.peer); err != nil {
		return
	}
	up, err := s.cfg.DialSSH(ctx, b, g, guard.projection)
	if err != nil {
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopUp()
	if _, _, err = s.validate(ctx, g, pf.peer); err != nil {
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
	downstream := guardedConn{c, guard}
	if writeFrame(downstream, response{OK: true, StreamRenewal: true}) != nil {
		return
	}
	bridge(ctx, downstream, guardedConn{up, guard})
}

func (s *Server) confirmSSHLoop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		req := protocol.SSHConfirmRequest{Nonce: protocol.NewID("nonce")}
		type entry struct {
			guard *sshGuard
			grant protocol.Grant
		}
		pending := map[string]entry{}
		s.mu.Lock()
		for c, h := range s.sshStreams {
			if h.ctx.Err() != nil {
				continue
			}
			h.mu.Lock()
			check := h.check
			h.mu.Unlock()
			req.Sessions = append(req.Sessions, check)
			pending[check.SessionID] = entry{h, s.active[c]}
		}
		if len(pending) == 0 || s.closed {
			s.confirming = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		start := time.Now()
		ctx, cancel := context.WithDeadline(context.Background(), start.Add(500*time.Millisecond))
		reply, err := s.cfg.ConfirmSSH(ctx, req)
		cancel()
		if err == nil && reply.Nonce == req.Nonce {
			for id, item := range pending {
				h, g := item.guard, item.grant
				p, ok := reply.Allowed[id]
				if !ok || p.Projection.SandboxID != g.TargetSandboxID || p.Projection.BootID != g.TargetBootID || p.Projection.Revision != g.SSHKeyRevision || (g.TargetLeaseEpoch != 0 && p.LeaseExpiry.IsZero()) {
					h.cancel()
					continue
				}
				if _, _, e := s.validate(h.ctx, g, g.SourcePeerKey); e != nil {
					h.cancel()
					continue
				}
				h.accept(start, p)
			}
		}
		<-ticker.C
	}
}
