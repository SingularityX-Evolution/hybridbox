package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ErrPortForwardAuthorizationDenied marks a permanent port-forward renewal denial.
var ErrPortForwardAuthorizationDenied = errors.New("port-forward authorization denied")

type portForwardStream struct {
	id      string
	peer    string
	conn    net.Conn
	cancel  context.CancelFunc
	changed chan struct{}
}

func (s *Server) servePortForwardStream(ctx context.Context, cancel context.CancelFunc, c net.Conn, sb protocol.Sandbox, svc protocol.Service, initial protocol.Grant, peer string, pf *portForwardStream) {
	if s.cfg.Dial == nil {
		_ = writeFrame(c, response{Error: "service unavailable"})
		return
	}
	if err := c.SetDeadline(initial.ExpiresAt); err != nil {
		return
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		timer := time.NewTimer(time.Until(initial.ExpiresAt))
		defer timer.Stop()
		defer cancel()
		defer c.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case <-pf.changed:
			case <-timer.C:
				s.mu.Lock()
				cur, ok := s.active[c]
				s.mu.Unlock()
				if !ok || !time.Now().Before(cur.ExpiresAt) {
					return
				}
			case <-ticker.C:
				s.mu.Lock()
				checked, ok := s.active[c]
				s.mu.Unlock()
				if !ok {
					return
				}
				if _, _, err := s.validate(ctx, checked, peer); err != nil {
					s.mu.Lock()
					cur, still := s.active[c]
					s.mu.Unlock()
					if !still || cur == checked {
						return
					}
				}
			}
			s.mu.Lock()
			cur, ok := s.active[c]
			s.mu.Unlock()
			if !ok {
				return
			}
			timer.Reset(time.Until(cur.ExpiresAt))
		}
	}()
	upstream, err := s.cfg.Dial(ctx, sb, svc)
	if err != nil {
		_ = writeFrame(c, response{Error: "service unavailable"})
		return
	}
	defer upstream.Close()
	if err := writeFrame(c, response{OK: true, StreamRenewal: true}); err != nil {
		return
	}
	bridge(ctx, c, upstream)
}

func (s *Server) renewPortForwardStreams(ctx context.Context, peer string, next protocol.Grant, targetStreamID string) error {
	if next.Action != "port-forward" || next.ServiceID != "" || next.LinkID != "" {
		return ErrPortForwardAuthorizationDenied
	}
	if _, _, err := s.validate(ctx, next, peer); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if ctx.Err() != nil || s.closed || s.revoked[next.ID] || s.revoked[next.LinkID] || !now.Before(next.ExpiresAt) {
		return ErrPortForwardAuthorizationDenied
	}
	var matches []*portForwardStream
	for conn, pf := range s.portStreams {
		cur, active := s.active[conn]
		if !active || pf.peer != peer || cur.ID != next.ID {
			continue
		}
		if targetStreamID != "" && pf.id != targetStreamID {
			continue
		}
		matches = append(matches, pf)
	}
	if len(matches) == 0 {
		if targetStreamID != "" {
			return errors.New("port-forward stream not found")
		}
		return nil
	}
	var toRenew []*portForwardStream
	for _, pf := range matches {
		cur := s.active[pf.conn]
		if targetStreamID == "" && cur == next {
			// A stream opened concurrently with the already-renewed grant is
			// already at next; skip it while advancing older sibling streams.
			continue
		}
		if err := validatePortForwardRenewal(cur, next, now); err != nil {
			return err
		}
		toRenew = append(toRenew, pf)
	}
	if len(toRenew) == 0 {
		return errors.New("port-forward renewal is already applied")
	}
	for _, pf := range toRenew {
		if err := pf.conn.SetDeadline(next.ExpiresAt); err != nil {
			continue
		}
		s.active[pf.conn] = next
		select {
		case pf.changed <- struct{}{}:
		default:
		}
	}
	return nil
}

// PortForwardConn is an authorized raw TCP stream whose deadline can be extended
// in place via out-of-band grant renewal without framing any payload bytes.
type PortForwardConn struct {
	net.Conn
	streamID  string
	renewable bool
	done      chan struct{}
	once      sync.Once
	onClose   func()
	mu        sync.Mutex
}

func (p *PortForwardConn) StreamID() string      { return p.streamID }
func (p *PortForwardConn) Renewable() bool       { return p.renewable }
func (p *PortForwardConn) Done() <-chan struct{} { return p.done }

func (p *PortForwardConn) ExtendDeadline(expiresAt time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		return net.ErrClosed
	default:
	}
	return p.Conn.SetDeadline(expiresAt)
}

func (p *PortForwardConn) Close() error {
	err := p.Conn.Close()
	p.once.Do(func() {
		if p.done != nil {
			close(p.done)
		}
		if p.onClose != nil {
			p.onClose()
		}
	})
	return err
}

func (p *PortForwardConn) CloseWrite() error {
	if v, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}

// PortForward opens a raw TCP stream authorized by a port-forward SignedGrant.
func (c *Client) PortForward(ctx context.Context, signed protocol.SignedGrant) (*PortForwardConn, error) {
	g, err := portForwardGrant(signed, time.Now())
	if err != nil {
		return nil, err
	}
	streamID := protocol.NewID("pf")
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: signed, StreamID: streamID})
	if err != nil {
		return nil, err
	}
	var r response
	if err := readFrame(conn, &r); err != nil {
		conn.Close()
		return nil, err
	}
	if !r.OK {
		conn.Close()
		return nil, errors.New("port-forward connection denied: " + r.Error)
	}
	if err := conn.SetDeadline(g.ExpiresAt); err != nil {
		conn.Close()
		return nil, err
	}
	return &PortForwardConn{
		Conn:      conn,
		streamID:  streamID,
		renewable: r.StreamRenewal,
		done:      make(chan struct{}),
	}, nil
}

// RenewPortForward sends an out-of-band renewal frame over the existing tailcat
// transport to extend the deadline of active port-forward stream(s) in place.
// When streamID is empty, all active streams bound to (SourcePeerKey, Grant.ID)
// are renewed in a single round-trip.
func (c *Client) RenewPortForward(ctx context.Context, signed protocol.SignedGrant, streamID string) error {
	if _, err := portForwardGrant(signed, time.Now()); err != nil {
		return err
	}
	if streamID != "" && !protocol.ValidID(streamID) {
		return errors.New("invalid port-forward stream ID")
	}
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: signed, Renew: &protocol.StreamRenewal{StreamID: streamID}})
	if err != nil {
		return err
	}
	defer conn.Close()
	var r response
	if err := readFrame(conn, &r); err != nil {
		return err
	}
	if !r.OK {
		return errors.New("port-forward renewal denied: " + r.Error)
	}
	return nil
}

// PortForwardSession caches a single renewable port-forward SignedGrant across
// arbitrarily many concurrent TCP streams and proactively renews both the
// cached grant and all open streams in place before expiry.
type PortForwardSession struct {
	mu             sync.Mutex
	signed         protocol.SignedGrant
	grant          protocol.Grant
	active         map[*PortForwardConn]struct{}
	closed         bool
	openStream     func(context.Context, protocol.SignedGrant) (*PortForwardConn, error)
	renewStreams   func(context.Context, protocol.SignedGrant, string) error
	requestTimeout time.Duration
}

// NewPortForwardSession binds a reusable transport.Client and an initial
// port-forward SignedGrant.
func NewPortForwardSession(client *Client, initial protocol.SignedGrant) (*PortForwardSession, error) {
	if client == nil {
		return nil, errors.New("transport client required")
	}
	return newPortForwardSession(initial, client.PortForward, client.RenewPortForward, 10*time.Second)
}

func newPortForwardSession(
	initial protocol.SignedGrant,
	openStream func(context.Context, protocol.SignedGrant) (*PortForwardConn, error),
	renewStreams func(context.Context, protocol.SignedGrant, string) error,
	requestTimeout time.Duration,
) (*PortForwardSession, error) {
	g, err := portForwardGrant(initial, time.Now())
	if err != nil {
		return nil, err
	}
	return &PortForwardSession{
		signed:         initial,
		grant:          g,
		active:         map[*PortForwardConn]struct{}{},
		openStream:     openStream,
		renewStreams:   renewStreams,
		requestTimeout: requestTimeout,
	}, nil
}

// Dial opens a new forwarded TCP stream using the currently cached grant
// without contacting the control plane.
func (s *PortForwardSession) Dial(ctx context.Context) (net.Conn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	signed := s.signed
	used := s.grant
	s.mu.Unlock()

	conn, err := s.openStream(ctx, signed)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	conn.onClose = func() {
		s.mu.Lock()
		delete(s.active, conn)
		s.mu.Unlock()
	}
	s.active[conn] = struct{}{}
	latestSigned := s.signed
	latestGrant := s.grant
	s.mu.Unlock()

	// If a grant renewal completed while openStream was in flight, bring this
	// stream up to the latest deadline as well.
	if latestGrant.ExpiresAt.After(used.ExpiresAt) && conn.Renewable() {
		if err := s.renewStreams(ctx, latestSigned, conn.StreamID()); err == nil {
			_ = conn.ExtendDeadline(latestGrant.ExpiresAt)
		}
	}
	return conn, nil
}

// Close closes the session and all active forwarded streams.
func (s *PortForwardSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]*PortForwardConn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}

// Maintain renews the cached grant before expiry and propagates the renewed
// grant out-of-band to all active streams on the node.
func (s *PortForwardSession) Maintain(ctx context.Context, renew func(context.Context) (protocol.SignedGrant, error)) error {
	defer s.Close()
	if renew == nil {
		return errors.New("port-forward renewal callback required")
	}
	wait := func(delay time.Duration) error {
		if delay <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	for {
		s.mu.Lock()
		current := s.grant
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		margin := min(30*time.Second, current.ExpiresAt.Sub(current.IssuedAt)/3)
		if err := wait(time.Until(current.ExpiresAt.Add(-margin))); err != nil {
			return err
		}
		for {
			if !time.Now().Before(current.ExpiresAt) {
				return errors.New("port-forward authorization expired")
			}
			reqCtx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(s.requestTimeout), current.ExpiresAt))
			nextSigned, err := renew(reqCtx)
			cancel()
			if err != nil {
				if errors.Is(err, ErrPortForwardAuthorizationDenied) || errors.Is(err, ErrTerminalAuthorizationDenied) {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				remaining := time.Until(current.ExpiresAt)
				if remaining <= 0 {
					return fmt.Errorf("port-forward authorization expired: %w", err)
				}
				delay := min(time.Second, max(10*time.Millisecond, remaining/4), remaining)
				if err := wait(delay); err != nil {
					return err
				}
				continue
			}
			next, err := portForwardGrant(nextSigned, time.Now())
			if err != nil {
				return err
			}
			if err := validatePortForwardRenewal(current, next, time.Now()); err != nil {
				return err
			}
			if err := s.applyRenewal(ctx, nextSigned, next); err != nil {
				if errors.Is(err, ErrPortForwardAuthorizationDenied) {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				remaining := time.Until(current.ExpiresAt)
				if remaining <= 0 {
					return fmt.Errorf("port-forward stream renewal expired: %w", err)
				}
				delay := min(time.Second, max(10*time.Millisecond, remaining/4), remaining)
				if err := wait(delay); err != nil {
					return err
				}
				continue
			}
			break
		}
	}
}

func (s *PortForwardSession) applyRenewal(ctx context.Context, nextSigned protocol.SignedGrant, next protocol.Grant) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	conns := make([]*PortForwardConn, 0, len(s.active))
	hasRenewable := false
	for c := range s.active {
		conns = append(conns, c)
		if c.Renewable() {
			hasRenewable = true
		}
	}
	s.signed = nextSigned
	s.grant = next
	s.mu.Unlock()

	if hasRenewable {
		renewCtx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(s.requestTimeout), next.ExpiresAt))
		err := s.renewStreams(renewCtx, nextSigned, "")
		cancel()
		if err != nil {
			return err
		}
		for _, c := range conns {
			if c.Renewable() {
				_ = c.ExtendDeadline(next.ExpiresAt)
			}
		}
	}
	return nil
}

// portForwardGrant checks the client-visible grant shape and canonical encoding.
func portForwardGrant(signed protocol.SignedGrant, now time.Time) (protocol.Grant, error) {
	var g protocol.Grant
	if len(signed.Payload) > 16384 || len(signed.Signature) != 86 {
		return g, errors.New("invalid port-forward grant size")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil || len(raw) > 16384 {
		return g, errors.New("invalid port-forward grant payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || len(sig) != 64 {
		return g, errors.New("invalid port-forward grant signature")
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return g, errors.New("noncanonical port-forward grant payload")
	}
	if g.Action != "port-forward" || g.LinkID != "" || g.ServiceID != "" || g.TargetPort < 1 || g.TargetPort > 65535 || protocol.IsReservedGuestPort(g.TargetPort) || g.SourceSandboxID != "" || g.SourceNodeID != "" || g.SourceGeneration != 0 || g.SourceLeaseEpoch != 0 || g.ProbeNonce != "" || !protocol.ValidID(g.ID) || g.Actor == "" || g.Project == "" || !ValidPeerKey(g.SourcePeerKey) || !protocol.ValidID(g.TargetNodeID) || !protocol.ValidID(g.TargetSandboxID) || g.TargetGeneration < 1 || g.TargetLeaseEpoch < 0 || g.PolicyRevision < 0 || g.IssuedAt.IsZero() || g.IssuedAt.After(now) || !g.ExpiresAt.After(now) || g.ExpiresAt.Sub(g.IssuedAt) > authz.MaxGrantTTL {
		return g, errors.New("invalid or expired port-forward grant")
	}
	return g, nil
}

func validatePortForwardRenewal(old, next protocol.Grant, now time.Time) error {
	if !now.Before(old.ExpiresAt) || !next.IssuedAt.After(old.IssuedAt) || !next.ExpiresAt.After(old.ExpiresAt) || next.PolicyRevision < old.PolicyRevision {
		return errors.New("port-forward renewal is expired or not monotonic")
	}
	old.IssuedAt, old.ExpiresAt, old.PolicyRevision = next.IssuedAt, next.ExpiresAt, next.PolicyRevision
	if old != next || next.Action != "port-forward" || next.ServiceID != "" || next.LinkID != "" || next.TargetPort < 1 || next.TargetPort > 65535 || protocol.IsReservedGuestPort(next.TargetPort) {
		return errors.New("port-forward renewal changed authorization scope")
	}
	return nil
}
