package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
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

// ErrPortForwardTemporaryUnavailable marks a transient node-side unavailability
// (such as an in-progress internal bridge rebuild) that should not permanently
// terminate OOB renewal retries within the grant's existing validity window.
var ErrPortForwardTemporaryUnavailable = errors.New("port-forward temporarily unavailable")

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
	// Initial deadline was already set before publishing c in s.portStreams;
	// never overwrite it here so a concurrent OOB renewal is preserved.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		s.mu.Lock()
		initExp := initial.ExpiresAt
		if cur, ok := s.active[c]; ok && cur.ExpiresAt.After(initExp) {
			initExp = cur.ExpiresAt
		}
		s.mu.Unlock()
		timer := time.NewTimer(time.Until(initExp))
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
					if errors.Is(err, ErrPortForwardTemporaryUnavailable) {
						continue
					}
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
	if next.Action != "port-forward" {
		return ErrPortForwardAuthorizationDenied
	}
	return s.renewStreams(ctx, peer, next, targetStreamID)
}
func (s *Server) renewStreams(ctx context.Context, peer string, next protocol.Grant, targetStreamID string) error {
	if next.Action == protocol.ActionSSHTunnel && (!protocol.ValidID(targetStreamID) || !next.ValidSSHScope()) {
		return ErrPortForwardAuthorizationDenied
	}
	if next.ServiceID != "" || next.LinkID != "" {
		return ErrPortForwardAuthorizationDenied
	}
	if _, _, err := s.validate(ctx, next, peer); err != nil {
		if errors.Is(err, ErrPortForwardTemporaryUnavailable) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrPortForwardAuthorizationDenied, err)
	}
	var failedConns []net.Conn
	var failedCancels []context.CancelFunc
	var retErr error
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := time.Now()
		if ctx.Err() != nil || s.closed || s.revoked[next.ID] || s.revoked[next.LinkID] || !now.Before(next.ExpiresAt) {
			retErr = ErrPortForwardAuthorizationDenied
			return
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
				retErr = errors.New("port-forward stream not found")
			}
			return
		}
		var toRenew []*portForwardStream
		alreadyConfirmed := 0
		for _, pf := range matches {
			cur := s.active[pf.conn]
			if !now.Before(cur.ExpiresAt) {
				if targetStreamID != "" {
					retErr = fmt.Errorf("%w: port-forward stream expired", ErrPortForwardAuthorizationDenied)
					return
				}
				// Skip already-expired streams during batch renewal so a dying
				// sibling stream never vetoes healthy active streams.
				continue
			}
			if !sameRenewableScope(cur, next) {
				retErr = ErrPortForwardAuthorizationDenied
				return
			}
			if cur == next {
				// Idempotent confirmation: this verified grant version is already
				// active on this stream (e.g. lost ACK retry or concurrent Dial).
				alreadyConfirmed++
				continue
			}
			if err := validateRenewal(cur, next, now); err != nil {
				retErr = fmt.Errorf("%w: %v", ErrPortForwardAuthorizationDenied, err)
				return
			}
			toRenew = append(toRenew, pf)
		}
		if len(toRenew) == 0 {
			if alreadyConfirmed > 0 || targetStreamID == "" {
				return
			}
			retErr = fmt.Errorf("%w: no renewable stream matched", ErrPortForwardAuthorizationDenied)
			return
		}
		applied := 0
		var lastErr error
		for _, pf := range toRenew {
			if err := s.extendStream(pf.conn, next); err != nil {
				lastErr = err
				failedConns = append(failedConns, pf.conn)
				if pf.cancel != nil {
					failedCancels = append(failedCancels, pf.cancel)
				}
				continue
			}
			s.active[pf.conn] = next
			applied++
			select {
			case pf.changed <- struct{}{}:
			default:
			}
		}
		if applied == 0 && alreadyConfirmed == 0 {
			if lastErr != nil {
				retErr = lastErr
				return
			}
			retErr = errors.New("failed to extend stream deadlines")
		}
	}()
	for _, cancel := range failedCancels {
		cancel()
	}
	for _, conn := range failedConns {
		_ = conn.Close()
	}
	return retErr
}

func samePortForwardScope(a, b protocol.Grant) bool {
	a.IssuedAt, a.ExpiresAt, a.PolicyRevision = b.IssuedAt, b.ExpiresAt, b.PolicyRevision
	return a == b && !b.HasSSHScope() && b.Action == "port-forward" && b.ServiceID == "" && b.LinkID == "" &&
		b.TargetPort >= 1 && b.TargetPort <= 65535 && !protocol.IsReservedGuestPort(b.TargetPort)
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
	var err error
	p.once.Do(func() {
		err = p.Conn.Close()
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
	return c.openRenewable(ctx, signed, g)
}
func (c *Client) openRenewable(ctx context.Context, signed protocol.SignedGrant, g protocol.Grant) (*PortForwardConn, error) {
	streamID := protocol.NewID("pf")
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: signed, StreamID: streamID})
	if err != nil {
		return nil, err
	}
	var r response
	if err := readFrame(conn, &r); err != nil {
		conn.Close()
		if g.Action == protocol.ActionSSHTunnel {
			return nil, c.sshDisconnect(ctx, signed, streamID, err)
		}
		return nil, err
	}
	if !r.OK {
		conn.Close()
		if g.Action == protocol.ActionSSHTunnel && r.SSHStatus != "" {
			return nil, sshDiagnostic(r.SSHStatus, ErrSSHDenied)
		}
		if g.Action == protocol.ActionSSHTunnel && r.Denied {
			return nil, ErrSSHDenied
		}
		return nil, errors.New(g.Action + " connection denied: " + r.Error)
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
	return c.renewStream(ctx, signed, streamID)
}
func (c *Client) renewStream(ctx context.Context, signed protocol.SignedGrant, streamID string) error {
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
		if r.Denied {
			return fmt.Errorf("%w: %s", ErrPortForwardAuthorizationDenied, r.Error)
		}
		return errors.New("port-forward renewal failed: " + r.Error)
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
	closeCh        chan struct{}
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
		closeCh:        make(chan struct{}),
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

	// If a grant renewal advanced while openStream was in flight, confirm or
	// apply the latest grant to this stream before returning it. Server-side
	// confirmation is idempotent if a batch renewal already reached this stream.
	if latestGrant.ExpiresAt.After(used.ExpiresAt) && conn.Renewable() {
		confirmCtx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(s.requestTimeout), used.ExpiresAt))
		err := s.renewStreams(confirmCtx, latestSigned, conn.StreamID())
		cancel()
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("port-forward stream sync after concurrent renewal: %w", err)
		}
		if err := conn.ExtendDeadline(latestGrant.ExpiresAt); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// Close closes the session, wakes Maintain immediately, and closes all active streams.
func (s *PortForwardSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.closeCh != nil {
		close(s.closeCh)
	}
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
// grant out-of-band to all active streams on the node. Issuance and OOB
// propagation are separated so transient OOB failures retry the same pending
// signed grant without repeatedly writing to the control plane.
func (s *PortForwardSession) Maintain(ctx context.Context, renew func(context.Context) (protocol.SignedGrant, error)) error {
	defer s.Close()
	if renew == nil {
		return errors.New("port-forward renewal callback required")
	}
	mctx, mcancel := context.WithCancel(ctx)
	defer mcancel()
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-s.closeCh:
			mcancel()
		case <-doneWatch:
		}
	}()
	wait := func(delay time.Duration) error {
		if delay <= 0 {
			return mctx.Err()
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-mctx.Done():
			return mctx.Err()
		case <-s.closeCh:
			return net.ErrClosed
		case <-timer.C:
			return nil
		}
	}
	s.mu.Lock()
	current := s.grant
	s.mu.Unlock()

	for {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		margin := min(30*time.Second, current.ExpiresAt.Sub(current.IssuedAt)/3)
		if err := wait(time.Until(current.ExpiresAt.Add(-margin))); err != nil {
			return err
		}
		var pendingSigned *protocol.SignedGrant
		var pendingGrant protocol.Grant
		backoff := 50 * time.Millisecond
		for {
			if !time.Now().Before(current.ExpiresAt) {
				return errors.New("port-forward authorization expired")
			}
			// Phase 1: Issue a new grant from control plane at most once per cycle.
			if pendingSigned == nil {
				reqCtx, cancel := context.WithDeadline(mctx, minTime(time.Now().Add(s.requestTimeout), current.ExpiresAt))
				nextSigned, err := renew(reqCtx)
				cancel()
				if err != nil {
					if errors.Is(err, ErrPortForwardAuthorizationDenied) || errors.Is(err, ErrTerminalAuthorizationDenied) {
						return err
					}
					if mctx.Err() != nil {
						return mctx.Err()
					}
					remaining := time.Until(current.ExpiresAt)
					if remaining <= 0 {
						return fmt.Errorf("port-forward authorization expired: %w", err)
					}
					delay := jitteredBackoff(backoff, remaining)
					backoff = min(time.Second, backoff*2)
					if err := wait(delay); err != nil {
						return err
					}
					continue
				}
				next, err := parseRenewableGrant(nextSigned, time.Now(), current.Action)
				if err != nil {
					return err
				}
				if err := validateRenewal(current, next, time.Now()); err != nil {
					return err
				}
				pendingSigned = &nextSigned
				pendingGrant = next
				// Publish newly issued grant for subsequent Dial calls immediately.
				s.mu.Lock()
				if s.closed {
					s.mu.Unlock()
					return net.ErrClosed
				}
				s.signed = nextSigned
				s.grant = next
				s.mu.Unlock()
				backoff = 50 * time.Millisecond
			}

			// Phase 2: Propagate the SAME pendingSigned grant OOB to active streams,
			// bounded strictly by old current.ExpiresAt so lost ACKs retry idempotently
			// without re-calling the control plane.
			err := s.propagateRenewal(mctx, *pendingSigned, pendingGrant, current.ExpiresAt)
			if err == nil {
				current = pendingGrant
				break
			}
			if errors.Is(err, ErrPortForwardAuthorizationDenied) || errors.Is(err, ErrTerminalAuthorizationDenied) {
				return err
			}
			if mctx.Err() != nil {
				return mctx.Err()
			}
			remaining := time.Until(current.ExpiresAt)
			if remaining <= 0 {
				return fmt.Errorf("port-forward stream renewal expired: %w", err)
			}
			delay := jitteredBackoff(backoff, remaining)
			backoff = min(time.Second, backoff*2)
			if err := wait(delay); err != nil {
				return err
			}
		}
	}
}

func (s *PortForwardSession) propagateRenewal(ctx context.Context, nextSigned protocol.SignedGrant, next protocol.Grant, oldExpiresAt time.Time) error {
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
	s.mu.Unlock()

	if !hasRenewable {
		return nil
	}
	id := ""
	if next.Action == protocol.ActionSSHTunnel {
		if len(conns) != 1 {
			return ErrPortForwardAuthorizationDenied
		}
		id = conns[0].StreamID()
	}
	renewCtx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(s.requestTimeout), oldExpiresAt))
	err := s.renewStreams(renewCtx, nextSigned, id)
	cancel()
	if err != nil {
		return err
	}
	for _, c := range conns {
		if c.Renewable() {
			if err := c.ExtendDeadline(next.ExpiresAt); err != nil && !errors.Is(err, net.ErrClosed) {
				_ = c.Close()
			}
		}
	}
	return nil
}

func jitteredBackoff(base, remaining time.Duration) time.Duration {
	if remaining <= 0 {
		return 0
	}
	d := min(base, time.Second, max(10*time.Millisecond, remaining/4))
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		// Apply +/-25% uniform jitter.
		frac := float64(binary.LittleEndian.Uint64(b[:])%500) / 1000.0 // [0.0, 0.5)
		d = time.Duration(float64(d) * (0.75 + frac))
	}
	if d < 10*time.Millisecond {
		d = 10 * time.Millisecond
	}
	if d > remaining {
		d = remaining
	}
	return d
}

// portForwardGrant checks the client-visible grant shape and canonical encoding.
func portForwardGrant(signed protocol.SignedGrant, now time.Time) (protocol.Grant, error) {
	return parseRenewableGrant(signed, now, "port-forward")
}
func parseRenewableGrant(signed protocol.SignedGrant, now time.Time, action string) (protocol.Grant, error) {
	var g protocol.Grant
	if len(signed.Payload) > 16384 || len(signed.Signature) != 86 {
		return g, errors.New("invalid renewable grant size")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil || len(raw) > 16384 {
		return g, errors.New("invalid renewable grant payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || len(sig) != 64 {
		return g, errors.New("invalid renewable grant signature")
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, errors.New("invalid renewable grant payload")
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return g, errors.New("noncanonical renewable grant payload")
	}
	pf := action == "port-forward" && !g.HasSSHScope() && g.TargetPort >= 1 && g.TargetPort <= 65535 && !protocol.IsReservedGuestPort(g.TargetPort)
	if g.Action != action || (!pf && !g.ValidSSHScope()) || g.LinkID != "" || g.ServiceID != "" || g.SourceSandboxID != "" || g.SourceNodeID != "" || g.SourceGeneration != 0 || g.SourceLeaseEpoch != 0 || g.ProbeNonce != "" || !protocol.ValidID(g.ID) || g.Actor == "" || g.Project == "" || !ValidPeerKey(g.SourcePeerKey) || !protocol.ValidID(g.TargetNodeID) || !protocol.ValidID(g.TargetSandboxID) || g.TargetGeneration < 1 || g.TargetLeaseEpoch < 0 || g.PolicyRevision < 0 {
		return g, errors.New("invalid renewable grant scope")
	}
	return g, authz.ValidateGrantTime(g, now)
}

func validatePortForwardRenewal(old, next protocol.Grant, now time.Time) error {
	if old.Action != "port-forward" {
		return ErrPortForwardAuthorizationDenied
	}
	return validateRenewal(old, next, now)
}
func validateRenewal(old, next protocol.Grant, now time.Time) error {
	if !now.Before(old.ExpiresAt) || !next.IssuedAt.After(old.IssuedAt) || !next.ExpiresAt.After(old.ExpiresAt) || next.PolicyRevision < old.PolicyRevision {
		return errors.New("port-forward renewal is expired or not monotonic")
	}
	if !sameRenewableScope(old, next) {
		return errors.New("port-forward renewal changed authorization scope")
	}
	return nil
}
