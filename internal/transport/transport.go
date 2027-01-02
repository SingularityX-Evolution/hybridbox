// Package transport carries authorized sandbox operations over tailcat.
package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const port = 7443
const maxFrame = 16 << 20

func ValidPeerKey(value string) bool {
	var k key.NodePublic
	return k.UnmarshalText([]byte(value)) == nil && !k.IsZero() && k.String() == value
}

// ValidateAddress binds the node-reported relay address to its device peer key.
// Address contains a shared secret and must never be placed in ordinary logs.
func ValidateAddress(address, peer string) error {
	ci, err := tailcat.ParseAddr(tailcat.Addr(address))
	if err != nil || !ValidPeerKey(peer) || ci.ServerPublic.String() != peer || ci.ServerDiscoPublic.IsZero() || ci.PresharedKey.IsZero() {
		return errors.New("invalid node transport address or identity binding")
	}
	return nil
}

type Config struct {
	SSHConfirmPolicy SSHConfirmPolicy

	ConfirmSSH     func(context.Context, protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error)
	DialSSH        func(context.Context, protocol.Sandbox, protocol.Grant, protocol.SSHProjection) (net.Conn, error)
	NodeID         string
	KeyPath        string
	Region         *tailcfg.DERPRegion
	DERPMapURL     string
	DisableSTUN    bool
	ForceDERPOnly  bool
	GrantPublicKey ed25519.PublicKey
	// Lookup must return fresh target state and (for connect) the registered service.
	Lookup func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error)
	// Authorize rechecks policy/revocation and, for links, source identity/generation.
	// It is called at admission and every second for existing streams. It must
	// not grant access when its local policy snapshot is absent or invalid.
	Authorize func(context.Context, protocol.Grant) error
	// AuthorizeEgress optionally combines fresh lookup and authorization for one signed egress grant.
	AuthorizeEgress func(context.Context, protocol.Grant) (protocol.Sandbox, error)
	// Egress owns the authenticated stream after the success frame.
	Egress   func(context.Context, protocol.Sandbox, protocol.Grant, net.Conn) error
	Exec     func(context.Context, protocol.Sandbox, protocol.ExecRequest) (protocol.ExecResult, error)
	Terminal func(context.Context, protocol.Sandbox, protocol.TerminalRequest, func() (protocol.TerminalMessage, error), func(protocol.TerminalMessage) error) (protocol.ExecResult, error)
	Dial     func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error)
}

type Server struct {
	confirming      bool
	sshCancel       context.CancelFunc
	sshStops        []sshStop
	sshStreams      map[net.Conn]*sshGuard
	cfg             Config
	tail            *nodeTransport
	tailMu          sync.RWMutex
	tailClosed      bool
	effectiveRegion *tailcfg.DERPRegion
	obs             *PathObserver
	listener        net.Listener
	mu              sync.Mutex
	accepted        map[net.Conn]struct{}
	handlers        sync.WaitGroup
	closeOnce       sync.Once
	closeErr        error
	active          map[net.Conn]protocol.Grant
	portStreams     map[net.Conn]*portForwardStream
	revoked         map[string]bool
	closed          bool
}

func validateServerTransportConfig(cfg Config) error {
	if cfg.ForceDERPOnly {
		return ErrForceDERPOnlyUnsupported
	}
	if cfg.DisableSTUN && cfg.Region == nil && cfg.DERPMapURL != "" {
		return errors.New("disable-stun requires an explicit relay region rather than a remote DERP map URL")
	}
	return nil
}

func NewServer(ctx context.Context, cfg Config) (*Server, error) {
	if !protocol.ValidID(cfg.NodeID) || len(cfg.GrantPublicKey) != ed25519.PublicKeySize || cfg.Lookup == nil || cfg.Authorize == nil {
		return nil, errors.New("transport requires node identity, signing public key and policy callbacks")
	}
	if cfg.Region == nil && cfg.DERPMapURL == "" {
		return nil, errors.New("an explicit relay region or DERP map URL is required")
	}
	if err := validateServerTransportConfig(cfg); err != nil {
		return nil, err
	}
	k, err := loadKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	effectiveRegion := CloneDERPRegion(cfg.Region, cfg.DisableSTUN)
	t, listener, effectiveRegion, err := newNodeTransport(ctx, k, effectiveRegion, cfg.DERPMapURL)
	if err != nil {
		return nil, fmt.Errorf("start encrypted transport: %w", err)
	}
	obs := NewPathObserver(RegionSTUNEnabled(effectiveRegion), RegionIDOf(effectiveRegion))
	if cfg.DisableSTUN {
		obs.SetSTUNEnabled(false)
	}
	return &Server{cfg: cfg, tail: t, effectiveRegion: effectiveRegion, obs: obs, listener: listener, active: map[net.Conn]protocol.Grant{}, portStreams: map[net.Conn]*portForwardStream{}, revoked: map[string]bool{}}, nil
}
func loadKey(path string) (*tailcat.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("transport key path required")
	}
	// Reads and creates go through internal/client's platform privacy rules:
	// owner-only POSIX mode on Unix; on Windows a same-handle owner/DACL proof
	// for reads and a protected owner-only DACL applied at creation.
	raw, err := client.ReadPrivateFile(path, maxTransportKeyBytes)
	if err == nil {
		var k tailcat.PrivateKey
		if err = json.Unmarshal(raw, &k); err != nil || k.Private.IsZero() || k.Public.PresharedKey.IsZero() {
			return nil, errors.New("invalid transport key")
		}
		return &k, nil
	}
	if errors.Is(err, client.ErrNotPrivateFile) || errors.Is(err, client.ErrPrivateFileTooLarge) {
		return nil, errors.New("transport key must be a private regular file")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := client.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	k := tailcat.NewPrivateKey()
	raw, err = json.Marshal(k)
	if err != nil {
		return nil, err
	}
	return k, client.CreatePrivateFile(path, raw)
}

// maxTransportKeyBytes bounds the JSON transport key file.
const maxTransportKeyBytes = 64 << 10

func (s *Server) Address() string { return s.tail.address }
func (s *Server) PeerKey() string { return s.tail.self.Key().String() }
func (s *Server) PathObserver() *PathObserver {
	return s.obs
}
func (s *Server) PathStatus() protocol.TransportPathStatus {
	if s == nil {
		return protocol.TransportPathStatus{Kind: protocol.TransportPathUnknown, ObservedAt: time.Now().UTC()}
	}
	s.tailMu.RLock()
	defer s.tailMu.RUnlock()
	if s.tailClosed || s.tail == nil {
		return s.obs.Status()
	}
	st := s.tail.Status()
	s.obs.ObserveIPNStatus(st)
	return s.obs.home(s.tail.observedHome(st))
}

// Client borrows the listener's encrypted transport. It must never start a
// second tailcat backend for the same node key, even for a different sandbox.
func (s *Server) Client(address string) *Client {
	return s.ClientForLease(address, 0)
}

// ClientForLease scopes outbound peer reuse to the verified target lease.
// Zero denotes a legacy peer without a managed lease.
func (s *Server) ClientForLease(address string, epoch int64) *Client {
	c := clientWithKey(address, key.NodePrivate{}, s.cfg.DERPMapURL)
	life, cancel := context.WithCancel(s.tail.life)
	c.shared = &nodeDialer{n: s.tail, life: life, cancel: cancel, epoch: epoch}
	if s.cfg.ForceDERPOnly {
		c.SetForceDERP(true)
	} else if s.cfg.DisableSTUN {
		c.SetDisableSTUN(true)
	}
	return c
}

func (s *Server) Run(ctx context.Context) error {
	done := make(chan struct{})
	if diag.Enabled() {
		go func() {
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-done:
					return
				case <-tick.C:
					recordPath(ctx, s.PathStatus())
				}
			}
		}()
	}
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()
	for {
		c, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closed || ctx.Err() != nil {
			s.mu.Unlock()
			c.Close()
			return nil
		}
		if s.accepted == nil {
			s.accepted = make(map[net.Conn]struct{})
		}
		s.accepted[c] = struct{}{}
		s.handlers.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.handlers.Done()
			s.handle(ctx, c)
			s.mu.Lock()
			delete(s.accepted, c)
			s.mu.Unlock()
		}()
	}
}

// WaitHandlers is called after cancellation and Close, before reusing a node identity.
func (s *Server) WaitHandlers() { s.handlers.Wait() }

func (s *Server) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.closeTransport() })
	return s.closeErr
}
func (s *Server) closeTransport() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]net.Conn, 0, len(s.active))
	// Include sockets still reading a header or waiting for policy.
	for c := range s.accepted {
		if _, ok := s.active[c]; !ok {
			conns = append(conns, c)
		}
	}
	var cancels []context.CancelFunc
	for c := range s.active {
		conns = append(conns, c)
		if pf, ok := s.portStreams[c]; ok && pf.cancel != nil {
			cancels = append(cancels, pf.cancel)
		}
	}
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	_ = s.listener.Close()
	s.tailMu.Lock()
	s.tailClosed = true
	var err error
	if s.tail != nil {
		err = s.tail.Close()
	}
	s.tailMu.Unlock()
	return err
}
func (s *Server) Revoke(id string) {
	s.mu.Lock()
	s.revoked[id] = true
	var conns []net.Conn
	var cancels []context.CancelFunc
	for c, g := range s.active {
		if g.ID == id || g.LinkID == id {
			if h := s.sshStreams[c]; h != nil {
				h.stop(sshDenied)
			}
			conns = append(conns, c)
			if pf, ok := s.portStreams[c]; ok && pf.cancel != nil {
				cancels = append(cancels, pf.cancel)
			}
		}
	}
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

// CloseActiveStreams terminates all currently active streams without closing
// the transport listener (used when the node's own lease or identity is revoked).
func (s *Server) CloseActiveStreams() { s.closeStreams("") }

// CloseSandboxStreams also covers a stream whose original grant has expired.
func (s *Server) CloseSandboxStreams(id string) {
	if id != "" {
		s.closeStreams(id)
	}
}
func (s *Server) closeStreams(id string) {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.active))
	var cancels []context.CancelFunc
	for c, g := range s.active {
		if id != "" && g.SourceSandboxID != id && g.TargetSandboxID != id {
			continue
		}
		if h := s.sshStreams[c]; h != nil {
			h.stop(sshDenied)
		}
		conns = append(conns, c)
		if pf, ok := s.portStreams[c]; ok && pf.cancel != nil {
			cancels = append(cancels, pf.cancel)
		}
	}
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}
func (s *Server) Active() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.active) }

func (s *Server) validate(ctx context.Context, g protocol.Grant, peer string) (protocol.Sandbox, protocol.Service, error) {
	var zero protocol.Sandbox
	var svc protocol.Service
	if peer == "" || g.SourcePeerKey != peer || g.TargetNodeID != s.cfg.NodeID {
		return zero, svc, errors.New("transport identity mismatch")
	}
	s.mu.Lock()
	revoked := s.revoked[g.ID] || s.revoked[g.LinkID] || s.closed
	s.mu.Unlock()
	if revoked {
		return zero, svc, errors.New("connection revoked")
	}
	if !time.Now().Before(g.ExpiresAt) {
		return zero, svc, errors.New("connection expired")
	}
	if g.Action == "node-probe" {
		if !protocol.ValidID(g.ProbeNonce) || g.TargetLeaseEpoch < 1 || g.TargetSandboxID != "" || g.ServiceID != "" || g.LinkID != "" {
			return zero, svc, errors.New("invalid node probe")
		}
		return zero, svc, s.cfg.Authorize(ctx, g)
	}
	var sb protocol.Sandbox
	var err error
	combined := g.Action == "egress" && s.cfg.AuthorizeEgress != nil
	if combined {
		sb, err = s.cfg.AuthorizeEgress(ctx, g)
	} else {
		sb, svc, err = s.cfg.Lookup(ctx, g.TargetSandboxID, g.ServiceID)
	}
	var initial *PendingSnapshot
	if g.Action == "exec" && errors.As(err, &initial) && initial.Epoch > 0 && initial.Epoch == g.TargetLeaseEpoch && initial.Project == g.Project {
		return zero, svc, ErrReconcilePending
	}
	pending := g.Action == "exec" && errors.Is(err, ErrReconcilePending)
	if err != nil && !pending {
		return zero, svc, err
	}
	target := sb.NodeID == g.TargetNodeID
	ready := sb.Observed == "running" && sb.Readiness == "ready"
	if g.Action == "egress" {
		if s.cfg.Egress == nil {
			return zero, svc, errors.New("egress unavailable")
		}
		// Establishing this tunnel may itself be a readiness prerequisite.
		ready = true
		policy := sb.NetworkPolicy
		if policy != nil && policy.EgressMode.Tunnel() {
			if g.TargetNodeID == policy.EgressNodeID {
				target = g.SourceNodeID == "" || g.SourceNodeID == sb.NodeID
			} else if g.SourceNodeID != "" {
				target = target && g.SourceNodeID == policy.EgressNodeID
			}
		}
	}
	if sb.AccessRevoked || sb.ID != g.TargetSandboxID || !target || sb.Generation != g.TargetGeneration || sb.Project != g.Project || sb.Desired != "running" || !ready {
		return zero, svc, errors.New("target is not ready or generation changed")
	}
	if g.Action == "connect" && (svc.ID != g.ServiceID || svc.SandboxID != sb.ID || svc.Project != g.Project || svc.Port < 1 || svc.Port > 65535) {
		return zero, svc, errors.New("service is not registered for target")
	}
	if g.Action == protocol.ActionSSHTunnel && (!g.ValidSSHScope() || sb.BootID != g.TargetBootID || s.cfg.ConfirmSSH == nil || s.cfg.DialSSH == nil) {
		return zero, svc, errors.New("SSH unavailable")
	}
	if g.Action == "port-forward" {
		if g.ServiceID != "" || g.LinkID != "" || g.TargetPort < 1 || g.TargetPort > 65535 || protocol.IsBlockedGuestPort(g.TargetPort, sb.NetworkPolicy) {
			return zero, svc, errors.New("port-forward target port is not allowed")
		}
		svc = protocol.Service{SandboxID: sb.ID, Project: sb.Project, Port: g.TargetPort}
	}
	if !combined {
		err = s.cfg.Authorize(ctx, g)
	}
	if err != nil {
		return zero, svc, err
	}
	if pending {
		return zero, svc, ErrReconcilePending
	}
	return sb, svc, nil
}
func (s *Server) handle(parent context.Context, c net.Conn) {
	peer := s.tail.acceptPeer(c.RemoteAddr())
	if peer == nil {
		_ = c.Close()
		return
	}
	defer s.tail.endStream(peer)
	s.handleWithPeer(parent, c, peer.node.Key().String())
}

func (s *Server) handleWithPeer(parent context.Context, c net.Conn, peer string) {
	parent = diag.Flow(parent)
	defer c.Close()
	const headerTimeout = 15 * time.Second
	if err := c.SetDeadline(time.Now().Add(headerTimeout)); err != nil {
		return
	}
	var h protocol.ConnectHeader
	if err := readFrame(c, &h); err != nil {
		diag.Record(parent, "wire_read", time.Time{}, err, 0)
		return
	}
	g, err := authz.Verify(s.cfg.GrantPublicKey, h.Grant, time.Now())
	if err != nil {
		diag.Record(parent, "validation", time.Time{}, err, 0)
		_ = writeFrame(c, response{Error: "authorization denied", Denied: true})
		return
	}
	if g.Action == protocol.ActionSSHTunnel && h.StreamID == sshStatusRequest && h.Renew != nil {
		_ = writeFrame(c, s.sshStatus(g, peer, h))
		return
	}
	start := time.Now()
	if g.Action == "egress" {
		diag.Link(parent, g.ID)
	}
	var sb protocol.Sandbox
	var svc protocol.Service
	if g.Action == "exec" && h.Exec != nil && validOperationPayload(g.Action, h) {
		// The header may have consumed nearly all of its deadline. Keep the
		// disconnect reader alive through admission and execution, but give
		// rejection writes a fresh, short budget capped by the signed expiry.
		if err := c.SetReadDeadline(g.ExpiresAt); err != nil {
			return
		}
		if err := c.SetWriteDeadline(minTime(g.ExpiresAt, start.Add(headerTimeout))); err != nil {
			return
		}
		// EOF while awaiting readiness must cancel the pending request too.
		var stop context.CancelFunc
		parent, stop = context.WithDeadline(parent, g.ExpiresAt)
		defer stop()
		go func() { var extra [1]byte; _, _ = c.Read(extra[:]); stop() }()
		sb, svc, err = s.validateExec(parent, g, peer)
		if parent.Err() != nil {
			return
		}
		if errors.Is(err, ErrExecNotReady) {
			_ = writeFrame(c, response{Error: "transient_not_ready", Dispatched: new(bool)})
			return
		}
	} else {
		sb, svc, err = s.validate(parent, g, peer)
	}
	diag.Record(parent, "validation", start, err, 0)
	if err != nil {
		denied := !errors.Is(err, ErrPortForwardTemporaryUnavailable)
		_ = writeFrame(c, response{Error: "authorization denied", Denied: denied})
		return
	}
	if !validOperationPayload(g.Action, h) {
		_ = writeFrame(c, response{Error: "operation payload mismatch", Denied: true})
		return
	}
	renewable := g.Action == "port-forward" || g.Action == protocol.ActionSSHTunnel
	if renewable && h.Renew != nil {
		if err := s.renewStreams(parent, peer, g, h.Renew.StreamID); err != nil {
			denied := errors.Is(err, ErrPortForwardAuthorizationDenied)
			_ = writeFrame(c, response{Error: "renewal denied", Denied: denied})
			return
		}
		_ = writeFrame(c, response{OK: true, StreamRenewal: true})
		return
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if h.Terminal != nil || renewable {
		ctx, cancel = context.WithCancel(parent)
	} else {
		ctx, cancel = context.WithDeadline(parent, g.ExpiresAt)
	}
	defer cancel()
	// Set the initial port-forward deadline BEFORE publishing into s.portStreams
	// so a concurrent OOB renewal can never be overwritten by an older deadline.
	if renewable {
		if err := c.SetDeadline(g.ExpiresAt); err != nil {
			return
		}
	}
	s.mu.Lock()
	if s.closed || s.revoked[g.ID] || s.revoked[g.LinkID] {
		denied := !s.closed && g.Action == protocol.ActionSSHTunnel
		s.mu.Unlock()
		if denied && ctx.Err() == nil {
			_ = writeFrame(c, response{Error: "authorization denied", Denied: true})
		}
		return
	}
	if s.active == nil {
		s.active = map[net.Conn]protocol.Grant{}
	}
	s.active[c] = g
	var pfStream *portForwardStream
	if renewable {
		if s.portStreams == nil {
			s.portStreams = map[net.Conn]*portForwardStream{}
		}
		pfStream = &portForwardStream{
			id:      h.StreamID,
			peer:    peer,
			conn:    c,
			cancel:  cancel,
			changed: make(chan struct{}, 1),
		}
		s.portStreams[c] = pfStream
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.removeSSHLocked(c)
		delete(s.active, c)
		delete(s.portStreams, c)
		s.mu.Unlock()
	}()
	if g.Action == protocol.ActionSSHTunnel {
		s.serveSSH(ctx, c, sb, g, pfStream)
		return
	}
	if h.Terminal != nil {
		s.serveAuthorizedTerminal(ctx, c, sb, *h.Terminal, g, peer, 5*time.Minute)
		return
	}
	if g.Action == "port-forward" {
		s.servePortForwardStream(ctx, cancel, c, sb, svc, g, peer, pfStream)
		return
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = c.Close()
				return
			case <-ticker.C:
				if _, _, err := s.validate(ctx, g, peer); err != nil {
					cancel()
					_ = c.Close()
					return
				}
			}
		}
	}()
	_ = c.SetDeadline(g.ExpiresAt)
	if g.Action == "node-probe" {
		path := s.probePath(g.SourcePeerKey)
		recordPath(ctx, path)
		_ = writeFrame(c, NodeProbeResult{Nonce: g.ProbeNonce, Version: protocol.Version, Path: &path})
		return
	}
	if g.Action == "exec" {
		if s.cfg.Exec == nil {
			_ = writeFrame(c, response{Error: "exec unavailable"})
			return
		}
		if ctx.Err() != nil || !time.Now().Before(g.ExpiresAt) {
			return
		}
		diag.Mark(ctx, "dispatch")
		result, err := s.cfg.Exec(ctx, sb, *h.Exec)
		if err != nil {
			result.State = "unknown"
			result.ExitCode = -1
			result.Error = "guest execution result unavailable"
		}
		err = writeFrame(c, response{Result: &result})
		diag.Record(ctx, "result_write", time.Time{}, err, 0)
		return
	}
	if g.Action == "egress" {
		if ctx.Err() != nil || !time.Now().Before(g.ExpiresAt) {
			return
		}
		if err := writeFrame(c, response{OK: true}); err == nil {
			_ = s.cfg.Egress(ctx, sb, g, c)
		}
		return
	}
	if s.cfg.Dial == nil {
		_ = writeFrame(c, response{Error: "service unavailable"})
		return
	}
	upstream, err := s.cfg.Dial(ctx, sb, svc)
	if err != nil {
		_ = writeFrame(c, response{Error: "service unavailable"})
		return
	}
	defer upstream.Close()
	if err = writeFrame(c, response{OK: true}); err != nil {
		return
	}
	bridge(ctx, c, upstream)
}

type response struct {
	Dispatched      *bool                `json:"dispatched,omitempty"`
	SSHStatus       string               `json:"ssh_status,omitempty"`
	OK              bool                 `json:"ok,omitempty"`
	TerminalRenewal bool                 `json:"terminal_renewal,omitempty"`
	StreamRenewal   bool                 `json:"stream_renewal,omitempty"`
	Denied          bool                 `json:"denied,omitempty"`
	Error           string               `json:"error,omitempty"`
	Result          *protocol.ExecResult `json:"result,omitempty"`
}

func writeFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > maxFrame {
		return errors.New("transport message too large")
	}
	if err = binary.Write(w, binary.BigEndian, uint32(len(raw))); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}
func readFrame(r io.Reader, v any) error {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return &frameError{"result_len", "", err}
	}
	if n == 0 || n > maxFrame {
		return &frameError{"result_len", "invalid_size", errors.New("invalid transport frame size")}
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return &frameError{"result_body", "", err}
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return &frameError{"result_decode", "invalid_json", err}
	}
	return nil
}
func bridge(ctx context.Context, a, b net.Conn) {
	bctx, bcancel := context.WithCancel(ctx)
	defer bcancel()
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		} else {
			// Hard I/O error (not clean EOF): cancel both directions so a silent
			// reverse peer cannot stall cleanup indefinitely.
			bcancel()
			_ = a.Close()
			_ = b.Close()
		}
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	for i := 0; i < 2; i++ {
		select {
		case <-bctx.Done():
			_ = a.Close()
			_ = b.Close()
			for j := i; j < 2; j++ {
				<-done
			}
			return
		case <-done:
		}
	}
	_ = a.Close()
	_ = b.Close()
}

type Client struct {
	shared      *nodeDialer
	tail        *tailcat.Client
	proxy       *relayProxy
	mu          sync.Mutex
	preparing   chan struct{}
	prepared    bool
	closed      bool
	closeCh     chan struct{}
	closeOnce   sync.Once
	closeErr    error
	dials       sync.WaitGroup
	obs         *PathObserver
	disableSTUN bool
	forceDERP   bool
}

// NewClient creates a fresh client identity before authorization is requested.
func NewClient(address string) *Client { return clientWithKey(address, key.NewNode(), "") }
func clientWithKey(address string, k key.NodePrivate, derpMap string) *Client {
	stunEnabled, regionID, _ := addressRegionMeta(address)
	return &Client{
		tail:    &tailcat.Client{Server: tailcat.Addr(address), Key: k, DERPMapURL: derpMap, Logf: func(string, ...any) {}},
		obs:     NewPathObserver(stunEnabled, regionID),
		closeCh: make(chan struct{}),
	}
}
func (c *Client) PeerKey() string {
	if c.shared != nil {
		return c.shared.n.self.Key().String()
	}
	return c.tail.PublicKey().String()
}
func (c *Client) SetAddress(address string) { // only before first use
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.prepared || c.preparing != nil {
		return
	}
	effective := address
	if (c.disableSTUN || c.forceDERP) && address != "" {
		if stripped, err := StripAddressSTUN(address); err == nil {
			effective = stripped
		}
	}
	c.tail.Server = tailcat.Addr(effective)
	stunEnabled, regionID, _ := addressRegionMeta(effective)
	if c.obs == nil {
		c.obs = NewPathObserver(stunEnabled, regionID)
	} else {
		c.obs.SetDERPRegionID(regionID)
		c.obs.SetSTUNEnabled(stunEnabled)
	}
	if c.forceDERP {
		c.obs.SetForceDERP(true)
	}
}

// SetDisableSTUN disables STUN-assisted NAT traversal (STUNPort: -1) on the
// client's embedded relay region before first use. It does not block direct
// local-candidate UDP on the same LAN or loopback.
func (c *Client) SetDisableSTUN(disabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.prepared || c.preparing != nil {
		return
	}
	c.disableSTUN = disabled
	if disabled && c.tail.Server != "" {
		if stripped, err := StripAddressSTUN(string(c.tail.Server)); err == nil {
			c.tail.Server = tailcat.Addr(stripped)
		}
	}
	if c.obs != nil {
		c.obs.SetSTUNEnabled(!disabled)
	}
}

// SetForceDERP marks the client as requesting strict DERP-only transport. On
// tailcat@v0.7.0, per-instance blocking of local-candidate direct UDP is
// unavailable, so Connect, Exec, and ObservePath fail closed with
// ErrForceDERPOnlyUnsupported when ForceDERP is enabled.
func (c *Client) SetForceDERP(force bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forceDERP = force
	if force {
		c.disableSTUN = true
		if !c.closed && !c.prepared && c.preparing == nil && c.tail.Server != "" {
			if stripped, err := StripAddressSTUN(string(c.tail.Server)); err == nil {
				c.tail.Server = tailcat.Addr(stripped)
			}
		}
	}
	if c.obs != nil {
		c.obs.SetForceDERP(force)
	}
}

func (c *Client) PathObserver() *PathObserver {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.obs
}

func (c *Client) PathStatus() protocol.TransportPathStatus {
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	return obs.Status()
}

// ObservePath runs the unified transport configuration precheck before issuing
// a bounded disco ping to refresh live path classification and RTT.
func (c *Client) ObservePath(ctx context.Context) (protocol.TransportPathStatus, error) {
	if err := c.validateTransportConfig(); err != nil {
		return c.PathStatus(), err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultPathPingTimeout)
		defer cancel()
	}
	var res *ipnstate.PingResult
	var err error
	if c.shared != nil {
		if !c.beginShared() {
			return c.PathStatus(), net.ErrClosed
		}
		defer c.dials.Done()
		res, err = c.shared.ping(ctx, c.tail)
	} else {
		dialCtx, stop, e := c.relayContext(ctx)
		if e != nil {
			return c.PathStatus(), e
		}
		res, err = c.tail.DiscoPing(dialCtx)
		err = c.finishDial(dialCtx, stop, nil, err)
	}
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	st := obs.ObservePingResult(res, err)
	if c.shared != nil && c.shared.n.enter() {
		n := c.shared.n
		st = obs.home(n.observedHome(n.Status()))
		n.workers.Done()
	}
	recordPath(ctx, st)
	return st, err
}

// ProbeSTUNAndObserve checks STUN UDP reachability against stunAddr and records
// the sanitized outcome (e.g. stun_timeout or udp_blocked) in PathObserver.
func (c *Client) ProbeSTUNAndObserve(ctx context.Context, stunAddr string) protocol.TransportPathStatus {
	c.mu.Lock()
	obs := c.obs
	disabled := c.disableSTUN || c.forceDERP
	force := c.forceDERP
	c.mu.Unlock()
	if disabled {
		if force {
			obs.SetForceDERP(true)
		} else {
			obs.SetSTUNEnabled(false)
		}
		return obs.Status()
	}
	rtt, err := ProbeSTUN(ctx, stunAddr)
	obs.RecordSTUNProbe(rtt, err)
	return obs.Status()
}

// SetDERPMapURL selects an explicit self-hosted relay map before first use.
func (c *Client) SetDERPMapURL(url string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && !c.prepared && c.preparing == nil {
		c.tail.DERPMapURL = url
	}
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		close(c.closeCh)
		c.mu.Unlock()

		// Tailcat starts lazily, even with a cancelled context. Keep the
		// routes installed until the last starter has returned, then shut
		// down the engine exactly once, including any late startup.
		if c.shared != nil {
			c.shared.cancel()
			c.dials.Wait()
			c.closeErr = c.shared.close()
			return
		}
		c.dials.Wait()
		c.closeErr = c.tail.Close()
		c.proxy.close()
	})
	return c.closeErr
}

func (c *Client) beginShared() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.shared.life.Err() != nil {
		return false
	}
	c.prepared = true
	c.dials.Add(1)
	return true
}

func (c *Client) validateTransportConfig() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	forceDERP := c.forceDERP
	disableSTUN := c.disableSTUN
	serverAddr := string(c.tail.Server)
	derpMapURL := c.tail.DERPMapURL
	c.mu.Unlock()
	if forceDERP {
		return ErrForceDERPOnlyUnsupported
	}
	if !disableSTUN {
		return nil
	}
	if serverAddr != "" {
		_, _, embedded := addressRegionMeta(serverAddr)
		if !embedded {
			if derpMapURL != "" {
				return errors.New("disable-stun cannot be used with a remote DERP map URL without an embedded relay region")
			}
			return errors.New("disable-stun requires an embedded relay region in the transport address")
		}
	}
	return nil
}

func (c *Client) open(ctx context.Context, h protocol.ConnectHeader) (_ net.Conn, failure error) {
	stage := "dial"
	defer func() {
		if failure != nil && h.Exec != nil {
			failure = execError(ctx, stage, failure)
		}
	}()
	diag.Mark(ctx, stage)
	if err := c.validateTransportConfig(); err != nil {
		return nil, err
	}
	var conn net.Conn
	var err error
	var closed <-chan struct{}
	if c.shared != nil {
		if !c.beginShared() {
			return nil, net.ErrClosed
		}
		defer c.dials.Done()
		diag.Mark(ctx, "shared")
		closed = c.shared.life.Done()
		conn, err = c.shared.dial(ctx, c.tail)
	} else {
		dialCtx, stop, e := c.relayContext(ctx)
		if e != nil {
			return nil, e
		}
		diag.Mark(ctx, "independent")
		conn, err = c.tail.DialTCPPort(dialCtx, port)
		err = c.finishDial(dialCtx, stop, conn, err)
	}
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	}
	wrapped := &contextConn{Conn: conn, done: make(chan struct{})}
	go func() {
		select {
		case <-ctx.Done():
		case <-closed:
		case <-wrapped.done:
			return
		}
		_ = wrapped.Close()
	}()
	if ctx.Err() != nil {
		wrapped.Close()
		return nil, ctx.Err()
	}
	stage = "header_write"
	diag.Mark(ctx, stage)
	if err = writeFrame(conn, h); err != nil {
		wrapped.Close()
		return nil, err
	}
	return wrapped, nil
}

type contextConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *contextConn) Close() error {
	var err error
	c.once.Do(func() { close(c.done); err = c.Conn.Close() })
	return err
}
func (c *contextConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}
func (c *Client) Exec(ctx context.Context, g protocol.SignedGrant, req protocol.ExecRequest) (protocol.ExecResult, error) {
	ctx = diag.Begin(ctx)
	unknown := protocol.ExecResult{State: "unknown", ExitCode: -1}
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: g, Exec: &req})
	if err != nil {
		return unknown, err
	}
	defer conn.Close()
	var r response
	if err = readFrame(conn, &r); err != nil {
		return unknown, execError(ctx, "result_len", fmt.Errorf("execution result: %w", err))
	}
	if r.Dispatched != nil && !*r.Dispatched && r.Error == "transient_not_ready" && !r.OK && !r.Denied && r.Result == nil && !r.TerminalRenewal && !r.StreamRenewal && r.SSHStatus == "" {
		diag.Record(ctx, "rejected_pre_dispatch", time.Time{}, ErrExecNotReady, 0)
		return protocol.ExecResult{State: "not_dispatched", ExitCode: -1}, ErrExecNotReady
	}
	if r.Denied {
		return unknown, execError(ctx, "rejected_pre_dispatch", errors.New("denied"))
	}
	if r.Error != "" || r.Result == nil {
		return unknown, execError(ctx, "missing_result", errors.New("missing execution result"))
	}
	if r.Result.State != "completed" && r.Result.State != "failed" && r.Result.State != "timed_out" {
		return unknown, execError(ctx, "guest_unknown", errors.New("guest result unknown"))
	}
	return *r.Result, nil
}
func (c *Client) Connect(ctx context.Context, g protocol.SignedGrant) (net.Conn, error) {
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: g})
	if err != nil {
		return nil, err
	}
	var r response
	start := time.Now()
	diag.Mark(ctx, "wait_ok")
	if err = readFrame(conn, &r); err != nil {
		diag.Record(ctx, "wait_ok", start, err, 0)
		conn.Close()
		return nil, err
	}
	if !r.OK {
		conn.Close()
		return nil, errors.New("service connection denied: " + r.Error)
	}
	diag.Record(ctx, "ok", start, nil, 0)
	return conn, nil
}

// Forward serves a local listener using independently authorized connections.
// The caller owns the listener address and must bind user-facing ports to loopback.
func Forward(ctx context.Context, ln net.Listener, dial func(context.Context) (net.Conn, error)) error {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var wg sync.WaitGroup
	defer func() {
		cancel()
		close(done)
		wg.Wait()
	}()
	go func() {
		select {
		case <-runCtx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()
	for {
		a, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer a.Close()
			b, err := dial(runCtx)
			if err != nil {
				return
			}
			defer b.Close()
			bridge(runCtx, a, b)
		}()
	}
}
