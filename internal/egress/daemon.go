package egress

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/tailcfg"
)

// Only this allowlist goes to control. Neither Config nor proxy errors are
// accepted as a source of status fields.
type Registration struct {
	Name         string            `json:"name,omitempty"`
	OS           string            `json:"os,omitempty"`
	Arch         string            `json:"arch,omitempty"`
	Features     []string          `json:"features,omitempty"`
	NodeID       string            `json:"node_id"`
	PeerKey      string            `json:"peer_key"`
	Address      string            `json:"address"`
	InstanceID   string            `json:"instance_id"`
	Role         protocol.NodeRole `json:"role"`
	ComputeQuota int               `json:"compute_quota"`
	ProxyKind    string            `json:"proxy_kind"`
}
type NodeStatus struct {
	epoch        int64
	notify       func()
	Name         string                      `json:"name,omitempty"`
	OS           string                      `json:"os,omitempty"`
	Arch         string                      `json:"arch,omitempty"`
	Features     []string                    `json:"features,omitempty"`
	NodeID       string                      `json:"node_id"`
	Role         protocol.NodeRole           `json:"role"`
	ComputeQuota int                         `json:"compute_quota"`
	Status       protocol.EgressTunnelStatus `json:"status"`
}

// RegistrationReceipt holds the optional #317 epoch until validation. Older
// control planes and installations without component reporting omit it.
func (s *NodeStatus) RegistrationReceipt(epoch string, notify func()) {
	if epoch != "" {
		v, err := strconv.ParseInt(epoch, 10, 64)
		if err != nil || v < 1 {
			v = -1
		}
		s.epoch = v
	}
	s.notify = notify
}

type Directory struct {
	CreatorSession bool         `json:"creator_session,omitempty"`
	GrantPublicKey string       `json:"grant_public_key"`
	Nodes          []NodeStatus `json:"nodes"`
}
type GrantRequest struct {
	SandboxID     string `json:"sandbox_id"`
	Generation    int64  `json:"generation"`
	NodeID        string `json:"node_id"`
	SourcePeerKey string `json:"source_peer_key"`
}
type CheckRequest struct {
	NodeID    string `json:"node_id"`
	SandboxID string `json:"sandbox_id"`
	GrantID   string `json:"grant_id,omitempty"`
}
type CheckResult struct {
	Sandbox protocol.Sandbox `json:"sandbox"`
	Grant   protocol.Grant   `json:"grant,omitempty"`
}

const (
	HeartbeatInterval = 200 * time.Millisecond
	NodeTimeout       = 650 * time.Millisecond
	// Allow a 300ms control RTT. The independent wire pulse deadline remains 250ms.
	checkTimeout = 400 * time.Millisecond
)

var errUnavailable = errors.New("creator egress authorization unavailable")

type Daemon struct {
	local         *localRoute
	LocalityProbe LocalityProbe
	Name          string
	Managed       bool
	Protected     []string
	Endpoints     []string
	proof         string
	dialer        Dialer
	Control       interface {
		Do(context.Context, string, string, any, any, string) error
	}
	NodeID     string
	KeyPath    string
	DERPMapURL string
	Region     *tailcfg.DERPRegion
	Upstream   *Upstream
	Ready      func(NodeStatus)
	// RefreshLogin runs only while offline, after the previous generation
	// and all handlers have stopped. It must never replay a registration.
	RefreshLogin func(context.Context)
	// Accepted runs only after the authenticated heartbeat response passed
	// all existing validation. The observer must not block heartbeats.
	Accepted func(instance string)
	// Supervised children hold the local supervisor's exclusive handoff lock.
	Supervised bool
	// LegacySupervisor requires POST receipts at the old watchdog cadence.
	LegacySupervisor bool
	SessionAccepted  func(instance string)
	drain            drainGate
}

type DrainStats struct {
	ActiveStreams     int       `json:"active_streams"`
	PendingHandshakes int       `json:"pending_handshakes"`
	Draining          bool      `json:"draining"`
	LastIdleAt        time.Time `json:"last_idle_at"`
}

type drainGate struct {
	mu         sync.Mutex
	now        func() time.Time
	stats      DrainStats
	offline    bool
	generation *serviceGeneration
	streams    map[<-chan struct{}]net.Conn
	pending    map[*context.CancelFunc]struct{}
}

func (g *drainGate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}
func (g *drainGate) changed() {
	g.stats.ActiveStreams = len(g.streams)
	g.stats.PendingHandshakes = len(g.pending)
	if !g.offline && len(g.streams)+len(g.pending) == 0 {
		g.stats.LastIdleAt = g.clock()
	} else {
		g.stats.LastIdleAt = time.Time{}
	}
}
func (d *Daemon) DrainStats() DrainStats {
	g := &d.drain
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}
func (d *Daemon) StartDrain() {
	g := &d.drain
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Draining = true
}
func (d *Daemon) CancelDrain() {
	g := &d.drain
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Draining = false
}
func (g *drainGate) idle(interval time.Duration) bool {
	return !g.offline && !g.stats.LastIdleAt.IsZero() && g.clock().Sub(g.stats.LastIdleAt) >= interval
}
func (d *Daemon) IdleFor(interval time.Duration) bool {
	g := &d.drain
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.idle(interval)
}

// DrainIfIdle closes the admission race without ever cordoning a busy daemon.
func (d *Daemon) DrainIfIdle(interval time.Duration) bool {
	g := &d.drain
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.idle(interval) {
		return false
	}
	g.stats.Draining = true
	return true
}
func (d *Daemon) ForceCloseActive() {
	g := &d.drain
	g.mu.Lock()
	g.stats.Draining = true
	var wires []net.Conn
	for _, c := range g.streams {
		wires = append(wires, c)
	}
	for cancel := range g.pending {
		(*cancel)()
	}
	g.mu.Unlock()
	for _, c := range wires {
		_ = c.Close()
	}
}

// Transport validates new connections with the server context, and performs
// periodic rechecks with the exact stream context passed to handle. A reused
// grant is not proof of stream identity.
func (d *Daemon) admit(ctx context.Context, grant protocol.Grant) (protocol.Sandbox, error) {
	g := &d.drain
	g.mu.Lock()
	if !g.valid(ctx, grant.TargetLeaseEpoch) {
		g.mu.Unlock()
		return protocol.Sandbox{}, errUnavailable
	}
	if _, ok := g.streams[ctx.Done()]; ok {
		g.mu.Unlock()
		return d.authorizedSandbox(ctx, grant)
	}
	if g.stats.Draining {
		g.mu.Unlock()
		return protocol.Sandbox{}, errUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	if g.pending == nil {
		g.pending = make(map[*context.CancelFunc]struct{})
	}
	g.pending[&cancel] = struct{}{}
	g.changed()
	g.mu.Unlock()
	defer cancel()
	sb, err := d.authorizedSandbox(ctx, grant)
	g.mu.Lock()
	delete(g.pending, &cancel)
	g.changed()
	if g.stats.Draining || !g.valid(ctx, grant.TargetLeaseEpoch) {
		err = errUnavailable
	}
	g.mu.Unlock()
	return sb, err
}

func (g *drainGate) attach(ctx context.Context, wire net.Conn) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stats.Draining || !g.valid(ctx, 0) {
		return nil, errUnavailable
	}
	if g.streams == nil {
		g.streams = make(map[<-chan struct{}]net.Conn)
	}
	key := ctx.Done()
	if _, ok := g.streams[key]; ok {
		return nil, errUnavailable
	}
	g.streams[key] = wire
	g.changed()
	return func() {
		g.mu.Lock()
		delete(g.streams, key)
		g.changed()
		g.mu.Unlock()
	}, nil
}

func (d *Daemon) mode() protocol.EgressMode {
	if d.Managed {
		return protocol.EgressModeRelay
	}
	return protocol.EgressModeCreator
}
func (d *Daemon) check(ctx context.Context, id, grant string) (CheckResult, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(diag.Begin(ctx), checkTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var out CheckResult
	req := CheckRequest{NodeID: d.NodeID, SandboxID: id, GrantID: grant}
	err := d.Control.Do(ctx, "POST", "/v1/egress/grants/check"+d.proof, req, &out, "")
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded
	}
	diag.Record(ctx, "creator_400ms", start, err, 0)
	b := out.Sandbox
	if err != nil || b.ID != id || b.AccessRevoked || b.Desired != "running" ||
		b.NetworkPolicy == nil || b.NetworkPolicy.EgressMode != d.mode() ||
		b.NetworkPolicy.EgressNodeID != d.NodeID {
		return CheckResult{}, errUnavailable
	}
	return out, nil
}

func (d *Daemon) lookup(ctx context.Context, id, service string) (protocol.Sandbox, protocol.Service, error) {
	if service != "" {
		return protocol.Sandbox{}, protocol.Service{}, errUnavailable
	}
	out, err := d.check(ctx, id, "")
	return out.Sandbox, protocol.Service{}, err
}

func (d *Daemon) authorize(ctx context.Context, g protocol.Grant) error {
	return d.recheck(ctx, g, nil)
}

func (d *Daemon) recheck(ctx context.Context, g protocol.Grant, policy *protocol.NetworkPolicy) error {
	sb, err := d.authorizedSandbox(ctx, g)
	if err != nil || policy != nil && !reflect.DeepEqual(policy, sb.NetworkPolicy) {
		return errUnavailable
	}
	return nil
}

func (d *Daemon) authorizedSandbox(ctx context.Context, g protocol.Grant) (protocol.Sandbox, error) {
	if g.ServiceID != "" {
		return protocol.Sandbox{}, errUnavailable
	}
	if g.Action != "egress" || g.TargetNodeID != d.NodeID || !protocol.ValidID(g.SourceNodeID) ||
		!protocol.ValidID(g.ID) || g.TargetLeaseEpoch < 1 || !time.Now().Before(g.ExpiresAt) {
		return protocol.Sandbox{}, errUnavailable
	}
	start := time.Now()
	out, err := d.check(ctx, g.TargetSandboxID, g.ID)
	stage := "admission"
	if ctx.Value(streamKey{}) != nil {
		stage = "stream_check"
	}
	diag.Record(ctx, stage, start, err, 0)
	if err != nil || !time.Now().Before(g.ExpiresAt) || out.Grant != g || out.Sandbox.NodeID != g.SourceNodeID ||
		out.Sandbox.Generation != g.TargetGeneration || out.Sandbox.Project != g.Project ||
		out.Sandbox.Owner != g.Actor {
		return protocol.Sandbox{}, errUnavailable
	}
	return out.Sandbox, nil
}

// Protect the configured map host and known relay endpoints without any
// startup DNS lookup. Local/private fixtures already fail the address policy.
func (d *Daemon) proxyConfig(policy *protocol.NetworkPolicy) Config {
	var hosts []string
	seen := make(map[string]bool)
	add := func(raw string) {
		name, err := hostname(raw)
		if err != nil || seen[name] || localName(name) || name == "none" {
			return
		}
		if ip, err := netip.ParseAddr(name); err == nil && !publicAddress(ip) {
			return
		}
		seen[name] = true
		hosts = append(hosts, name)
	}
	for _, name := range d.Protected {
		hosts = append(hosts, strings.TrimSpace(name))
	}
	if u, err := url.Parse(d.DERPMapURL); err == nil {
		add(u.Hostname())
	}
	if d.Region != nil {
		for _, node := range d.Region.Nodes {
			if node != nil {
				add(node.HostName)
				add(node.IPv4)
				add(node.IPv6)
			}
		}
	}
	cfg := Config{Dialer: d.dialer, Policy: policy, Upstream: d.Upstream, DenyHosts: hosts}
	// Bound the local proxy greeting and first upstream dial independently
	// of established streams and of the managed relay material fetch.
	if !d.Managed {
		cfg.ReadHeaderTimeout = 4 * time.Second
		cfg.ConnectTimeout = 3 * time.Second
	}
	return cfg
}

func (d *Daemon) handle(ctx context.Context, b protocol.Sandbox, g protocol.Grant, wire net.Conn) error {
	if b.NetworkPolicy == nil || b.NetworkPolicy.EgressMode != d.mode() ||
		b.NetworkPolicy.EgressNodeID != d.NodeID || g.Action != "egress" ||
		g.TargetSandboxID != b.ID || g.TargetGeneration != b.Generation ||
		g.SourceNodeID != b.NodeID || g.TargetNodeID != d.NodeID || g.Actor != b.Owner {
		return errUnavailable
	}
	release, err := d.drain.attach(ctx, wire)
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := context.WithDeadline(context.WithValue(ctx, streamKey{}, true), g.ExpiresAt)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	// Independent of transport's one-second recheck and of guest traffic.
	go func() {
		defer close(done)
		defer cancel()
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				fence := time.AfterFunc(checkTimeout, cancel)
				err := d.recheck(ctx, g, b.NetworkPolicy)
				if !fence.Stop() || err != nil {
					return
				}
			}
		}
	}()
	cfg := d.proxyConfig(b.NetworkPolicy)
	return servePreparedStream(ctx, cfg, wire, func(ctx context.Context, cfg *Config) error {
		if d.Managed {
			fetch, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			u, err := d.upstreamForPolicy(fetch, CheckRequest{NodeID: d.NodeID, SandboxID: b.ID, GrantID: g.ID}, cfg.DenyHosts, b.NetworkPolicy.Locality)
			if err != nil || u == nil {
				return errUnavailable
			}

			if p := b.NetworkPolicy.Locality; p != nil {
				if !strictEndpoint(p, u, d.Endpoints) || guardLocality(ctx, cancel, wire, *p, u.proofEndpoint(), g.TargetGeneration, d.LocalityProbe) != nil {
					u.Clear()
					return errUnavailable
				}
				cfg.localityVerified = true
			}
			cfg.Upstream = u
		}
		return nil
	})
}

func (d *Daemon) readDirectory(ctx context.Context, attempts int, handoff time.Time) (Directory, error) {
	if !handoff.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, handoff)
		defer cancel()
	}
	var directory Directory
	if attempts > 0 && !retrySession(ctx, attempts-1) {
		return directory, ctx.Err()
	}
	boot, stop := context.WithTimeout(ctx, protocol.CreatorRegisterTimeout)
	defer stop()
	start := time.Now()
	err := d.Control.Do(boot, "GET", "/v1/egress/nodes", nil, &directory, "")
	if err == nil {
		err = boot.Err()
	}
	diag.Record(boot, "boot", start, err, 0)
	return directory, err
}

func (d *Daemon) refreshLogin(ctx context.Context) {
	if d.RefreshLogin != nil {
		refresh, cancel := context.WithTimeout(ctx, protocol.CreatorRegisterTimeout)
		defer cancel()
		d.RefreshLogin(refresh)
	}
}

// Run owns a single identity across non-overlapping generations.
// No engine, handler or listener survives into the read-only recovery phase.
func (d *Daemon) Run(parent context.Context) error {
	if d.Control == nil || !protocol.ValidID(d.NodeID) || (d.DERPMapURL == "" && d.Region == nil) || d.KeyPath == "" {
		return errUnavailable
	}
	d.setOffline()
	var previous session
	var handoff time.Time
	var key string
	attempts := 0
	for generation := uint64(1); parent.Err() == nil; generation++ {
		ctx := diag.Generation(parent, generation)
		// A supervised candidate starts drained and still needs its initial receipt.
		if previous.peer != "" && attempts > 0 && d.DrainStats().Draining {
			return errUnavailable
		}
		directory, err := d.readDirectory(ctx, attempts, handoff)
		if parent.Err() != nil {
			return nil
		}
		if err != nil {
			if !d.Managed && loginRequired(err) && handoff.IsZero() {
				d.refreshLogin(ctx)
				attempts++
				continue
			}
			if d.Managed || !transientSession(err) || !handoff.IsZero() && !time.Now().Before(handoff) {
				return errUnavailable
			}
			attempts++
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(directory.GrantPublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || key != "" && key != directory.GrantPublicKey {
			return errUnavailable
		}
		key = directory.GrantPublicKey
		if d.Managed || d.LegacySupervisor || !directory.CreatorSession {
			// Do not downgrade an established streaming generation.
			if previous.peer != "" {
				return errUnavailable
			}
			for {
				err = d.runOnce(ctx, pub, &previous, nil)
				if parent.Err() != nil {
					return nil
				}
				if err != errRecover {
					return err
				}
				if !d.waitDisconnected(ctx, key) {
					if parent.Err() != nil {
						return nil
					}
					return errUnavailable
				}
				generation++
				ctx = diag.Generation(parent, generation)
			}
		}
		stream, ok := d.Control.(creatorControl)
		if !ok {
			return errUnavailable
		}
		state := ""
		for _, node := range directory.Nodes {
			if node.NodeID != d.NodeID {
				continue
			}
			if state != "" || node.Role != protocol.NodeRoleEgressOnly || node.ComputeQuota != 0 || node.Status.Mode != d.mode() || node.Status.Reason != "" ||
				node.Status.State != "connected" && node.Status.State != "disconnected" || previous.peer != "" && node.Status.ProxyKind != d.Upstream.Kind() {
				return errUnavailable
			}
			state = node.Status.State
		}
		if state == "" && previous.peer != "" {
			return errUnavailable
		}
		if state == "connected" {
			if previous.peer == "" && d.Supervised {
				// The local child exited, but its FIN may still be in flight.
				if handoff.IsZero() {
					handoff = time.Now().Add(protocol.CreatorSessionTimeout + 2*time.Second)
				}
			} else if previous.peer == "" && attempts == 0 {
				return errUnavailable
			}
			attempts++
			continue
		}
		handoff = time.Time{}
		epoch := previous.epoch
		err = d.runOnce(ctx, pub, &previous, stream)
		if parent.Err() != nil {
			return nil
		}
		if err != errRecover {
			return err
		}
		if previous.epoch != epoch {
			attempts = 0
		}
		attempts++
	}
	return nil
}

func (d *Daemon) runOnce(parent context.Context, pub ed25519.PublicKey, previous *session, stream creatorControl) error {
	gen := d.newGeneration(parent)
	defer gen.stop()
	ctx := gen.ctx
	srv, err := transport.NewServer(ctx, transport.Config{
		NodeID: d.NodeID, KeyPath: d.KeyPath, DERPMapURL: d.DERPMapURL, Region: d.Region,
		GrantPublicKey: pub, Lookup: d.lookup, Authorize: d.authorize, AuthorizeEgress: d.admit, Egress: d.handle,
	})
	if err != nil {
		if stream != nil && (transientSession(err) || errors.Is(err, transport.ErrRelayUnavailable)) {
			return errRecover
		}
		return errors.New("creator transport unavailable")
	}
	// Cover construction failures before Run has started as well.
	var failed chan struct{}
	defer func() {
		gen.stop()
		_ = srv.Close()
		if failed != nil {
			<-failed
		}
		srv.WaitHandlers()
	}()
	if previous.peer != "" && (srv.PeerKey() != previous.peer || d.DrainStats().Draining) {
		return errUnavailable
	}
	req := Registration{Name: d.Name, OS: runtime.GOOS, Arch: runtime.GOARCH, Features: []string{"proxy_public_web"},
		NodeID: d.NodeID, InstanceID: protocol.NewID("daemon"), PeerKey: srv.PeerKey(),
		Address: srv.Address(), Role: protocol.NodeRoleEgressOnly, ComputeQuota: 0, ProxyKind: d.Upstream.Kind(),
	}
	var lease protocol.NodeLease
	renew := func(ctx context.Context) error {
		diag.Mark(ctx, "managed_lease")
		var next protocol.NodeLease
		if d.Control.Do(ctx, "POST", "/v1/nodes/self/lease", protocol.NodeLeaseRequest{InstanceID: req.InstanceID}, &next, "") != nil || !time.Now().Before(next.ExpiresAt) || next.InstanceID != req.InstanceID || next.Epoch < 1 || lease.Epoch != 0 && lease.Epoch != next.Epoch {
			return errUnavailable
		}
		lease = next
		return nil
	}
	if d.Managed {
		if len(d.Endpoints) == 0 || d.Upstream != nil || renew(ctx) != nil {
			return errUnavailable
		}
		d.proof = "?instance_id=" + req.InstanceID + "&lease_epoch=" + strconv.FormatInt(lease.Epoch, 10)
		req.ProxyKind = "managed"
		if d.LocalityProbe != nil {
			req.Features = append(req.Features, "locality_v1")
		}
	}

	failed = make(chan struct{})
	go func() { defer close(failed); _ = srv.Run(ctx) }()
	if stream != nil {
		err := d.serveSession(gen, stream, req, previous, failed)
		if err == errRecover || loginRequired(err) || transientSession(err) || errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return errRecover
		}
		return errUnavailable
	}
	tick := time.NewTicker(HeartbeatInterval)
	defer tick.Stop()
	first := true
	failureResult := func(transient bool) error {
		if transient && parent.Err() == nil && !first && !d.Managed && !d.DrainStats().Draining {
			return errRecover
		}
		return errUnavailable
	}
	for {
		start := time.Now()
		limit := start.Add(checkTimeout)
		// A slow previous heartbeat leaves less than a full RPC budget.
		if !first {
			if until := gen.deadline(); !until.IsZero() && until.Before(limit) {
				limit = until
			}
		}
		if d.Managed && lease.ExpiresAt.Before(limit) {
			limit = lease.ExpiresAt
		}
		beat, stop := context.WithDeadline(diag.Begin(ctx), limit)
		deadline, _ := beat.Deadline()
		// An uncooperative Do must not keep a listener or stream alive.
		fence := context.AfterFunc(beat, func() { gen.stopWithCause(context.Cause(beat)) })
		stage := "heartbeat"
		if first {
			stage = "first_register"
		}
		var out NodeStatus
		if d.Managed && time.Until(lease.ExpiresAt) < 10*time.Second && renew(beat) != nil {
			fence()
			stop()
			return errUnavailable
		}
		err = beat.Err()
		if err == nil {
			err = d.Control.Do(beat, "POST", "/v1/egress/nodes"+d.proof, req, &out, "")
		}
		// Capture all three before cancel: a late nil is never an acceptance.
		stopped := fence()
		childErr := beat.Err()
		beforeDeadline := time.Now().Before(deadline)
		current := gen.current()
		timely := stopped && childErr == nil && beforeDeadline && current

		valid := out.NodeID == d.NodeID && out.Role == req.Role && out.ComputeQuota == 0 &&
			out.Status.State == "connected" && out.Status.ProxyKind == req.ProxyKind &&
			out.Status.Mode == d.mode() && out.Status.Reason == "" && out.epoch >= 0
		if previous.epoch > 0 {
			valid = valid && ((first && out.epoch > previous.epoch) || (!first && out.epoch == previous.epoch))
		}
		if err == nil {
			switch {
			case !valid:
				err = errUnavailable
			case !timely:
				err = context.DeadlineExceeded
			}
		} else if parent.Err() == nil && errors.Is(err, context.Canceled) &&
			(!current || errors.Is(context.Cause(beat), context.DeadlineExceeded)) {
			// The watchdog can win the race with the HTTP deadline. Preserve
			// any explicit API denial or certificate error in the same chain.
			if reason, _ := failureClass(err); reason == "canceled" {
				err = context.DeadlineExceeded
			}
		}
		diag.Record(beat, stage, start, err, 0)
		stop()
		if parent.Err() != nil {
			return nil
		}
		if err != nil {
			gen.stop()
			reason, transient := failureClass(err)
			diag.Mark(ctx, reason)
			if !d.Managed && loginRequired(err) && !d.DrainStats().Draining {
				return errRecover
			}
			return failureResult(transient)
		}
		if !gen.accept(start, out.epoch, first) {
			gen.stopWithCause(context.DeadlineExceeded)
			diag.Mark(ctx, "lease_timeout")
			return failureResult(true)
		}
		previous.peer, previous.epoch = req.PeerKey, out.epoch
		diag.Record(ctx, "last_success", start, nil, 0)
		if out.notify != nil {
			out.notify()
			out.notify = nil
		}
		if d.Accepted != nil {
			d.Accepted(req.InstanceID)
		}
		if first {
			diag.Mark(ctx, "ready")
			if d.Ready != nil {
				d.Ready(out)
			}
		}
		first = false
		select {
		case <-ctx.Done():
			return failureResult(errors.Is(context.Cause(ctx), context.DeadlineExceeded))
		case <-failed:
			if parent.Err() != nil {
				return nil
			}
			if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				return failureResult(true)
			}
			return errors.New("creator transport stopped")
		case <-tick.C:
		}
	}
}
