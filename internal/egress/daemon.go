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
	Name         string                      `json:"name,omitempty"`
	OS           string                      `json:"os,omitempty"`
	Arch         string                      `json:"arch,omitempty"`
	Features     []string                    `json:"features,omitempty"`
	NodeID       string                      `json:"node_id"`
	Role         protocol.NodeRole           `json:"role"`
	ComputeQuota int                         `json:"compute_quota"`
	Status       protocol.EgressTunnelStatus `json:"status"`
}
type Directory struct {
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
	Name      string
	Managed   bool
	Protected []string
	Endpoints []string
	proof     string
	dialer    Dialer
	Control   interface {
		Do(context.Context, string, string, any, any, string) error
	}
	NodeID     string
	KeyPath    string
	DERPMapURL string
	Region     *tailcfg.DERPRegion
	Upstream   *Upstream
	Ready      func(NodeStatus)
	// Accepted runs only after the authenticated heartbeat response passed
	// all existing validation. The observer must not block heartbeats.
	Accepted func(instance string)
	drain    drainGate
}

type DrainStats struct {
	ActiveStreams     int       `json:"active_streams"`
	PendingHandshakes int       `json:"pending_handshakes"`
	Draining          bool      `json:"draining"`
	LastIdleAt        time.Time `json:"last_idle_at"`
}

type drainGate struct {
	mu      sync.Mutex
	now     func() time.Time
	stats   DrainStats
	streams map[<-chan struct{}]net.Conn
	pending map[*context.CancelFunc]struct{}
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
	if len(g.streams)+len(g.pending) == 0 {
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
	return !g.stats.LastIdleAt.IsZero() && g.clock().Sub(g.stats.LastIdleAt) >= interval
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
	if g.stats.Draining || ctx.Err() != nil {
		err = errUnavailable
	}
	g.mu.Unlock()
	return sb, err
}

func (g *drainGate) attach(ctx context.Context, wire net.Conn) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stats.Draining || ctx.Err() != nil {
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
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	var out CheckResult
	req := CheckRequest{NodeID: d.NodeID, SandboxID: id, GrantID: grant}
	err := d.Control.Do(ctx, "POST", "/v1/egress/grants/check"+d.proof, req, &out, "")
	b := out.Sandbox
	if err != nil || ctx.Err() != nil || b.ID != id || b.AccessRevoked || b.Desired != "running" ||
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
	out, err := d.check(ctx, g.TargetSandboxID, g.ID)
	if err != nil || out.Grant != g || out.Sandbox.NodeID != g.SourceNodeID ||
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
	return Config{Dialer: d.dialer, Policy: policy, Upstream: d.Upstream, DenyHosts: hosts}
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
	ctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	// Independent of transport's one-second recheck and of guest traffic.
	go func() {
		defer cancel()
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if d.recheck(ctx, g, b.NetworkPolicy) != nil {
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
			u, err := d.upstream(fetch, CheckRequest{NodeID: d.NodeID, SandboxID: b.ID, GrantID: g.ID}, cfg.DenyHosts)
			if err != nil || u == nil {
				return errUnavailable
			}

			cfg.Upstream = u
		}
		return nil
	})
}

func (d *Daemon) Run(ctx context.Context) error {
	if d.Control == nil || !protocol.ValidID(d.NodeID) || (d.DERPMapURL == "" && d.Region == nil) || d.KeyPath == "" {
		return errUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var directory Directory
	if d.Control.Do(ctx, "GET", "/v1/egress/nodes", nil, &directory, "") != nil {
		return errUnavailable
	}
	pub, err := base64.StdEncoding.DecodeString(directory.GrantPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errUnavailable
	}
	srv, err := transport.NewServer(ctx, transport.Config{
		NodeID: d.NodeID, KeyPath: d.KeyPath, DERPMapURL: d.DERPMapURL, Region: d.Region,
		GrantPublicKey: pub, Lookup: d.lookup, Authorize: d.authorize, AuthorizeEgress: d.admit, Egress: d.handle,
	})
	if err != nil {
		return errors.New("creator transport unavailable")
	}
	defer srv.Close()
	req := Registration{Name: d.Name, OS: runtime.GOOS, Arch: runtime.GOARCH, Features: []string{"proxy_public_web"},
		NodeID: d.NodeID, InstanceID: protocol.NewID("daemon"), PeerKey: srv.PeerKey(),
		Address: srv.Address(), Role: protocol.NodeRoleEgressOnly, ComputeQuota: 0, ProxyKind: d.Upstream.Kind(),
	}
	var lease protocol.NodeLease
	renew := func(ctx context.Context) error {
		var next protocol.NodeLease
		if d.Control.Do(ctx, "POST", "/v1/nodes/self/lease", protocol.NodeLeaseRequest{InstanceID: req.InstanceID}, &next, "") != nil || next.InstanceID != req.InstanceID || next.Epoch < 1 || lease.Epoch != 0 && lease.Epoch != next.Epoch {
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
	}
	d.drain.mu.Lock()
	d.drain.changed()
	d.drain.mu.Unlock()
	failed := make(chan error, 1)
	go func() { failed <- srv.Run(ctx) }()
	tick := time.NewTicker(HeartbeatInterval)
	defer tick.Stop()
	first := true
	for {
		heartbeat, stop := context.WithTimeout(ctx, checkTimeout)
		var out NodeStatus
		if d.Managed && time.Until(lease.ExpiresAt) < 10*time.Second && renew(heartbeat) != nil {
			stop()
			return errUnavailable
		}
		err = d.Control.Do(heartbeat, "POST", "/v1/egress/nodes"+d.proof, req, &out, "")
		stop()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil || out.NodeID != d.NodeID || out.Role != req.Role || out.ComputeQuota != 0 ||
			out.Status.State != "connected" || out.Status.ProxyKind != req.ProxyKind ||
			out.Status.Mode != d.mode() || out.Status.Reason != "" {
			cancel()
			return errUnavailable
		}
		if d.Accepted != nil {
			d.Accepted(req.InstanceID)
		}
		if first && d.Ready != nil {
			d.Ready(out)
		}
		first = false
		select {
		case <-ctx.Done():
			return nil
		case <-failed:
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("creator transport stopped")
		case <-tick.C:
		}
	}
}
