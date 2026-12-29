package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

// This policy is installed by the node administrator, never by a guest request.
// Public HTTP/80 and CONNECT/443 are the only outbound protocols. Extra denies
// cover public ingress/NAT addresses that route back to the protected site.
type EgressPolicy struct {
	DenyHosts []string `json:"deny_hosts"`
	DenyCIDRs []string `json:"deny_cidrs"`
	prefixes  []netip.Prefix
}

const guestProxyPort = protocol.GuestEgressProxyPort
const guestProxyURL = "http://127.0.0.1:3128"

func loadEgressPolicy(path string) (*EgressPolicy, error) {
	raw, err := client.ReadPrivateFile(path, 1<<20)
	if err != nil {
		return nil, errors.New("egress policy must be a private regular file")
	}
	var p EgressPolicy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid private egress policy")
	}
	if len(p.DenyHosts) > 32 || len(p.DenyCIDRs) > 256 {
		return nil, errors.New("egress policy is too large")
	}
	for _, raw := range p.DenyCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, errors.New("invalid protected egress CIDR")
		}
		p.prefixes = append(p.prefixes, prefix.Masked())
	}
	return &p, nil
}

func egressEnvironment(original map[string]string) map[string]string {
	out := make(map[string]string, len(original)+6)
	for k, v := range original {
		out[k] = v
	}
	for _, k := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		if _, ok := out[k]; !ok {
			out[k] = guestProxyURL
		}
	}
	for k, v := range map[string]string{"ALL_PROXY": "socks5h://127.0.0.1:3128", "all_proxy": "socks5h://127.0.0.1:3128", "NODE_USE_ENV_PROXY": "1"} {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	for _, k := range []string{"no_proxy", "NO_PROXY"} {
		if _, ok := out[k]; !ok {
			out[k] = "localhost,127.0.0.1,::1"
		}
	}
	return out
}

type egressSession struct {
	boot       string
	generation int64
	proxy      *egress.Server
	listener   net.Listener
	policy     *protocol.NetworkPolicy
	tunnel     guest.ReverseTunnel
	endpoints  []guest.ReverseTunnel
	cancel     context.CancelFunc
	once       sync.Once
	done       chan struct{}
}

func (s *egressSession) Close() {
	s.once.Do(func() {
		s.cancel()
		if s.listener != nil {
			_ = s.listener.Close()
		}
		if s.proxy != nil {
			_ = s.proxy.Close()
		}
		if s.tunnel != nil {
			_ = s.tunnel.Close()
		}
		for _, t := range s.endpoints {
			_ = t.Close()
		}
		close(s.done)
	})
}

func (a *agent) egressAllowed(id string, generation int64) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.refreshed.IsZero() || time.Since(a.refreshed) > policyTTL || (a.cfg.Limits != nil && (!time.Now().Before(a.lease.ExpiresAt) || a.desired.LeaseEpoch != a.lease.Epoch)) {
		return false
	}
	for _, b := range a.desired.Sandboxes {
		if b.ID == id {
			return b.Generation == generation && b.Desired == "running" && !b.AccessRevoked
		}
	}
	return false
}

func creatorEgress(b protocol.Sandbox) bool {
	return b.NetworkPolicy != nil && b.NetworkPolicy.EgressMode.Tunnel()
}

func (a *agent) policyMatches(id string, policy *protocol.NetworkPolicy) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, b := range a.desired.Sandboxes {
		if b.ID == id {
			return reflect.DeepEqual(b.NetworkPolicy, policy)
		}
	}
	return false
}

func (a *agent) usesEgressProxy(b protocol.Sandbox) bool {
	if b.NetworkPolicy == nil {
		return a.cfg.EgressPolicy != nil
	}
	if creatorEgress(b) || b.NetworkPolicy.EgressMode == protocol.EgressModeHost && a.cfg.EgressPolicy != nil {
		return true
	}
	return b.Runtime == "mac-vz" && (b.NetworkPolicy.AllowPublicInternet || len(b.NetworkPolicy.L4Allowlist) > 0)
}

func (a *agent) ensureEgress(ctx context.Context, b protocol.Sandbox, ep protocol.GuestEndpoint, boot string) error {
	if creatorEgress(b) && (b.NetworkPolicy.Validate() != nil || b.TrustedLab ||
		b.NodeID == b.NetworkPolicy.EgressNodeID ||
		(b.Runtime != "mac-vz" && (b.NetworkPolicy.AllowPublicInternet || len(b.NetworkPolicy.L4Allowlist) > 0))) {
		if existing := a.egress[b.ID]; existing != nil {
			existing.Close()
			delete(a.egress, b.ID)
			a.setEgressInternalPorts(b.ID, "", nil)
		}
		return errors.New("unsafe creator egress policy")
	}
	if b.NetworkPolicy != nil && b.NetworkPolicy.EgressMode == protocol.EgressModeHost && a.cfg.EgressPolicy == nil {
		return errors.New("host proxy unavailable")
	}
	proxy := a.usesEgressProxy(b)
	var forwards []protocol.VsockForward
	if b.NetworkPolicy != nil && b.Runtime == "mac-vz" {
		forwards = b.NetworkPolicy.VsockForwards
	}
	if !proxy && len(forwards) == 0 {
		if existing := a.egress[b.ID]; existing != nil {
			existing.Close()
			delete(a.egress, b.ID)
			a.setEgressInternalPorts(b.ID, "", nil)
		}
		return nil
	}
	if !a.egressAllowed(b.ID, b.Generation) || !a.policyMatches(b.ID, b.NetworkPolicy) {
		if existing := a.egress[b.ID]; existing != nil {
			existing.Close()
			delete(a.egress, b.ID)
			a.setEgressInternalPorts(b.ID, "", nil)
		}
		return errors.New("egress authorization is unavailable")
	}
	if a.egress == nil {
		a.egress = map[string]*egressSession{}
	}
	if s := a.egress[b.ID]; s != nil && reflect.DeepEqual(s.policy, b.NetworkPolicy) {
		select {
		case <-s.done:
		default:
			if s.boot == boot && s.generation == b.Generation {
				return nil
			}
		}
	}
	// Mark bridge rebuild in progress BEFORE tearing down old tunnels or opening
	// new dynamic listeners so no port-forward dial can race a newly bound port.
	a.beginBridgeRebuild(b.ID, boot)
	var internalPorts []int
	success := false
	defer func() {
		if !success {
			a.endBridgeRebuildEgress(b.ID, boot, nil, false)
		}
	}()
	if s := a.egress[b.ID]; s != nil {
		s.Close()
		delete(a.egress, b.ID)
	}
	lifetime, cancel := context.WithCancel(a.lifetime())
	s := &egressSession{policy: b.NetworkPolicy, boot: boot, generation: b.Generation, cancel: cancel, done: make(chan struct{})}
	setupDone := make(chan struct{})
	go a.watchEgressAuthorization(lifetime, ctx, setupDone, b.ID, b.Generation, cancel, s.policy)
	defer func() {
		if !success {
			s.Close()
		}
	}()
	ssh := guest.NewSSH(ep)
	for _, f := range forwards {
		socket := a.cfg.VsockEndpoints[f.HostEndpointKey]
		if socket == "" || f.GuestPort == guestProxyPort {
			return errors.New("vsock endpoint or guest port is not approved")
		}
		port := f.GuestPort
		if port < 1024 {
			port = 0
		}
		t, err := ssh.ReverseForwardEndpoint(lifetime, port, socket)
		if err != nil {
			return errors.New("approved vsock bridge unavailable")
		}
		s.endpoints = append(s.endpoints, t)
		internalPorts = append(internalPorts, f.GuestPort)
		if addr, ok := t.Addr().(*net.TCPAddr); ok && addr.Port > 0 {
			internalPorts = append(internalPorts, addr.Port)
		}
		if port == 0 {
			upstream, ok := t.Addr().(*net.TCPAddr)
			if !ok {
				return errors.New("invalid guest bridge listener")
			}
			if _, err := ssh.Call(ctx, guest.Request{Action: "configure-low-port-forward", BootID: boot, LowPortForward: &guest.LowPortForward{Port: f.GuestPort, Upstream: upstream.Port}}); err != nil {
				return errors.New("privileged guest bridge setup failed")
			}
		}
	}
	if proxy {
		if err := a.startEgressProxy(ctx, lifetime, b, s, ssh); err != nil {
			return err
		}
		internalPorts = append(internalPorts, guestProxyPort)
		if s.tunnel != nil {
			if addr, ok := s.tunnel.Addr().(*net.TCPAddr); ok && addr.Port > 0 {
				internalPorts = append(internalPorts, addr.Port)
			}
		}
	}
	if lifetime.Err() != nil || ctx.Err() != nil || !a.egressAllowed(b.ID, b.Generation) {
		return errors.New("controlled egress setup authorization expired")
	}
	a.egress[b.ID] = s
	a.endBridgeRebuildEgress(b.ID, boot, internalPorts, true)
	success = true
	close(setupDone)
	for _, t := range s.endpoints {
		go s.watchTunnel(lifetime, t)
	}
	if s.tunnel != nil {
		go s.watchTunnel(lifetime, s.tunnel)
	}
	return nil
}

func (s *egressSession) watchTunnel(ctx context.Context, tunnel guest.ReverseTunnel) {
	defer s.Close()
	select {
	case <-ctx.Done():
	case <-tunnel.Done():
	}
}

func (a *agent) startEgressProxy(ctx, lifetime context.Context, b protocol.Sandbox, s *egressSession, ssh *guest.SSH) error {
	dir := filepath.Join(a.cfg.RuntimeStateDir, "egress")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 {
		return errors.New("egress socket directory must be private")
	}
	reservation, err := os.CreateTemp(dir, "e-*.sock")
	if err != nil {
		return err
	}
	path := reservation.Name()
	if err = reservation.Close(); err != nil {
		return err
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		return err
	}
	if creatorEgress(b) {
		ln = &trackedListener{Listener: ln, agent: a}
		if a.transport == nil || a.control == nil {
			ln.Close()
			return errors.New("creator transport unavailable")
		}
		s.listener = ln
		dialer := &creatorDialer{agent: a, sandbox: b}
		go func() {
			defer s.cancel()
			defer dialer.close()
			_ = egress.ForwardCreator(lifetime, ln, dialer.open)
		}()
	} else {
		config := egress.Config{Listener: ln, Policy: b.NetworkPolicy, Admit: func() (func(), error) { return a.begin(outbound) }}
		if p := a.cfg.EgressPolicy; p != nil {
			if b.NetworkPolicy != nil && b.NetworkPolicy.EgressMode == protocol.EgressModeHost {
				config.Policy = nil
			}
			config.DenyHosts, config.DenyPrefixes = p.DenyHosts, p.prefixes
		}
		s.proxy, err = egress.Start(lifetime, config)
		if err != nil {
			ln.Close()
			return err
		}
	}
	s.tunnel, err = ssh.ReverseForward(lifetime, guestProxyPort, path)
	if err != nil {
		return errors.New("controlled egress guest listener unavailable")
	}
	setupCtx, setupCancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(lifetime, setupCancel)
	defer func() { stopCancel(); setupCancel() }()
	result, err := ssh.Run(setupCtx, protocol.ExecRequest{Argv: []string{"sudo", "-n", "python3", "-c", installEgressEnvironment}, TimeoutSeconds: 15})
	if err != nil || result.State != "completed" || result.ExitCode != 0 {
		return errors.New("controlled egress guest configuration failed")
	}
	return nil
}

func (a *agent) watchEgressAuthorization(lifetime, setup context.Context, installed <-chan struct{}, id string, generation int64, cancel context.CancelFunc, policy *protocol.NetworkPolicy) {
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	setupExpired := setup.Done()
	for {
		select {
		case <-lifetime.Done():
			return
		case <-installed:
			installed, setupExpired = nil, nil
		case <-setupExpired:
			select {
			case <-installed:
				installed, setupExpired = nil, nil
			default:
				return
			}
		case <-ticker.C:
			if !a.egressAllowed(id, generation) || !a.policyMatches(id, policy) {
				return
			}
		}
	}
}

// Each guest stream uses a fresh signed grant. Reuse the encrypted peer
// connection only while the control-plane address and the session match.
type creatorDialer struct {
	agent   *agent
	sandbox protocol.Sandbox
	mu      sync.Mutex
	client  *transport.Client
	address string
	epoch   int64
	closed  bool
	users   int
	stale   bool
}

func (d *creatorDialer) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.client != nil {
		_ = d.client.Close()
	}
}

func (d *creatorDialer) peer(address string, epoch int64) *transport.Client {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	// A restarted creator can retain its address and key, but has lost
	// its WireGuard session. Never carry a cached handshake across leases.
	if epoch < d.epoch {
		return nil
	}
	if d.client == nil || address != d.address || epoch != d.epoch {
		if d.client != nil {
			_ = d.client.Close()
		}
		d.address, d.epoch = address, epoch
		d.client = d.agent.transport.ClientForLease(address, epoch)
		d.users, d.stale = 0, false
	}
	d.users++
	return d.client
}

// A failed setup or a broken wire taints the cached handle. Only retire it
// after all siblings finish, and never invalidate a replacement lease.
func (d *creatorDialer) release(peer *transport.Client, broken bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if peer != d.client || d.closed {
		return
	}
	d.users--
	d.stale = d.stale || broken
	if d.users == 0 && d.stale {
		d.client.Close()
		d.client = nil
	}
}

var errCreatorUnavailable = errors.New("creator tunnel unavailable")

func (d *creatorDialer) open(parent context.Context) (net.Conn, error) {
	parent = diag.Begin(parent)
	a, b := d.agent, d.sandbox
	if !creatorEgress(b) || a.transport == nil || a.control == nil || !a.egressAllowed(b.ID, b.Generation) || !a.policyMatches(b.ID, b.NetworkPolicy) {
		return nil, errCreatorUnavailable
	}
	req := egress.GrantRequest{SandboxID: b.ID, Generation: b.Generation, NodeID: b.NetworkPolicy.EgressNodeID, SourcePeerKey: a.transport.PeerKey()}
	var out protocol.Connection
	request, stop := context.WithTimeout(parent, 3*time.Second)
	start := time.Now()
	requestErr := a.control.Do(request, "POST", a.leasePath("/v1/egress/grants"), req, &out, "")
	deadline, _ := request.Deadline()
	if requestErr == nil {
		requestErr = request.Err()
	}
	if requestErr == nil && !time.Now().Before(deadline) {
		requestErr = context.DeadlineExceeded
	}
	diag.Record(request, "grant_3s", start, requestErr, 0)
	stop()
	if requestErr != nil {
		return nil, errCreatorUnavailable
	}
	g, err := authz.Verify(a.public, out.Grant, time.Now())
	if err != nil || g.Action != "egress" || g.Project != b.Project || g.Project != a.cfg.Client.Project ||
		g.Actor != b.Owner || g.SourcePeerKey != req.SourcePeerKey ||
		g.SourceNodeID != a.cfg.Client.NodeID || g.SourceNodeID != b.NodeID ||
		g.TargetNodeID != req.NodeID || g.TargetSandboxID != b.ID ||
		g.TargetGeneration != b.Generation || g.TargetLeaseEpoch < 1 || out.Address == "" {
		return nil, errCreatorUnavailable
	}
	if !a.creatorGrantActive(g) {
		return nil, errCreatorUnavailable
	}
	diag.Link(parent, g.ID)
	peer := d.peer(out.Address, g.TargetLeaseEpoch)
	if peer == nil {
		return nil, errCreatorUnavailable
	}
	attached := false
	defer func() {
		if !attached {
			d.release(peer, true)
		}
	}()
	ctx, cancel, conn, err := connectCreator(parent, g.ExpiresAt, func(ctx context.Context) (net.Conn, error) { return peer.Connect(ctx, out.Grant) })
	if err != nil {
		return nil, err
	}
	// A fresh lease or revocation snapshot can arrive while Connect blocks.
	if !a.creatorGrantActive(g) {
		cancel()
		conn.Close()
		return nil, errCreatorUnavailable
	}
	attached = true
	guarded := &creatorConn{Conn: conn, cancel: cancel, release: func(broken bool) { d.release(peer, broken) }}
	context.AfterFunc(ctx, func() { conn.Close() })
	go a.watchCreatorGrant(ctx, g, guarded)
	return guarded, nil
}

// The setup timer must never become the lifetime of a healthy stream.
func connectCreator(parent context.Context, expires time.Time, connect func(context.Context) (net.Conn, error)) (context.Context, context.CancelFunc, net.Conn, error) {
	ctx, cancel := context.WithDeadline(parent, expires)
	start := time.Now()
	const setupLimit = 4 * time.Second
	timer := time.AfterFunc(setupLimit, cancel)
	conn, err := connect(ctx)
	stopped := timer.Stop()
	now := time.Now()
	if !stopped || !now.Before(start.Add(setupLimit)) || ctx.Err() != nil || !now.Before(expires) || err != nil {
		switch {
		case parent.Err() != nil:
			diag.Mark(parent, "caller_cancel")
		case !now.Before(expires):
			diag.Mark(parent, "grant_expiry")
		case !stopped || !now.Before(start.Add(setupLimit)):
			diag.Record(parent, "connect_4s", start, context.DeadlineExceeded, 0)
		default:
			diag.Record(parent, "dial", start, err, 0)
		}
		cancel()
		if conn != nil {
			conn.Close()
		}
		return nil, nil, nil, errCreatorUnavailable
	}

	return ctx, cancel, conn, nil
}

// Desired normally refreshes every five seconds. Check independently over
// mTLS so that a revoked creator cannot extend a tunnel by sending pulses.
func (a *agent) watchCreatorGrant(ctx context.Context, g protocol.Grant, c *creatorConn) {
	egress.WatchComputeGrant(ctx, g, c, func() bool { return a.creatorGrantActive(g) }, func(check context.Context, req egress.CheckRequest, out *egress.CheckResult) error {
		return a.control.Do(check, "POST", a.leasePath("/v1/egress/grants/check"), req, out, "")
	})
}

func (a *agent) creatorGrantActive(g protocol.Grant) bool {
	d, fresh := a.snapshot()
	return fresh && d.LeaseEpoch == g.SourceLeaseEpoch && !slices.Contains(d.RevokedGrants, g.ID)
}

type creatorConn struct {
	net.Conn
	cancel  context.CancelFunc
	once    sync.Once
	release func(bool)
}

func (c *creatorConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		c.close(true)
	}
	return n, err
}
func (c *creatorConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.close(true)
	}
	return n, err
}
func (c *creatorConn) Close() error { return c.close(false) }
func (c *creatorConn) close(broken bool) error {
	var err error
	c.once.Do(func() {
		c.cancel()
		err = c.Conn.Close()
		if c.release != nil {
			c.release(broken)
		}
	})
	return err
}

// No secrets or caller-controlled shell fragments. Preserve unrelated global
// environment entries; write owned files atomically without following symlinks.
// The fixed loopback endpoint remains unusable while the agent is disconnected.
const installEgressEnvironment = `import os, pathlib, tempfile
values = {k: 'http://127.0.0.1:3128' for k in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY')}
values.update({k: 'socks5h://127.0.0.1:3128' for k in ('ALL_PROXY', 'all_proxy')})
values['NODE_USE_ENV_PROXY'] = '1'
values.update({k: 'localhost,127.0.0.1,::1' for k in ('no_proxy', 'NO_PROXY')})
def write(path, text):
    p = pathlib.Path(path)
    if p.is_symlink() or p.parent.is_symlink():
        raise RuntimeError('refusing symlink in proxy configuration')
    fd, name = tempfile.mkstemp(prefix='.sbx-egress-', dir=str(p.parent))
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text); f.flush(); os.fsync(f.fileno())
        os.chmod(name, 0o644)
        os.replace(name, p)
    finally:
        if os.path.exists(name): os.unlink(name)
env = pathlib.Path('/etc/environment')
if env.is_symlink(): raise RuntimeError('environment is a symlink')
lines = env.read_text().splitlines() if env.exists() else []
lines = [v for v in lines if v.split('=',1)[0].strip() not in values]
write(str(env), '\n'.join(lines + [k+'="'+v+'"' for k,v in values.items()])+'\n')
write('/etc/profile.d/sbx-egress.sh', '# Managed by hybridbox\n' + '\n'.join('export '+k+'="'+v+'"' for k,v in values.items())+'\n')
write('/etc/apt/apt.conf.d/90-sbx-egress', 'Acquire::http::Proxy "http://127.0.0.1:3128";\nAcquire::https::Proxy "http://127.0.0.1:3128";\n')
`
