package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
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
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("egress policy must be a private regular file")
	}
	var p EgressPolicy
	if err := readConfigJSON(path, &p); err != nil {
		return nil, err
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
	tunnel     guest.ReverseTunnel
	endpoints  []guest.ReverseTunnel
	cancel     context.CancelFunc
	once       sync.Once
	done       chan struct{}
}

func (s *egressSession) Close() {
	s.once.Do(func() {
		s.cancel()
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

func (a *agent) usesEgressProxy(b protocol.Sandbox) bool {
	if b.NetworkPolicy == nil {
		return a.cfg.EgressPolicy != nil
	}
	return b.Runtime == "mac-vz" && (b.NetworkPolicy.AllowPublicInternet || len(b.NetworkPolicy.L4Allowlist) > 0)
}

func (a *agent) ensureEgress(ctx context.Context, b protocol.Sandbox, ep protocol.GuestEndpoint, boot string) error {
	proxy := a.usesEgressProxy(b)
	var forwards []protocol.VsockForward
	if b.NetworkPolicy != nil && b.Runtime == "mac-vz" {
		forwards = b.NetworkPolicy.VsockForwards
	}
	if !proxy && len(forwards) == 0 {
		return nil
	}
	if !a.egressAllowed(b.ID, b.Generation) {
		return errors.New("egress authorization is unavailable")
	}
	if a.egress == nil {
		a.egress = map[string]*egressSession{}
	}
	if s := a.egress[b.ID]; s != nil {
		select {
		case <-s.done:
		default:
			if s.boot == boot && s.generation == b.Generation {
				return nil
			}
		}
		s.Close()
		delete(a.egress, b.ID)
	}
	lifetime, cancel := context.WithCancel(a.lifetime())
	s := &egressSession{boot: boot, generation: b.Generation, cancel: cancel, done: make(chan struct{})}
	setupDone := make(chan struct{})
	go a.watchEgressAuthorization(lifetime, ctx, setupDone, b.ID, b.Generation, cancel)
	success := false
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
	}
	if lifetime.Err() != nil || ctx.Err() != nil || !a.egressAllowed(b.ID, b.Generation) {
		return errors.New("controlled egress setup authorization expired")
	}
	a.egress[b.ID] = s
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
	config := egress.Config{Listener: ln, Policy: b.NetworkPolicy}
	if p := a.cfg.EgressPolicy; p != nil {
		config.DenyHosts, config.DenyPrefixes = p.DenyHosts, p.prefixes
	}
	s.proxy, err = egress.Start(lifetime, config)
	if err != nil {
		ln.Close()
		return err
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

func (a *agent) watchEgressAuthorization(lifetime, setup context.Context, installed <-chan struct{}, id string, generation int64, cancel context.CancelFunc) {
	defer cancel()
	ticker := time.NewTicker(time.Second)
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
			if !a.egressAllowed(id, generation) {
				return
			}
		}
	}
}

// No secrets or caller-controlled shell fragments. Preserve unrelated global
// environment entries; write owned files atomically without following symlinks.
// The fixed loopback endpoint remains unusable while the agent is disconnected.
const installEgressEnvironment = `import os, pathlib, tempfile
values = {k: 'http://127.0.0.1:3128' for k in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY')}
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
