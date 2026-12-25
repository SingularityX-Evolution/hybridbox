package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const policyTTL = 30 * time.Second

// guestAPI is injected only by tests; Run always uses host-key-pinned SSH.
type guestAPI interface {
	storage.Caller
	Ready(context.Context) (string, error)
	Run(context.Context, protocol.ExecRequest) (protocol.ExecResult, error)
	DialGuest(context.Context, int) (net.Conn, error)
}
type observed struct {
	Revision, Generation int64
	State                protocol.RuntimeState
}
type agent struct {
	cfg           Config
	control       *client.Client
	recipes       map[string]protocol.Environment
	endpoints     map[string][]string
	runtimes      map[string]protocol.Runtime
	guest         func(protocol.GuestEndpoint) guestAPI
	sshPool       *guest.SSHPool
	storageByName StorageRegistry
	public        ed25519.PublicKey
	capabilities  []protocol.Capability
	journal       journal
	journalDir    string
	transport     *transport.Server
	links         *LinkManager
	forwards      map[string]*storage.ForwardSet
	forwardBoot   map[string]string
	prepared      map[string]string
	egress        map[string]*egressSession
	credentials   map[string]installedCredential
	mu            sync.RWMutex
	desired       protocol.Desired
	refreshed     time.Time
	local         map[string]observed
	pending       map[string]protocol.OperationResult
	observations  map[string]protocol.Observation
	activeID      string
	activeCancel  context.CancelFunc
	runContext    context.Context
	instanceID    string
	lease         protocol.NodeLease
	nextRenew     time.Time

	activeResizeRecoveryOnly bool
}

func Run(parent context.Context, c Config) (returnErr error) {
	c, recipes, endpoints, err := normalize(c)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(c.StateDir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(c.StateDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("node state directory must be private and not a symlink")
	}
	lock, err := os.OpenFile(filepath.Join(c.StateDir, "agent.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("node agent already owns this state")
	}
	jdir := filepath.Join(c.StateDir, "agent")
	if err = os.MkdirAll(jdir, 0700); err != nil {
		return err
	}
	j, err := loadJournal(jdir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(c.StateDir, "grant-public-key"))
	if err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid pinned grant signing public key")
	}
	cc, err := client.New(c.Client)
	if err != nil {
		return err
	}
	defer cc.Close()
	keys := make([]string, 0, len(c.VsockEndpoints))
	for key := range c.VsockEndpoints {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	a := &agent{cfg: c, control: cc, recipes: recipes, endpoints: endpoints, public: ed25519.PublicKey(pub), journal: j, journalDir: jdir, runtimes: map[string]protocol.Runtime{
		"mac-vz":            macvz.New(macvz.Config{StateDir: filepath.Join(c.RuntimeStateDir, "mac"), LimaBinary: c.LimaBinary, UnlimitedVMs: c.UnlimitedVMs, VMLimits: c.VMLimits, VsockEndpointKeys: keys, NodeLimits: c.Limits, AccountingRoot: c.StateDir, HostStorageFile: c.HostStorageFile}),
		"linux-firecracker": firecracker.New(firecracker.Config{StateDir: filepath.Join(c.RuntimeStateDir, "firecracker"), HelperBinary: c.HostHelperPath, NodeLimits: c.Limits, VMLimits: c.VMLimits}),
	}, guest: func(e protocol.GuestEndpoint) guestAPI { return guest.NewSSH(e) }, sshPool: guest.NewSSHPool(), forwards: map[string]*storage.ForwardSet{}, forwardBoot: map[string]string{}, prepared: map[string]string{}, local: map[string]observed{}, pending: map[string]protocol.OperationResult{}, observations: map[string]protocol.Observation{}}
	defer a.sshPool.Close()
	if c.Limits != nil {
		a.instanceID = protocol.NewID("agent")
	}
	for _, o := range j.Operations {
		if o.Result != nil {
			a.pending[o.Result.OperationID] = *o.Result
		}
	}
	a.storageByName = storageDrivers(c)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if err := a.configureM2(ctx); err != nil {
		return err
	}
	for _, r := range a.runtimes {
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		a.capabilities = append(a.capabilities, r.Probe(ctx))
		cancel()
	}
	storageContext, storageCancel := context.WithCancel(context.Background())
	defer storageCancel()
	a.runContext = storageContext
	if c.DERPRegion != nil || c.DERPMapURL != "" {
		a.transport, err = transport.NewServer(ctx, transport.Config{NodeID: c.Client.NodeID, KeyPath: filepath.Join(c.StateDir, "tailcat-key.json"), Region: c.DERPRegion, DERPMapURL: c.DERPMapURL, GrantPublicKey: a.public, Lookup: a.lookup, Authorize: a.authorize, Exec: a.exec, Terminal: a.terminal, Dial: a.dial})
		if err != nil {
			return err
		}
		defer a.transport.Close()
		a.links, err = NewLinkManager(LinkConfig{StateDir: filepath.Join(c.RuntimeStateDir, "links"), NodeID: c.Client.NodeID, Server: a.transport, Endpoint: a.endpoint, Connection: a.linkConnection})
		if err != nil {
			return err
		}
		defer a.links.Close()
	} else {
		fmt.Fprintln(os.Stderr, "Node transport disabled: lifecycle-only mode; configure an explicit relay for exec/connect/link")
	}
	failures := make(chan error, 2)
	if a.transport != nil {
		go func() {
			if err := a.transport.Run(ctx); err != nil {
				select {
				case failures <- err:
				default:
				}
			}
		}()
	}
	wake := make(chan struct{}, 1)
	finished := make(chan struct{})
	var cleanupErr error
	go func() {
		defer close(finished)
		defer func() { cleanupErr = a.cleanupStorage(context.Background(), "AgentShutdown") }()
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				if err := a.reconcile(ctx); err != nil {
					select {
					case failures <- err:
					default:
					}
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		<-finished
		if returnErr == nil {
			returnErr = cleanupErr
		}
	}()
	tick := time.NewTicker(c.PollInterval)
	defer tick.Stop()
	for {
		err = a.sync(ctx)
		if err != nil {
			var api *client.Error
			if errors.As(err, &api) && api.Status >= 400 && api.Status < 500 {
				return fmt.Errorf("node request rejected (%d %s)", api.Status, api.Code)
			}
			var fatal *fatalSync
			if errors.As(err, &fatal) {
				return fatal
			}
			a.expirePolicy()
		}
		select {
		case wake <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return nil
		case err = <-failures:
			return err
		case <-tick.C:
		}
	}
}
func (a *agent) sync(ctx context.Context) error {
	if a.cfg.Limits != nil {
		if err := a.maintainIdentity(ctx); err != nil {
			return err
		}
	}
	a.mu.RLock()
	r := protocol.Report{Capabilities: a.capabilities}
	r.InstanceID = a.instanceID
	r.LeaseEpoch = a.lease.Epoch
	for _, v := range a.pending {
		if len(r.Results) < 100 {
			r.Results = append(r.Results, v)
		}
	}
	for _, v := range a.observations {
		if len(r.Observations) < 1000 {
			r.Observations = append(r.Observations, v)
		}
	}
	a.mu.RUnlock()
	r.Status = a.nodeStatus(ctx)
	a.reportM2(ctx, r.Status)
	if a.transport != nil {
		r.Address = a.transport.Address()
		r.PeerKey = a.transport.PeerKey()
	}
	reportStarted := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	err := a.control.Do(reqCtx, "POST", "/v1/nodes/self/reports", r, nil, "")
	cancel()
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.cfg.Limits != nil {
		a.lease.ExpiresAt = reportStarted.Add(25 * time.Second)
	}
	for _, v := range r.Results {
		if a.pending[v.OperationID] == v {
			delete(a.pending, v.OperationID)
		}
	}
	for _, v := range r.Observations {
		if a.observations[v.SandboxID] == v {
			delete(a.observations, v.SandboxID)
		}
	}
	a.mu.Unlock()
	var d protocol.Desired
	reqCtx, cancel = context.WithTimeout(ctx, 12*time.Second)
	err = a.control.Do(reqCtx, "GET", a.leasePath("/v1/nodes/self/commands"), nil, &d, "")
	cancel()
	if err != nil {
		return err
	}
	if d.GrantPublicKey != base64.StdEncoding.EncodeToString(a.public) {
		return &fatalSync{"control signing key differs from enrolled pin"}
	}
	if a.cfg.Limits != nil && d.LeaseEpoch != r.LeaseEpoch {
		return &fatalSync{"node lease changed during synchronization"}
	}
	for _, b := range d.Sandboxes {
		if b.NodeID != a.cfg.Client.NodeID || b.Project != a.cfg.Client.Project {
			return &fatalSync{"control inventory contains foreign sandbox"}
		}
	}
	a.mu.Lock()
	a.desired = d
	a.refreshed = time.Now()
	if a.activeCancel != nil {
		keep := false
		for _, c := range d.Commands {
			if c.Operation.ID == a.activeID && c.ResizeRecoveryOnly == a.activeResizeRecoveryOnly {
				keep = true
				break
			}
		}
		if !keep {
			a.activeCancel()
		}
	}
	a.mu.Unlock()
	if a.transport != nil {
		for _, id := range d.RevokedGrants {
			a.transport.Revoke(id)
		}
		for _, l := range d.Links {
			if l.Revoked {
				a.transport.Revoke(l.ID)
			}
		}
	}
	return nil
}

type fatalSync struct{ message string }

func (e *fatalSync) Error() string { return e.message }
func (a *agent) expirePolicy() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if (time.Since(a.refreshed) > policyTTL || (a.cfg.Limits != nil && !time.Now().Before(a.lease.ExpiresAt))) && a.activeCancel != nil {
		a.activeCancel()
	}
}
func (a *agent) snapshot() (protocol.Desired, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.desired, !a.refreshed.IsZero() && time.Since(a.refreshed) <= policyTTL && (a.cfg.Limits == nil || (time.Now().Before(a.lease.ExpiresAt) && a.desired.LeaseEpoch == a.lease.Epoch))
}
func (a *agent) current(c protocol.Command) bool {
	d, fresh := a.snapshot()
	if !fresh {
		return false
	}
	for _, v := range d.Commands {
		if v.Operation.ID == c.Operation.ID && v.Sandbox.Revision == c.Sandbox.Revision && v.Sandbox.Generation == c.Sandbox.Generation &&
			v.ResizeRecoveryOnly == c.ResizeRecoveryOnly {
			return true
		}
	}
	return false
}
func (a *agent) lookup(ctx context.Context, id, service string) (protocol.Sandbox, protocol.Service, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var sb protocol.Sandbox
	var svc protocol.Service
	if time.Since(a.refreshed) > policyTTL {
		return sb, svc, errors.New("node authorization snapshot stale")
	}
	for _, b := range a.desired.Sandboxes {
		if b.ID == id {
			sb = b
			break
		}
	}
	local, ok := a.local[id]
	if !ok || sb.ID == "" || sb.AccessRevoked || local.Revision != sb.Revision || local.Generation != sb.Generation || !local.State.Ready || local.State.State != "running" || local.State.BootID != sb.BootID || sb.Readiness != "ready" || sb.Desired != "running" {
		return sb, svc, errors.New("sandbox is not locally ready")
	}
	if service != "" {
		for _, s := range a.desired.Services {
			if s.ID == service && s.SandboxID == id {
				svc = s
				break
			}
		}
		if svc.ID == "" {
			return sb, svc, errors.New("service unavailable")
		}
	}
	return sb, svc, nil
}
func (a *agent) authorize(ctx context.Context, g protocol.Grant) error {
	d, fresh := a.snapshot()
	if !fresh {
		return errors.New("authorization snapshot stale")
	}
	if g.Project != a.cfg.Client.Project {
		return errors.New("project mismatch")
	}
	if a.cfg.Limits != nil {
		if (g.TargetNodeID == a.cfg.Client.NodeID && g.TargetLeaseEpoch != d.LeaseEpoch) || (g.SourceNodeID == a.cfg.Client.NodeID && g.SourceLeaseEpoch != d.LeaseEpoch) {
			return errors.New("node lease epoch changed")
		}
	}
	for _, id := range d.RevokedGrants {
		if id == g.ID {
			return errors.New("grant revoked")
		}
	}
	if g.Action == "port-forward" {
		if g.ServiceID != "" || g.LinkID != "" || g.TargetPort < 1 || g.TargetPort > 65535 || protocol.IsReservedGuestPort(g.TargetPort) {
			return errors.New("port-forward target port denied")
		}
		sb, _, err := a.lookup(ctx, g.TargetSandboxID, "")
		if err != nil {
			return err
		}
		if protocol.IsBlockedGuestPort(g.TargetPort, sb.NetworkPolicy) {
			return errors.New("port-forward target port is blocked by network policy")
		}
	}
	if g.LinkID != "" {
		found := false
		for _, l := range d.Links {
			if l.ID == g.LinkID && !l.Revoked && l.SourceSandboxID == g.SourceSandboxID && l.TargetSandboxID == g.TargetSandboxID && l.ServiceID == g.ServiceID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("link revoked or mismatched")
		}
		if g.SourceNodeID == a.cfg.Client.NodeID {
			src, _, err := a.lookup(ctx, g.SourceSandboxID, "")
			if err != nil || src.Generation != g.SourceGeneration {
				return errors.New("source generation unavailable")
			}
		}
	}
	return nil
}
func (a *agent) endpoint(ctx context.Context, id string) (protocol.GuestEndpoint, error) {
	d, _ := a.snapshot()
	for _, b := range d.Sandboxes {
		if b.ID == id {
			r := a.runtimes[b.Runtime]
			if r == nil {
				break
			}
			return r.Endpoint(ctx, id)
		}
	}
	return protocol.GuestEndpoint{}, errors.New("sandbox endpoint unavailable")
}
func (a *agent) exec(ctx context.Context, b protocol.Sandbox, r protocol.ExecRequest) (protocol.ExecResult, error) {
	ep, err := a.endpoint(ctx, b.ID)
	if err != nil {
		return protocol.ExecResult{State: "unknown", ExitCode: -1}, err
	}
	if a.usesEgressProxy(b) {
		r.Env = egressEnvironment(r.Env)
	}
	return a.guest(ep).Run(ctx, r)
}
func (a *agent) dial(ctx context.Context, b protocol.Sandbox, s protocol.Service) (net.Conn, error) {
	if protocol.IsBlockedGuestPort(s.Port, b.NetworkPolicy) {
		return nil, errors.New("target port is reserved and cannot be forwarded")
	}
	ep, err := a.endpoint(ctx, b.ID)
	if err != nil {
		return nil, err
	}
	if a.sshPool != nil {
		return a.sshPool.DialGuest(ctx, b.ID, b.BootID, ep, s.Port)
	}
	return a.guest(ep).DialGuest(ctx, s.Port)
}
func (a *agent) terminal(ctx context.Context, b protocol.Sandbox, r protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
	ep, err := a.endpoint(ctx, b.ID)
	if err != nil {
		return protocol.ExecResult{State: "unknown", ExitCode: -1}, err
	}
	return guest.NewSSH(ep).Terminal(ctx, r, receive, send)
}
func (a *agent) linkConnection(ctx context.Context, l protocol.Link, peer string) (protocol.Connection, error) {
	var out protocol.Connection
	err := a.control.Do(ctx, "POST", a.leasePath("/v1/connections"), protocol.ConnectionRequest{SandboxID: l.TargetSandboxID, Action: "connect", ServiceID: l.ServiceID, SourcePeerKey: peer, LinkID: l.ID}, &out, "")
	return out, err
}
