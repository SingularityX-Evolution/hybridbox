package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent/sshconfirm"
	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const (
	policyTTL           = 30 * time.Second
	maxAgentReportBytes = 768 << 10
)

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
	volumeCache        *bds.DiskCache
	drain              drainState
	watch              watchState
	reporter           client.Reporter
	digest             func() string
	cfg                Config
	control            *client.Client
	recipes            map[string]protocol.Environment
	endpoints          map[string][]string
	runtimes           map[string]protocol.Runtime
	guest              func(protocol.GuestEndpoint) guestAPI
	sshPool            *guest.SSHPool
	storageByName      StorageRegistry
	public             ed25519.PublicKey
	capabilities       []protocol.Capability
	journal            journal
	journalDir         string
	transport          *transport.Server
	links              *LinkManager
	forwards           map[string]*storage.ForwardSet
	forwardBoot        map[string]string
	prepared           map[string]string
	egress             map[string]*egressSession
	credentials        map[string]installedCredential
	internalPortsMu    sync.RWMutex
	internalPorts      map[string]*sandboxInternalPorts
	internalPortEpochs map[string]uint64
	mu                 sync.RWMutex
	desired            protocol.Desired
	refreshed          time.Time
	invalidationEpoch  uint64
	local              map[string]observed
	pending            map[string]protocol.OperationResult
	observations       map[string]protocol.Observation
	resCursor          string
	obsCursor          string
	eventsWake         chan struct{}
	sshDirty           chan struct{}
	sshWake            chan struct{}
	eventsTimeoutMS    int
	eventsMismatchBase time.Duration
	activeID           string
	activeCancel       context.CancelFunc
	runContext         context.Context
	instanceID         string
	lease              protocol.NodeLease
	nextRenew          time.Time

	activeResizeRecoveryOnly bool
}

func (c Config) macVZConfig() macvz.Config {
	keys := make([]string, 0, len(c.VsockEndpoints))
	for key := range c.VsockEndpoints {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return macvz.Config{
		StateDir: filepath.Join(c.RuntimeStateDir, "mac"), LimaBinary: c.LimaBinary, LimaVZNBD: c.LimaVZNBD,
		MaxVMs: c.MaxVMs, MaxDiskGiB: c.MaxDiskGiB, UnlimitedVMs: c.UnlimitedVMs,
		NodeLimits: c.Limits, VMLimits: c.VMLimits, VsockEndpointKeys: keys,
		AccountingRoot: c.StateDir, HostStorageFile: c.HostStorageFile,
		ToolchainCache: func(ctx context.Context, env protocol.Environment, minFree int) (string, error) {
			return onboarding.EnrolledToolchains(ctx, c.StateDir, env, minFree)
		},
	}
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
	cache, err := bds.OpenDiskCache(c.Volumes.Cache)
	if err != nil {
		return err
	}
	defer cache.Close()
	defer c.Volumes.Replica.CloseIdleConnections()
	a := &agent{volumeCache: cache, digest: component.PinExecutable(), cfg: c, control: cc, recipes: recipes, endpoints: endpoints, public: ed25519.PublicKey(pub), journal: j, journalDir: jdir, runtimes: map[string]protocol.Runtime{
		"mac-vz": macvz.New(c.macVZConfig()),
		"linux-firecracker": firecracker.New(firecracker.Config{
			StateDir: filepath.Join(c.RuntimeStateDir, "firecracker"), HelperBinary: c.HostHelperPath,
			MaxVMs: c.MaxVMs, MaxDiskGiB: c.MaxDiskGiB, NodeLimits: c.Limits, VMLimits: c.VMLimits,
		}),
	}, guest: func(e protocol.GuestEndpoint) guestAPI { return guest.NewSSH(e) }, sshPool: guest.NewSSHPool(), forwards: map[string]*storage.ForwardSet{}, forwardBoot: map[string]string{}, prepared: map[string]string{}, local: map[string]observed{}, pending: map[string]protocol.OperationResult{}, observations: map[string]protocol.Observation{}, eventsWake: make(chan struct{}, 1)}
	defer a.sshPool.Close()
	if c.Supervisor != nil {
		a.watch.instance = protocol.NewID("agent")
		a.watch.trial = c.Supervisor.Trial != ""
		a.drain.frozen = a.watch.trial
		a.drain.attempt = c.Supervisor.Trial
	}
	if c.Limits != nil {
		a.instanceID = protocol.NewID("agent")
		a.watch.instance = a.instanceID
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
	if pool, ok := a.runtimes[nativeRuntime()].(interface{ Close() error }); ok {
		defer pool.Close()
	}
	for _, r := range a.runtimes {
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		capability := r.Probe(ctx)
		capability.BDSReplica = capability.BDS && c.Volumes.Replica != nil
		if t := capability.Topology; t != nil && capability.NetworkIsolation && (capability.Runtime == "linux-firecracker" || capability.Runtime == "mac-vz") {
			t.EgressModes = []protocol.EgressMode{protocol.EgressModeCreator, protocol.EgressModeRelay, protocol.EgressModeDisabled}
			if a.cfg.EgressPolicy != nil {
				t.EgressModes = append(t.EgressModes, protocol.EgressModeHost)
			}
		}
		a.capabilities = append(a.capabilities, capability)
		cancel()
	}
	storageContext, storageCancel := context.WithCancel(context.Background())
	defer storageCancel()
	a.runContext = storageContext
	if c.DERPRegion != nil || c.DERPMapURL != "" {
		breaker, err := sshconfirm.New()
		if err != nil {
			return err
		}
		a.transport, err = transport.NewServer(ctx, transport.Config{SSHConfirmPolicy: breaker, NodeID: c.Client.NodeID, KeyPath: filepath.Join(c.StateDir, "tailcat-key.json"), Region: c.DERPRegion, DERPMapURL: c.DERPMapURL, GrantPublicKey: a.public, Lookup: a.lookup, Authorize: a.authorize, Exec: a.exec, Terminal: a.terminal, Dial: a.dial, DialSSH: a.dialSSH, ConfirmSSH: a.confirmSSH})
		if err != nil {
			return err
		}
		defer a.transport.Close()
		a.links, err = NewLinkManager(LinkConfig{GrantPublicKey: a.public, StateDir: filepath.Join(c.RuntimeStateDir, "links"), NodeID: c.Client.NodeID, Server: a.transport, Endpoint: a.endpoint, Connection: a.linkConnection, Track: a.trackOutbound})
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
		defer func() {
			a.mu.Lock()
			a.drain.reconciling = true
			a.mu.Unlock()
			cleanupErr = a.cleanupStorage(context.Background(), "AgentShutdown")
		}()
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
	return a.syncLoop(ctx, wake, failures, time.Second)
}

func (a *agent) syncLoop(ctx context.Context, wake chan<- struct{}, failures <-chan error, sshInterval time.Duration) error {
	syncNow := make(chan struct{}, 1)
	if a.transport != nil {
		a.sshDirty = make(chan struct{}, 1)
		a.sshWake = make(chan struct{}, 1)
		go a.watchRevocationEvents(ctx, syncNow)
		go a.syncSSH(ctx, sshInterval)
	}
	tick := time.NewTicker(a.cfg.PollInterval)
	defer tick.Stop()
	var commands <-chan WatchCommand
	if a.cfg.Supervisor != nil {
		commands = a.cfg.Supervisor.Commands
	}
	var refreshSSH bool
	for {
		err := a.sync(ctx)
		if errors.Is(err, context.DeadlineExceeded) {
			// A live events stream can pin a half-open multiplexed connection.
			// Retire the device pool before the next report and command poll.
			a.control.Close()
		}
		if err != nil {
			a.cancelDrain()
			if a.watch.trial {
				var conflict *client.Error
				acquiring := a.cfg.Supervisor.Recovery && a.watch.cycle.Binding.InstanceID == "" && errors.As(err, &conflict) && conflict.Code == "lease_conflict"
				// Start a fresh report/commands/events cycle on transient probe
				// failures, even after binding. The parent owns the original deadline.
				if acquiring || errors.Is(err, errRetryHandover) {
					select {
					case <-ctx.Done():
						return nil
					case <-time.After(time.Second):
						continue
					}
				}
				return err
			}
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
		if refreshSSH && err == nil {
			// The first key creates an SSH target. Refresh the authoritative
			// commands snapshot before waking the single SSH cache owner.
			triggerSync(a.sshWake)
			refreshSSH = false
		}
		select {
		case wake <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return nil
		case cmd := <-commands:
			released, err := a.watchCommand(ctx, cmd)
			if err != nil || released {
				return err
			}
		case err = <-failures:
			return err
		case <-syncNow:
		case <-a.sshDirty:
			// Bound coalescing even under continuous writes. A change during
			// sync remains queued for the next pass. Never block revocations.
			refreshSSH = true
			select {
			case <-ctx.Done():
				return nil
			case <-syncNow:
			case <-time.After(20 * time.Millisecond):
			}
			select {
			case <-a.sshDirty:
			default:
			}
		case <-tick.C:
		}
	}
}
func rotateSortedIDs(ids []string, cursor string) []string {
	if cursor == "" || len(ids) <= 1 {
		return ids
	}
	idx, _ := slices.BinarySearch(ids, cursor)
	if idx == 0 || idx >= len(ids) {
		return ids
	}
	out := make([]string, 0, len(ids))
	out = append(out, ids[idx:]...)
	out = append(out, ids[:idx]...)
	return out
}

func stripObservationListeningPorts(obs protocol.Observation) protocol.Observation {
	if obs.Workload == nil || len(obs.Workload.ListeningPorts) == 0 {
		return obs
	}
	wlCopy := *obs.Workload
	wlCopy.ListeningPorts = nil
	if wlCopy.CredentialSerial == "" && len(wlCopy.Processes) == 0 {
		obs.Workload = nil
	} else {
		obs.Workload = &wlCopy
	}
	return obs
}

func stripObservationProcesses(obs protocol.Observation) protocol.Observation {
	if obs.Workload == nil || len(obs.Workload.Processes) == 0 {
		return obs
	}
	wlCopy := *obs.Workload
	wlCopy.Processes = nil
	if wlCopy.CredentialSerial == "" && len(wlCopy.ListeningPorts) == 0 {
		obs.Workload = nil
	} else {
		obs.Workload = &wlCopy
	}
	return obs
}

func reportHasListeningPorts(r protocol.Report) bool {
	for _, obs := range r.Observations {
		if obs.Workload != nil && len(obs.Workload.ListeningPorts) > 0 {
			return true
		}
	}
	return false
}

func stripReportListeningPorts(r *protocol.Report) {
	for i := range r.Observations {
		r.Observations[i] = stripObservationListeningPorts(r.Observations[i])
	}
}

// isLegacyReportDecodeError matches only the strict DisallowUnknownFields JSON
// decode failure from older control planes ("invalid JSON request" from
// control/server.go readJSON, or a decoder error mentioning "unknown field"),
// never semantic 400 invalid_request errors such as report size or transport
// identity validation failures.
func isLegacyReportDecodeError(api *client.Error) bool {
	if api == nil || api.Status != http.StatusBadRequest || api.Code != "invalid_request" {
		return false
	}
	msg := strings.ToLower(strings.TrimSpace(api.Message))
	return msg == "invalid json request" || strings.Contains(msg, "unknown field")
}

func (a *agent) invalidateStaleLocalBoot(sandboxID, boot string) {
	if sandboxID == "" || boot == "" {
		return
	}
	changed := false
	a.mu.Lock()
	if prev, ok := a.local[sandboxID]; ok && prev.State.BootID != "" && prev.State.BootID != boot {
		prev.State.Ready = false
		prev.State.Reason = "BootIdentityChanged"
		a.local[sandboxID] = prev
		changed = true
	}
	a.mu.Unlock()
	if changed {
		// Advance the sandbox epoch outside a.mu even when no internal bridge
		// table exists so any in-flight guest dial from the previous boot fails
		// its post-dial verification and closes cleanly.
		a.bumpInternalPortEpoch(sandboxID)
	}
}

func (a *agent) verifyLocalBootReady(sandboxID, bootID string) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.refreshed.IsZero() || time.Since(a.refreshed) > policyTTL || (a.cfg.Limits != nil && (!time.Now().Before(a.lease.ExpiresAt) || a.desired.LeaseEpoch != a.lease.Epoch)) {
		return errors.New("node authorization snapshot stale")
	}
	var sb protocol.Sandbox
	for _, b := range a.desired.Sandboxes {
		if b.ID == sandboxID {
			sb = b
			break
		}
	}
	local, ok := a.local[sandboxID]
	if !ok || sb.ID == "" || sb.AccessRevoked || sb.Desired != "running" || sb.Readiness != "ready" ||
		local.Revision != sb.Revision || local.Generation != sb.Generation ||
		!local.State.Ready || local.State.State != "running" ||
		(bootID != "" && (local.State.BootID != bootID || sb.BootID != bootID)) {
		return errors.New("sandbox boot or readiness changed during dial")
	}
	return nil
}

func (a *agent) applyStopStreams() {
	a.mu.Lock()
	a.invalidationEpoch++
	a.cancelDrainLocked()
	a.refreshed = time.Time{}
	a.desired.SupportsRevocationEvents = false
	if a.activeCancel != nil {
		a.activeCancel()
	}
	a.mu.Unlock()
	if a.transport != nil {
		a.transport.CloseActiveStreams()
	}
	if a.sshPool != nil {
		a.sshPool.EvictAll()
	}
}

func (a *agent) buildReport(ctx context.Context) (protocol.Report, map[string]protocol.Observation) {
	rep, sent, _, _ := a.buildReportWithCursors(ctx)
	return rep, sent
}

func (a *agent) buildReportWithCursors(ctx context.Context) (protocol.Report, map[string]protocol.Observation, string, string) {
	a.mu.RLock()
	supportsPorts := a.desired.SupportsListeningPorts
	resCursor := a.resCursor
	obsCursor := a.obsCursor
	r := protocol.Report{
		Capabilities: a.capabilities,
		InstanceID:   a.instanceID,
		LeaseEpoch:   a.lease.Epoch,
	}
	resIDs := make([]string, 0, len(a.pending))
	for id := range a.pending {
		resIDs = append(resIDs, id)
	}
	slices.Sort(resIDs)
	resIDs = rotateSortedIDs(resIDs, resCursor)
	pendingSnap := make(map[string]protocol.OperationResult, len(resIDs))
	for _, id := range resIDs {
		pendingSnap[id] = a.pending[id]
	}
	obsIDs := make([]string, 0, len(a.observations))
	for id := range a.observations {
		obsIDs = append(obsIDs, id)
	}
	slices.Sort(obsIDs)
	obsIDs = rotateSortedIDs(obsIDs, obsCursor)
	allObs := make(map[string]protocol.Observation, len(obsIDs))
	for _, id := range obsIDs {
		allObs[id] = a.observations[id]
	}
	a.mu.RUnlock()

	r.Status = a.nodeStatus(ctx)
	a.reportM2(ctx, r.Status)
	if a.transport != nil {
		r.Address = a.transport.Address()
		r.PeerKey = a.transport.PeerKey()
	}

	// Ensure base report alone always fits inside maxAgentReportBytes.
	if raw, err := json.Marshal(r); err != nil || len(raw) > maxAgentReportBytes {
		if r.Status != nil {
			statusCopy := *r.Status
			statusCopy.WarmPool = nil
			statusCopy.TransportPath = nil
			r.Status = &statusCopy
			if raw2, err2 := json.Marshal(r); err2 != nil || len(raw2) > maxAgentReportBytes {
				r.Status = nil
			}
		}
	}

	maxRes := min(len(resIDs), 100)
	maxObs := min(len(obsIDs), 1000)
	r.Results = make([]protocol.OperationResult, 0, maxRes)
	for _, id := range resIDs[:maxRes] {
		r.Results = append(r.Results, pendingSnap[id])
	}
	nextResCursor := ""
	if maxRes < len(resIDs) {
		nextResCursor = resIDs[maxRes]
	}

	sentObs := make(map[string]protocol.Observation, maxObs)
	r.Observations = make([]protocol.Observation, 0, maxObs)
	for _, id := range obsIDs[:maxObs] {
		orig := allObs[id]
		item := orig
		if !supportsPorts {
			item = stripObservationListeningPorts(item)
		}
		r.Observations = append(r.Observations, item)
		sentObs[id] = orig
	}
	nextObsCursor := ""
	if maxObs < len(obsIDs) {
		nextObsCursor = obsIDs[maxObs]
	}

	if raw, err := json.Marshal(r); err == nil && len(raw) <= maxAgentReportBytes {
		return r, sentObs, nextResCursor, nextObsCursor
	}

	// Pass 1: drop optional ListeningPorts while preserving lifecycle, processes and credentials.
	stripReportListeningPorts(&r)
	if raw, err := json.Marshal(r); err == nil && len(raw) <= maxAgentReportBytes {
		return r, sentObs, nextResCursor, nextObsCursor
	}

	// Pass 2: strictly pack results and observations within maxAgentReportBytes
	// (no exceptions even for the first item) while advancing cursors fairly.
	base := r
	base.Results = nil
	base.Observations = nil
	baseRaw, err := json.Marshal(base)
	used := len(baseRaw)
	if err != nil {
		used = maxAgentReportBytes
	}

	keptRes := make([]protocol.OperationResult, 0, maxRes)
	nextResCursor = ""
	resOverhead := len(`,"results":[]`)
	for i, id := range resIDs[:maxRes] {
		res := pendingSnap[id]
		itemRaw, merr := json.Marshal(res)
		if merr != nil {
			continue
		}
		extra := len(itemRaw)
		if len(keptRes) == 0 {
			extra += resOverhead
		} else {
			extra++ // comma
		}
		if used+extra > maxAgentReportBytes {
			if len(keptRes) > 0 {
				nextResCursor = id
				break
			}
			// Even the first result alone exceeds the hard cap; advance past it
			// so subsequent results are not starved forever.
			if i+1 < len(resIDs) {
				nextResCursor = resIDs[i+1]
			}
			continue
		}
		used += extra
		keptRes = append(keptRes, res)
		if i+1 == maxRes && maxRes < len(resIDs) {
			nextResCursor = resIDs[maxRes]
		}
	}
	r.Results = keptRes

	keptObs := make([]protocol.Observation, 0, maxObs)
	keptSent := make(map[string]protocol.Observation, maxObs)
	nextObsCursor = ""
	obsOverhead := len(`,"observations":[]`)
	for i, id := range obsIDs[:maxObs] {
		orig := allObs[id]
		item := stripObservationListeningPorts(orig)
		itemRaw, merr := json.Marshal(item)
		if merr != nil {
			continue
		}
		extra := len(itemRaw)
		if len(keptObs) == 0 {
			extra += obsOverhead
		} else {
			extra++ // comma
		}
		if used+extra > maxAgentReportBytes && len(keptObs) == 0 {
			// Try stripping optional process list for an oversized single observation
			// while keeping lifecycle state and credential serial intact.
			trimmed := stripObservationProcesses(item)
			if trimmedRaw, terr := json.Marshal(trimmed); terr == nil {
				item = trimmed
				itemRaw = trimmedRaw
				extra = len(itemRaw) + obsOverhead
			}
		}
		if used+extra > maxAgentReportBytes {
			if len(keptObs) > 0 {
				nextObsCursor = id
				break
			}
			if i+1 < len(obsIDs) {
				nextObsCursor = obsIDs[i+1]
			}
			continue
		}
		used += extra
		keptObs = append(keptObs, item)
		keptSent[id] = orig
		if i+1 == maxObs && maxObs < len(obsIDs) {
			nextObsCursor = obsIDs[maxObs]
		}
	}
	r.Observations = keptObs

	// Final hard-cap guard against exact serialized size.
	for {
		raw, merr := json.Marshal(r)
		if merr == nil && len(raw) <= maxAgentReportBytes {
			break
		}
		if len(r.Observations) > 0 {
			dropped := r.Observations[len(r.Observations)-1]
			r.Observations = r.Observations[:len(r.Observations)-1]
			delete(keptSent, dropped.SandboxID)
			nextObsCursor = dropped.SandboxID
			continue
		}
		if len(r.Results) > 0 {
			dropped := r.Results[len(r.Results)-1]
			r.Results = r.Results[:len(r.Results)-1]
			nextResCursor = dropped.OperationID
			continue
		}
		break
	}
	return r, keptSent, nextResCursor, nextObsCursor
}

func (a *agent) sync(ctx context.Context) error {
	diag.Mark(ctx, "sync")
	a.mu.RLock()
	startEpoch := a.invalidationEpoch
	settlingPool := a.drain.resume != nil && !a.drain.settled()
	a.mu.RUnlock()
	if a.cfg.Limits != nil {
		if err := a.maintainIdentity(ctx); err != nil {
			return err
		}
	}
	r, sentObs, nextResCursor, nextObsCursor := a.buildReportWithCursors(ctx)
	reportStarted := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	var receipt protocol.ReportReceipt
	var response any
	if a.cfg.Supervisor != nil {
		response = &receipt
	}
	err := a.control.Do(reqCtx, "POST", "/v1/nodes/self/reports", r, response, "")
	cancel()
	if err != nil {
		// Strict older controls reject unknown optional fields. Retry once on
		// decode failure only. Never strip teardown evidence.
		var api *client.Error
		if errors.As(err, &api) && isLegacyReportDecodeError(api) && (stripLeaseCapability(&r) || reportHasListeningPorts(r)) {
			if reportHasListeningPorts(r) {
				a.mu.Lock()
				a.desired.SupportsListeningPorts = false
				a.mu.Unlock()
				stripReportListeningPorts(&r)
			}
			reportStarted = time.Now()
			reqCtx, cancel = context.WithTimeout(ctx, 12*time.Second)
			err = a.control.Do(reqCtx, "POST", "/v1/nodes/self/reports", r, response, "")
			cancel()
		}
		if err != nil {
			return err
		}
	}
	cycle := a.cycle(r, receipt)
	if a.cfg.Supervisor != nil && !cycle.ReceiptMatches() {
		if a.watch.trial || !receipt.Accepted || receipt.NodeID != "" || receipt.InstanceID != "" || receipt.LeaseEpoch != 0 {
			return errors.New("report was not acknowledged for this process")
		}
		// A pre-handover control service only returns accepted. Keep the old
		// generation serving but never authorize a drain from that response.
		a.cancelDrain()
		cycle.Binding.AttemptID = ""
	}
	a.sampleDrain(ctx, r.Status, settlingPool)
	a.mu.Lock()
	if a.cfg.Limits != nil && a.invalidationEpoch == startEpoch {
		a.lease.ExpiresAt = reportStarted.Add(25 * time.Second)
		diag.Mark(ctx, "lease")
	}
	for _, v := range r.Results {
		if a.pending[v.OperationID] == v {
			delete(a.pending, v.OperationID)
		}
	}
	for id, orig := range sentObs {
		if a.observations[id] == orig {
			delete(a.observations, id)
		}
	}
	a.resCursor = nextResCursor
	a.obsCursor = nextObsCursor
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
	if a.invalidationEpoch != startEpoch {
		a.mu.Unlock()
		return errors.New("commands snapshot superseded by node invalidation")
	}
	for _, b := range d.Sandboxes {
		if b.WorkDiskPolicy == protocol.Ephemeral && b.LeasePhase == protocol.LeaseTearingDown && b.AccessRevoked {
			for _, old := range a.desired.Sandboxes {
				if old.ID == b.ID && !old.AccessRevoked {
					a.invalidationEpoch++
					break
				}
			}
		}
	}
	a.desired = d
	a.refreshed = time.Now()
	diag.Mark(ctx, "sync_applied")
	if a.drain.resume != nil && !a.userIdleLocked() {
		a.cancelDrainLocked()
	}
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
	if d.SupportsRevocationEvents {
		a.notifyEventsWake()
	}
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
	if d.SupportsComponentStatusV1 && a.digest != nil {
		a.reporter.Try(ctx, a.cfg.Client, a.sendComponents)
	}
	return a.watchSync(ctx, d, cycle)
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

// A startup is bound to one writer reservation. Cleanup may outlive its
// retirement, but must never follow a transition to a different writer.
func writerCompatible(action string, previous, next uint64) bool {
	return previous == next || (action != "create" && action != "start" && next == 0)
}

func (a *agent) current(c protocol.Command) bool {
	d, fresh := a.snapshot()
	if !fresh {
		return false
	}
	for _, v := range d.Commands {
		if v.Operation.ID == c.Operation.ID && v.Sandbox.Revision == c.Sandbox.Revision && v.Sandbox.Generation == c.Sandbox.Generation &&
			v.Sandbox.LeaseID == c.Sandbox.LeaseID && v.Sandbox.WorkDiskPolicy == c.Sandbox.WorkDiskPolicy &&
			v.Operation.Action == c.Operation.Action && v.Sandbox.ID == c.Sandbox.ID && v.Sandbox.VolumeID == c.Sandbox.VolumeID && v.Sandbox.VolumeDurability.Normalized() == c.Sandbox.VolumeDurability.Normalized() &&
			writerCompatible(c.Operation.Action, c.Sandbox.VolumeWriterEpoch, v.Sandbox.VolumeWriterEpoch) && v.ResizeRecoveryOnly == c.ResizeRecoveryOnly {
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
		// During a new lease the report can publish our listener before
		// GET commands returns. Never wait on invalidated or expired policy.
		if a.cfg.Limits != nil && a.refreshed.IsZero() && a.invalidationEpoch == 0 && !a.drain.frozen &&
			a.lease.Epoch > 0 && a.lease.InstanceID == a.instanceID && time.Now().Before(a.lease.ExpiresAt) && a.desired.LeaseEpoch != a.lease.Epoch {
			diag.Mark(ctx, "sync_pending")
			return sb, svc, &transport.PendingSnapshot{Project: a.cfg.Client.Project, Epoch: a.lease.Epoch}
		}
		diag.Mark(ctx, "snapshot_stale")
		return sb, svc, errors.New("node authorization snapshot stale")
	}
	for _, b := range a.desired.Sandboxes {
		if b.ID == id {
			sb = b
			break
		}
	}
	local, ok := a.local[id]
	diag.Mark(ctx, "lookup")
	if sb.ID == "" || sb.AccessRevoked || sb.Readiness != "ready" || sb.Desired != "running" {
		diag.Mark(ctx, "sandbox_denied")
		return sb, svc, errors.New("sandbox is not locally ready")
	}
	if !ok && sb.Observed == "running" && service == "" {
		diag.Mark(ctx, "reconcile_pending")
		return sb, svc, transport.ErrReconcilePending
	}
	if !ok || local.Revision != sb.Revision || local.Generation != sb.Generation || !local.State.Ready || local.State.State != "running" || local.State.BootID != sb.BootID {
		diag.Mark(ctx, "runtime_denied")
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
	if g.Action != "node-probe" {
		done, err := a.begin(handshake)
		if err != nil {
			return err
		}
		defer done()
	} else if strings.HasPrefix(g.Actor, protocol.HandoverProbeActor) {
		if err := a.consumeProbe(g); err != nil {
			return err
		}
	}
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
	if g.Action == protocol.ActionSSHTunnel {
		if !g.ValidSSHScope() || !d.SupportsSSHAccessV1 || !d.SupportsRevocationEvents || !slices.Contains(d.SSHTargets, g.TargetSandboxID) {
			return errors.New("SSH unavailable")
		}
		if err := a.verifyLocalBootReady(g.TargetSandboxID, g.TargetBootID); err != nil {
			return err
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
		if _, err := a.beginGuestPortDial(sb.ID, sb.BootID, g.TargetPort); err != nil {
			return err
		}
	}
	if g.Action == "connect" && g.ServiceID != "" {
		sb, svc, err := a.lookup(ctx, g.TargetSandboxID, g.ServiceID)
		if err != nil {
			return err
		}
		if protocol.IsBlockedGuestPort(svc.Port, sb.NetworkPolicy) {
			return errors.New("service target port is reserved or internal")
		}
		if _, err := a.beginGuestPortDial(sb.ID, sb.BootID, svc.Port); err != nil {
			return err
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
	done, err := a.begin(stream)
	if err != nil {
		return protocol.ExecResult{State: "unknown", ExitCode: -1}, err
	}
	defer done()
	ep, err := a.endpoint(ctx, b.ID)
	if err != nil {
		return protocol.ExecResult{State: "unknown", ExitCode: -1}, err
	}
	if a.usesEgressProxy(b) {
		r.Env = egressEnvironment(r.Env)
	}
	diag.Mark(ctx, "ssh")
	return a.guest(ep).Run(ctx, r)
}
func (a *agent) dial(ctx context.Context, b protocol.Sandbox, s protocol.Service) (net.Conn, error) {
	return a.trackDial(func() (net.Conn, error) { return a.dialGuest(ctx, b, s) })
}
func (a *agent) dialGuest(ctx context.Context, b protocol.Sandbox, s protocol.Service) (net.Conn, error) {
	if _, fresh := a.snapshot(); !fresh {
		return nil, errors.New("node authorization snapshot stale")
	}
	if protocol.IsBlockedGuestPort(s.Port, b.NetworkPolicy) {
		return nil, errors.New("target port is reserved and cannot be forwarded")
	}
	epoch, err := a.beginGuestPortDial(b.ID, b.BootID, s.Port)
	if err != nil {
		return nil, err
	}
	ep, err := a.endpoint(ctx, b.ID)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	if a.sshPool != nil {
		conn, err = a.sshPool.DialGuest(ctx, b.ID, b.BootID, ep, s.Port)
	} else {
		conn, err = a.guest(ep).DialGuest(ctx, s.Port)
	}
	if err != nil {
		return nil, err
	}
	if err := a.verifyGuestPortDial(b.ID, b.BootID, s.Port, epoch); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := a.verifyLocalBootReady(b.ID, b.BootID); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
func (a *agent) terminal(ctx context.Context, b protocol.Sandbox, r protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
	done, err := a.begin(stream)
	if err != nil {
		return protocol.ExecResult{State: "unknown", ExitCode: -1}, err
	}
	defer done()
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
