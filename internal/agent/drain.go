package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const idleWindow = 30 * time.Second

var errDraining = errors.New("node draining, retry later")

type activity int

const (
	stream activity = iota
	outbound
	operation
	handshake
)

// a.mu is the single admission lock for the runtime, queued results, stream
// callbacks and the transition to frozen. No waits or RPCs under that lock.
type drainState struct {
	counts              [4]int
	attempt             string
	expires             time.Time
	since               time.Time
	frozen, reconciling bool
	settled             func() bool
	resume              func()
	status              *protocol.NodeStatus
	poolBusy            bool
	overflow            int
	settlement          bool
	host, releasing     bool
	consumedProbes      []string
}

func (a *agent) begin(kind activity) (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.drain.frozen {
		return nil, errDraining
	}
	if a.drain.resume != nil || !a.drain.since.IsZero() {
		a.cancelDrainLocked()
	}
	a.drain.counts[kind]++
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.drain.counts[kind]--
	}), nil
}

type trackedConn struct {
	net.Conn
	done func()
}

func (c *trackedConn) Close() error { defer c.done(); return c.Conn.Close() }
func (c *trackedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

func (a *agent) trackDial(dial func() (net.Conn, error)) (net.Conn, error) {
	return a.dialTracked(stream, dial)
}

func (a *agent) trackOutbound(dial func() (net.Conn, error)) (net.Conn, error) {
	return a.dialTracked(outbound, dial)
}

func (a *agent) dialTracked(kind activity, dial func() (net.Conn, error)) (net.Conn, error) {
	finish, err := a.begin(handshake)
	if err != nil {
		return nil, err
	}
	defer finish()
	c, err := dial()
	if err != nil {
		return nil, err
	}
	done, err := a.begin(kind)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &trackedConn{c, done}, nil
}

type trackedListener struct {
	net.Listener
	agent *agent
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	done, err := l.agent.begin(outbound)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &trackedConn{c, done}, nil
}

func (a *agent) beginReconcile() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := &a.drain
	if d.frozen {
		return false
	}
	// Once a complete idle snapshot is being timed, avoid manufacturing
	// periodic inspection work. A changed inventory cancels the drain first.
	if d.resume != nil || !d.since.IsZero() {
		if a.userIdleLocked() {
			return false
		}
		a.cancelDrainLocked()
	}
	d.reconciling = true
	return true
}
func (a *agent) endReconcile() {
	a.mu.Lock()
	a.drain.reconciling = false
	a.mu.Unlock()
}

// The reconciler is the sole writer of journal, bridge and mount maps. It
// publishes ownership before touching them. Never race it or wait for a
// potentially slow guest to reply on the control/SSH paths.
func (a *agent) blockersLocked() []string { return a.drainBlockersLocked(true) }

func (a *agent) drainBlockersLocked(includePool bool) []string {
	var out []string
	add := func(reason string) {
		if !slices.Contains(out, reason) {
			out = append(out, reason)
		}
	}
	d := &a.drain
	if d.reconciling || a.activeID != "" {
		add("busy")
	}
	if d.host {
		add("virtiofs")
	}
	if d.settlement {
		add("snapshot")
	}
	if !d.reconciling {
		if a.links != nil && len(a.links.links) > 0 {
			add("link")
		}
		if len(a.egress) > 0 {
			add("egress")
		}
		if len(a.forwards) > 0 || len(a.forwardBoot) > 0 || len(a.prepared) > 0 {
			add("juicefs")
		}
		for _, sb := range a.journal.Sandboxes {
			if hostProfiles(sb.Profiles) {
				add("virtiofs")
			} else if len(sb.Sandbox.Mounts) > 0 || len(sb.Profiles) > 0 {
				add("juicefs")
			}
		}
		for _, op := range a.journal.Operations {
			if op.Result == nil || op.Result.State != "succeeded" && op.Result.State != "failed" {
				add("busy")
			}
		}
	}
	if d.status != nil {
		if d.status.Capacity.RunningVMs != 0 {
			add("running")
		}
		if d.status.Capacity.ReservedVMs != 0 {
			add("reserved")
		}
		legacy := a.cfg.Limits == nil && d.status.Phase == "notready" && d.status.NodeCapabilities != nil
		lifecycleOnly := a.transport == nil && d.status.NodeCapabilities != nil && d.status.Phase == "blocked" && d.status.Reason == transportDisabled
		// Discarding a blank takes the native capacity lock. Keep the
		// existing pause across that sample, but never start the idle timer
		// or freeze without a new, complete capacity reading.
		waitingForPool := !includePool && d.resume != nil && d.poolBusy
		if d.status.Phase != "ready" && !legacy && !lifecycleOnly && !waitingForPool {
			add("unverified")
		}
		if includePool && d.status.WarmPool != nil {
			for _, b := range d.status.WarmPool.Buckets {
				if b.Ready > 0 {
					add("running")
				}
				if b.Warming > 0 {
					add("busy")
				}
			}
		}
	} else if a.cfg.Supervisor != nil {
		add("unverified")
	}
	if includePool && d.settled != nil && !d.settled() {
		add("busy")
	}
	if len(a.desired.Commands) > 0 || len(a.desired.Credentials) > 0 || len(a.desired.Processes) > 0 {
		add("busy")
	}
	for _, l := range a.desired.Links {
		if !l.Revoked {
			add("link")
		}
	}
	for _, sb := range a.desired.Sandboxes {
		if len(sb.Mounts) > 0 {
			add("mount")
		}
		if !stopped(sb.Observed) || !stopped(sb.Desired) {
			add("busy")
		}
		if !d.frozen {
			local, ok := a.local[sb.ID]
			if !ok || local.Generation != sb.Generation || local.Revision != sb.Revision {
				add("unverified")
			}
		}
	}
	for _, v := range a.local {
		if !stopped(v.State.State) {
			add("busy")
		}
	}
	slices.Sort(out)
	return out
}
func stopped(s string) bool { return s == "stopped" || s == "absent" || s == "deleted" }

func (a *agent) activityLocked() (streams, ops, pending, results int) {
	d := &a.drain
	streams = d.counts[stream]
	if a.transport != nil {
		streams = max(streams, a.transport.Active())
	}
	// Inbound callbacks and transport.Active may describe the same stream.
	// Outbound links and proxy sockets are never in the transport server.
	streams += d.counts[outbound]
	ops = d.counts[operation]
	if d.reconciling || a.activeID != "" {
		ops++
	}
	return streams, ops, d.counts[handshake], len(a.pending) + d.overflow
}

// Both native runtime adapters report tenant capacity separately from
// unclaimed blanks. Never subtract warm counts from running or reserved VMs.
func (a *agent) userIdleLocked() bool { return a.idleLocked(false) }
func (a *agent) quietLocked() bool    { return a.idleLocked(true) }
func (a *agent) idleLocked(includePool bool) bool {
	streams, ops, pending, results := a.activityLocked()
	return streams+ops+pending+results == 0 && len(a.observations) == 0 && len(a.drainBlockersLocked(includePool)) == 0
}
func (a *agent) updateActivity(v *component.Status) {
	streams, ops, pending, results := a.activityLocked()
	v.ActiveStreams, v.InflightOps = streams, ops+pending+results
	v.StorageBlockers = a.blockersLocked()
	switch {
	case a.watch.trial:
		v.UpdatePhase = "checking"
	case a.drain.frozen || a.drain.resume != nil || !a.drain.since.IsZero():
		v.UpdatePhase = "draining"
	case a.drain.attempt != "":
		v.UpdatePhase = "waiting"
	case a.cfg.Supervisor != nil:
		v.UpdatePhase = "idle"
	}
}

// Called by the sync owner only, after the report transport has settled.
func (a *agent) sampleDrain(ctx context.Context, status *protocol.NodeStatus, settlingPool bool) {
	// The shutdown path also checks local runtime ownership. A removed
	// profile must not conceal a still-pinned virtiofs device.
	a.mu.RLock()
	var saved []protocol.Sandbox
	if !a.drain.reconciling {
		for _, v := range a.journal.Sandboxes {
			saved = append(saved, v.Sandbox)
		}
	}
	a.mu.RUnlock()
	var host bool
	for _, b := range saved {
		if rt, ok := a.runtimes[b.Runtime].(hostStorageRuntime); ok {
			if owned, err := rt.CheckHostStorage(ctx, b); owned || err != nil && !errors.Is(err, os.ErrNotExist) {
				host = true
				break
			}
		}
	}
	if status != nil && status.WarmPool == nil {
		if pool, ok := a.runtimes[nativeRuntime()].(protocol.WarmPoolRuntime); ok {
			view := pool.WarmPoolStatus(ctx)
			status.WarmPool = &view
		}
	}
	var overflow int
	if rt := a.reportBudgetTransport(); rt != nil {
		rt.mu.Lock()
		overflow = len(rt.pendingOverflow) + len(rt.obsOverflow)
		rt.mu.Unlock()
	}
	var settlement bool
	if a.journalDir != "" {
		_, e := os.Lstat(filepath.Join(a.journalDir, pendingSettlementFile))
		settlement = !errors.Is(e, os.ErrNotExist)
	}
	a.mu.Lock()
	a.drain.status, a.drain.overflow, a.drain.settlement, a.drain.host = status, overflow, settlement, host
	a.drain.poolBusy = settlingPool && status != nil && status.Phase == "busy"
	if a.drain.resume != nil && !a.userIdleLocked() {
		a.cancelDrainLocked()
	}
	a.mu.Unlock()
}

func (a *agent) cancelDrainLocked() {
	d := &a.drain
	if a.watch.trial || d.releasing {
		return
	}
	if d.resume != nil {
		d.resume()
	}
	d.resume, d.settled = nil, nil
	d.poolBusy = false
	d.attempt, d.since, d.expires, d.frozen = "", time.Time{}, time.Time{}, false
}
func (a *agent) cancelDrain() {
	a.mu.Lock()
	a.cancelDrainLocked()
	a.mu.Unlock()
}

func (a *agent) requestDrain(attempt string, expires time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelDrainLocked()
	if a.watch.trial || attempt == "" || a.cfg.UpdateMode != component.Security && a.cfg.UpdateMode != component.AutoMinor {
		return
	}
	a.drain.attempt, a.drain.expires = attempt, expires
}

func (a *agent) validDrainLocked(now time.Time) bool {
	d := &a.drain
	return d.attempt != "" && now.Before(d.expires) && (a.cfg.UpdateMode == component.Security || a.cfg.UpdateMode == component.AutoMinor) && !a.refreshed.IsZero() && now.Sub(a.refreshed) < policyTTL && (a.cfg.Limits == nil || a.lease.Epoch > 0 && a.lease.Epoch == a.desired.LeaseEpoch && a.lease.ExpiresAt.Sub(now) > 5*time.Second)
}

// Readiness and the final admission latch are one critical section. The
// same method is called again immediately before planned release.
func (a *agent) freezeIfIdle(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.freezeIfIdleLocked(now)
}

func (a *agent) beginRelease(attempt string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := &a.drain
	if !d.frozen || d.attempt != attempt || !a.freezeIfIdleLocked(time.Now()) {
		return false
	}
	// Lease invalidation may wake the concurrent long poll during the CAS.
	// It must not re-open admission or restart builders during shutdown.
	d.releasing = true
	return true
}

func (a *agent) freezeIfIdleLocked(now time.Time) bool {
	d := &a.drain
	if !a.validDrainLocked(now) {
		a.cancelDrainLocked()
		return false
	}
	if !a.userIdleLocked() {
		if d.resume != nil || !d.since.IsZero() || d.frozen {
			a.cancelDrainLocked()
		}
		return false
	}
	if d.settled == nil {
		if p, ok := a.runtimes[nativeRuntime()].(interface{ PauseWarmPool() (func() bool, func()) }); ok {
			d.settled, d.resume = p.PauseWarmPool()
		} else if a.cfg.WarmPoolConfig != "" {
			return false
		}
	}
	if !a.quietLocked() {
		if !d.since.IsZero() || d.frozen {
			a.cancelDrainLocked()
		}
		return false
	}
	if d.since.IsZero() {
		d.since = now
	}
	if now.Sub(d.since) < idleWindow {
		return false
	}
	d.frozen = true
	return true
}

func (a *agent) consumeProbe(g protocol.Grant) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.watch.trial || a.instanceID == "" || g.Actor != protocol.HandoverProbeActor+a.instanceID || g.Project != a.cfg.Client.Project || g.TargetNodeID != a.cfg.Client.NodeID || g.TargetLeaseEpoch != a.lease.Epoch || !protocol.ValidID(g.ProbeNonce) || len(a.drain.consumedProbes) >= protocol.MaxHandoverProbes || slices.Contains(a.drain.consumedProbes, g.ProbeNonce) {
		return errDraining
	}
	a.drain.consumedProbes = append(a.drain.consumedProbes, g.ProbeNonce)
	return nil
}
