package agent

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

func drainFixture(t *testing.T) (*agent, *fakeRuntime, time.Time) {
	a, rt, _, _ := fixture(t)
	a.cfg.UpdateMode = component.Security
	a.cfg.Supervisor = &Supervisor{}
	a.desired = protocol.Desired{SupportsComponentStatusV1: true}
	a.drain.status = &protocol.NodeStatus{Phase: "ready"}
	now := time.Now()
	a.requestDrain("attempt", now.Add(2*time.Minute))
	return a, rt, now
}
func TestDrainWaitingNeverCleansUp(t *testing.T) {
	for name, setup := range map[string]func(*agent){
		"virtiofs": func(a *agent) {
			a.journal.Sandboxes["vm"] = savedSandbox{Profiles: []protocol.StorageProfile{{MetaURL: "host-readonly://dataset"}}}
		},
		"juicefs": func(a *agent) { a.prepared["vm"] = "boot" },
		"mount": func(a *agent) {
			a.desired.Sandboxes = []protocol.Sandbox{{Mounts: []protocol.Mount{{Dataset: "data"}}}}
		},
		"egress":     func(a *agent) { a.egress = map[string]*egressSession{"vm": {}} },
		"link":       func(a *agent) { a.desired.Links = []protocol.Link{{ID: "link"}} },
		"running":    func(a *agent) { a.drain.status.Capacity.RunningVMs = 1 },
		"reserved":   func(a *agent) { a.drain.status.Capacity.ReservedVMs = 1 },
		"busy":       func(a *agent) { a.local["vm"] = observed{State: protocol.RuntimeState{State: "starting"}} },
		"unverified": func(a *agent) { a.drain.status = nil },
		"snapshot":   func(a *agent) { a.drain.settlement = true },
		"reconcile":  func(a *agent) { a.beginReconcile() },
		"result":     func(a *agent) { a.pending["op"] = protocol.OperationResult{State: "succeeded"} },
		"overflow":   func(a *agent) { a.drain.overflow = 1 },
		"claim":      func(a *agent) { a.drain.settled = func() bool { return false } },
	} {
		t.Run(name, func(t *testing.T) {
			a, rt, now := drainFixture(t)
			setup(a)
			for _, delta := range []time.Duration{0, 45 * time.Second} {
				a.refreshed = now.Add(delta)
				if a.freezeIfIdle(a.refreshed) || a.drain.frozen || rt.stops != 0 {
					t.Fatal("unsafe drain")
				}
			}
			v := a.componentSnapshot()
			if v.UpdatePhase != "waiting" || len(v.StorageBlockers)+v.InflightOps == 0 {
				t.Fatal(v)
			}
			switch name {
			case "reconcile", "result", "overflow", "claim":
			default:
				if !slices.Contains(v.StorageBlockers, name) {
					t.Error(v.StorageBlockers)
				}
			}
		})
	}
}

func TestDrainLatchAndCancellation(t *testing.T) {
	a, _, now := drainFixture(t)
	check := func(delta time.Duration, want bool) {
		t.Helper()
		a.refreshed = now.Add(delta)
		if a.freezeIfIdle(a.refreshed) != want {
			t.Fatal("wrong latch", delta)
		}
	}
	check(0, false)
	check(idleWindow-time.Nanosecond, false)
	left, right := net.Pipe()
	defer right.Close()
	conn, err := a.trackDial(func() (net.Conn, error) { return left, nil })
	if err != nil {
		t.Fatal(err)
	}
	if a.componentSnapshot().ActiveStreams != 1 {
		t.Fatal("untracked forwarding stream")
	}
	check(35*time.Second, false)
	go func() { _, _ = right.Write([]byte{7}) }()
	var buf [1]byte
	if _, e := conn.Read(buf[:]); e != nil || buf[0] != 7 {
		t.Fatal("old stream terminated")
	}
	conn.Close()
	conn.Close()
	if a.drain.attempt != "" {
		t.Fatal("activity did not cancel drain")
	}
	a.requestDrain("attempt", now.Add(2*time.Minute))
	check(36*time.Second, false)
	check(65*time.Second, false)
	check(66*time.Second, true)
	for _, action := range []string{"exec", "connect", "port-forward", protocol.ActionSSHTunnel} {
		if !errors.Is(a.authorize(t.Context(), protocol.Grant{ID: "issued-before-drain", Project: "poc", Action: action}), errDraining) {
			t.Fatal("old grant accepted", action)
		}
	}
	if _, err := a.dial(t.Context(), protocol.Sandbox{}, protocol.Service{}); !errors.Is(err, errDraining) {
		t.Fatal(err)
	}
	if _, err := a.dialSSH(t.Context(), protocol.Sandbox{}, protocol.Grant{}, protocol.SSHProjection{}); !errors.Is(err, errDraining) {
		t.Fatal(err)
	}
	if _, err := a.terminal(t.Context(), protocol.Sandbox{}, protocol.TerminalRequest{}, nil, nil); !errors.Is(err, errDraining) {
		t.Fatal(err)
	}
	if _, err := a.exec(t.Context(), protocol.Sandbox{}, protocol.ExecRequest{}); !errors.Is(err, errDraining) {
		t.Fatal(err)
	}
	if err := a.authorize(t.Context(), protocol.Grant{Action: "node-probe", Project: "poc"}); err != nil {
		t.Fatal("maintenance rejected", err)
	}
	if a.beginReconcile() {
		t.Fatal("reconcile crossed barrier")
	}
	a.drain.status.Capacity.ReservedVMs++
	check(67*time.Second, false)
	if a.drain.frozen || a.drain.attempt != "" {
		t.Fatal("did not reopen on a new blocker")
	}
	for _, mode := range []component.Mode{component.Notify, component.Off} {
		a.cfg.UpdateMode = mode
		a.requestDrain("attempt", now.Add(time.Hour))
		if a.drain.attempt != "" {
			t.Fatal(mode)
		}
	}
}

type busyExec struct {
	*fakeGuest
	started, release chan struct{}
}

func (g *busyExec) Run(context.Context, protocol.ExecRequest) (protocol.ExecResult, error) {
	close(g.started)
	<-g.release
	return protocol.ExecResult{}, nil
}
func TestDrainTracksExecAndDial(t *testing.T) {
	a, _, fg, c := fixture(t)
	g := &busyExec{fg, make(chan struct{}), make(chan struct{})}
	a.guest = func(protocol.GuestEndpoint) guestAPI { return g }
	done := make(chan struct{})
	go func() { defer close(done); _, _ = a.exec(t.Context(), c.Sandbox, protocol.ExecRequest{}) }()
	<-g.started
	a.mu.Lock()
	a.desired = protocol.Desired{SupportsComponentStatusV1: true}
	a.cfg.UpdateMode = component.AutoMinor
	a.mu.Unlock()
	now := time.Now()
	a.requestDrain("attempt", now.Add(time.Minute))
	if a.componentSnapshot().ActiveStreams != 1 || a.freezeIfIdle(now) {
		t.Fatal("exec escaped accounting")
	}
	close(g.release)
	<-done
	if _, err := a.trackDial(func() (net.Conn, error) {
		if a.drain.counts[handshake] != 1 || a.freezeIfIdle(now) {
			t.Fatal("untracked handshake")
		}
		return nil, context.Canceled
	}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !a.quietLocked() {
		t.Fatal("leaked reservation")
	}
}

func TestDrainRejectsProbeReplayAndInvalidReceipt(t *testing.T) {
	a, _, _ := drainFixture(t)
	limits := protocol.DefaultNodeLimits()
	a.cfg.Limits = &limits
	a.watch.trial = true
	a.instanceID = "new-agent"
	a.lease = protocol.NodeLease{Epoch: 4, InstanceID: a.instanceID, ExpiresAt: time.Now().Add(time.Minute)}
	a.desired.LeaseEpoch = 4
	grant := protocol.Grant{Project: "poc", TargetNodeID: "node-test", Action: "node-probe", Actor: protocol.HandoverProbeActor + a.instanceID, ProbeNonce: "probe-fresh", TargetLeaseEpoch: 4}
	for _, bad := range []string{"project", "node", "instance", "epoch"} {
		g := grant
		switch bad {
		case "project":
			g.Project = "other"
		case "node":
			g.TargetNodeID = "other"
		case "instance":
			g.Actor = protocol.HandoverProbeActor + "other"
		case "epoch":
			g.TargetLeaseEpoch--
		}
		if a.authorize(t.Context(), g) == nil {
			t.Fatal("accepted", bad)
		}
	}
	if a.authorize(t.Context(), grant) != nil || a.authorize(t.Context(), grant) == nil {
		t.Fatal("probe is not single-use")
	}
	if (upgrader.AgentCycle{Receipt: protocol.ReportReceipt{Accepted: true}}).Valid() {
		t.Fatal("accepted bare HTTP acknowledgment")
	}
}

func TestDrainPinnedHostRecipeAndReleaseRace(t *testing.T) {
	a, rt, now := drainFixture(t)
	a.runtimes["mac-vz"] = &hostRuntime{fakeRuntime: rt}
	a.journal.Sandboxes["vm"] = savedSandbox{Sandbox: protocol.Sandbox{ID: "vm", Runtime: "mac-vz"}}
	a.sampleDrain(t.Context(), a.drain.status)
	if !slices.Contains(a.componentSnapshot().StorageBlockers, "virtiofs") || a.freezeIfIdle(now) || rt.stops != 0 {
		t.Fatal("pinned runtime share missed")
	}
	delete(a.journal.Sandboxes, "vm")
	a.sampleDrain(t.Context(), a.drain.status)
	a.drain.since = now.Add(-idleWindow)
	if !a.freezeIfIdle(now) || !a.beginRelease("attempt") {
		t.Fatal("release not latched")
	}
	a.applyStopStreams()
	if !a.drain.frozen || !a.drain.releasing {
		t.Fatal("lease invalidation reopened admission during release")
	}
}

func TestDrainCancelRestoresPool(t *testing.T) {
	for _, reason := range []string{"expired", "off", "control", "revoked", "new work"} {
		t.Run(reason, func(t *testing.T) {
			a, rt, now := drainFixture(t)
			resumed := 0
			a.drain.settled = func() bool { return true }
			a.drain.resume = func() { resumed++ }
			a.freezeIfIdle(now)
			switch reason {
			case "expired":
				a.drain.expires = now
			case "off":
				a.cfg.UpdateMode = component.Off
			case "control":
				a.refreshed = time.Time{}
			case "revoked":
				a.applyStopStreams()
			case "new work":
				a.pending["op"] = protocol.OperationResult{State: "failed"}
			}
			if a.freezeIfIdle(now) || resumed != 1 || a.drain.attempt != "" || rt.stops != 0 {
				t.Fatal("drain not cancelled")
			}
		})
	}
}

func TestDrainPortForwardAndOutbound(t *testing.T) {
	a, rt, fg, c := fixture(t)
	b := c.Sandbox
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-one"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{Revision: b.Revision, Generation: b.Generation, State: protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}}
	left, right := net.Pipe()
	defer right.Close()
	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &barrierDialGuest{fakeGuest: fg, onDial: func(context.Context, int) (net.Conn, error) { return left, nil }}
	}
	conn, err := a.dial(t.Context(), b, protocol.Service{Port: 3000})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Remove all other blockers. The open dial alone fences handover.
	a.desired = protocol.Desired{SupportsComponentStatusV1: true}
	clear(a.local)
	a.cfg.UpdateMode = component.AutoMinor
	now := time.Now()
	a.requestDrain("pending", now.Add(time.Minute))
	if a.freezeIfIdle(now) || a.componentSnapshot().ActiveStreams != 1 {
		t.Fatal("forwarding connection not accounted")
	}
	done, err := a.begin(outbound)
	if err != nil || a.componentSnapshot().ActiveStreams != 2 {
		t.Fatal("outbound stream not counted independently")
	}
	conn.Close()
	if a.freezeIfIdle(now) || rt.stops != 0 || a.componentSnapshot().ActiveStreams != 1 {
		t.Fatal("outbound stream did not block")
	}
	done()
	if !a.quietLocked() {
		t.Fatal("leaked connections")
	}
}

type idleRuntime struct{ *fakeRuntime }

func (*idleRuntime) Capacity(context.Context) (protocol.NodeCapacity, error) {
	return protocol.NodeCapacity{DiskFreeBytes: 1 << 50}, nil
}

func TestDrainLegacyReleaseDoesNotCallLeaseRPC(t *testing.T) {
	a, rt, now := drainFixture(t)
	a.capabilities = []protocol.Capability{{Runtime: nativeRuntime(), Available: true, NetworkIsolation: true, Topology: &protocol.NodeCapabilities{}}}
	a.runtimes[nativeRuntime()] = &idleRuntime{rt}
	a.drain.since = now.Add(-idleWindow)
	if !a.freezeIfIdle(now) {
		t.Fatal("legacy drain failed")
	}
	a.watch.cycle = upgrader.AgentCycle{Binding: protocol.Handover{NodeID: "node-test", InstanceID: "agent-new", AttemptID: "attempt"}, Receipt: protocol.ReportReceipt{NodeID: "node-test", Accepted: true, ServerTime: now}, EventsSynced: true}
	var emitted bool
	a.cfg.Supervisor.Emit = func(_ upgrader.AgentCycle, drained, released bool) error { emitted = drained && released; return nil }
	// No control client is installed. Even a single RPC here would fail.
	released, err := a.watchCommand(t.Context(), WatchCommand{Action: "release", Attempt: "attempt"})
	if err != nil || !released || !emitted || rt.stops != 0 {
		t.Fatal("legacy must hand off via agent.lock", err)
	}
}
