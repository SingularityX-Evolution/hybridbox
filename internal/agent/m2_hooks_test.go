package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type poolFixture struct {
	*fakeRuntime
	claimed              bool
	failure              error
	buckets              []protocol.WarmPoolBucket
	recipes              map[string]protocol.Environment
	requested, effective protocol.CoWMode
}

func (p *poolFixture) WarmPoolStatus(context.Context) protocol.WarmPoolStatus {
	return protocol.WarmPoolStatus{Buckets: []protocol.WarmPoolBucketStatus{{WarmPoolBucket: protocol.WarmPoolBucket{Environment: "approved", VCPU: 2, MemoryMiB: 2048, DiskGiB: 4, Target: 1}, Ready: 1}}}
}
func (p *poolFixture) ConfigureWarmPool(_ context.Context, buckets []protocol.WarmPoolBucket, recipes map[string]protocol.Environment) error {
	p.buckets, p.recipes = buckets, recipes
	return nil
}
func (p *poolFixture) ConfigureCoW(_ context.Context, mode protocol.CoWMode) (protocol.CoWMode, error) {
	p.requested = mode
	return p.effective, p.failure
}
func (p *poolFixture) ClaimWarmVM(_ context.Context, b protocol.Sandbox) (protocol.RuntimeState, bool, error) {
	p.claimed = true
	if p.failure != nil {
		return protocol.RuntimeState{}, false, p.failure
	}
	p.state = protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-one"}
	return p.state, true, nil
}

func TestM2ConfigurePool(t *testing.T) {
	a, rt, _, _ := fixture(t)
	pool := &poolFixture{fakeRuntime: rt, effective: protocol.CoWModeReflink}
	a.runtimes[nativeRuntime()] = pool
	a.cfg.CoWMode = protocol.CoWModeAuto
	a.cfg.WarmPoolConfig = filepath.Join(t.TempDir(), "pool.json")
	if err := os.WriteFile(a.cfg.WarmPoolConfig, []byte(`[{"environment":"approved","vcpu":2,"memory_mib":2048,"disk_gib":4,"target":1}]`), 0600); err != nil {
		t.Fatal(err)
	}
	approved := a.recipes["approved"]
	approved.Kernel, approved.KernelSHA256, approved.HelperPath = "/approved/kernel", strings.Repeat("b", 64), "/old/helper"
	a.recipes["approved"] = approved
	other := approved
	other.ID, other.HelperPath = "other", ""
	a.recipes[other.ID] = other
	if err := a.configureM2(t.Context()); err != nil {
		t.Fatal(err)
	}
	var status protocol.NodeStatus
	a.reportM2(t.Context(), &status)
	if pool.requested != protocol.CoWModeAuto || status.CoWMode != "reflink" || len(pool.buckets) != 1 || pool.buckets[0].Environment != "approved" || len(pool.recipes) != 2 {
		t.Fatal(pool.requested, status, pool.buckets)
	}
	for id, want := range a.recipes {
		want.HelperPath = a.cfg.HelperPath
		if pool.recipes[id] != want {
			t.Fatal("incorrect pool recipe", id)
		}
		delete(pool.recipes, id)
	}
	if a.recipes["approved"] != approved || a.recipes["other"] != other {
		t.Fatal("runtime modified agent recipes")
	}
	for _, mode := range []protocol.CoWMode{"", "auto", "invalid"} {
		pool.effective = mode
		if err := a.configureM2(t.Context()); err == nil {
			t.Fatal("accepted unresolved disk mode", mode)
		}
	}
}

func TestM2PoolClaim(t *testing.T) {
	for _, failure := range []error{nil, errors.New("claim failed")} {
		a, rt, _, c := fixture(t)
		pool := &poolFixture{fakeRuntime: rt, failure: failure}
		a.runtimes[c.Sandbox.Runtime] = pool
		a.runtimes[nativeRuntime()] = pool
		status := &protocol.NodeStatus{}
		a.reportM2(t.Context(), status)
		if status.WarmPool == nil || status.WarmPool.Buckets[0].Ready != 1 {
			t.Fatal("missing warm pool report")
		}
		if err := a.command(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		r := result(t, a, c.Operation.ID)
		if !pool.claimed || rt.creates != 0 || (r.State == "succeeded") != (failure == nil) {
			t.Fatal(r)
		}
	}
}

func TestM2AgentSnapshotUnavailable(t *testing.T) {
	oldCreate, oldRestore := snapshotExecute, snapshotRestore
	t.Cleanup(func() { snapshotExecute, snapshotRestore = oldCreate, oldRestore })
	snapshotExecute, snapshotRestore = nil, nil
	for _, action := range []string{"snapshot-create", "create"} {
		a, rt, _, c := fixture(t)
		c.Operation.Action = action
		if action == "create" {
			c.Sandbox.FromSnapshotID = "snap-one"
		}
		c.SnapshotTicket = &protocol.SnapshotTransferTicket{ManifestURL: &protocol.SnapshotPresignedURL{URL: "private"}}
		a.desired.Commands[0] = c
		if err := a.command(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		r := result(t, a, c.Operation.ID)
		if r.State != "failed" || !strings.Contains(r.Error, "Unavailable") || rt.creates != 0 {
			t.Fatal(r)
		}
		j, err := loadJournal(a.journalDir)
		if err != nil || j.Operations[c.Operation.ID].Command.SnapshotTicket != nil {
			t.Fatal("transfer ticket persisted", err)
		}
	}
}

func TestM2RestoreBeforeReadiness(t *testing.T) {
	old := snapshotRestore
	t.Cleanup(func() { snapshotRestore = old })
	for _, failure := range []error{nil, errors.New("private transfer detail")} {
		a, rt, _, c := fixture(t)
		c.Sandbox.FromSnapshotID = "snap-one"
		c.Snapshot = &protocol.Snapshot{SnapshotID: "snap-one", Project: c.Sandbox.Project, Owner: "alice", SourceSandboxID: "source", State: protocol.SnapshotStateReady, Format: protocol.SnapshotFormatFileTreeCDC, Arch: "amd64", ManifestSHA256: strings.Repeat("a", 64), Signature: "signature", WrappedDEK: "wrapped"}
		c.SnapshotTicket = &protocol.SnapshotTransferTicket{SnapshotID: "snap-one", ExpiresAt: time.Now().Add(time.Minute), ManifestSHA256: c.Snapshot.ManifestSHA256, WrappedDEK: "wrapped"}
		c.SnapshotTicket.ManifestURL = &protocol.SnapshotPresignedURL{URL: "https://example.test/manifest", Method: "GET", ExpiresAt: c.SnapshotTicket.ExpiresAt}
		a.desired.Commands[0] = c
		a.desired.Sandboxes[0] = c.Sandbox
		calls := 0
		snapshotRestore = func(_ context.Context, a *agent, _ protocol.Runtime, cmd protocol.Command) error {
			calls++
			j, err := loadJournal(a.journalDir)
			if err != nil || j.Operations[c.Operation.ID].Command.SnapshotTicket != nil || cmd.SnapshotTicket == nil || a.local[c.Sandbox.ID].State.Ready {
				t.Fatal("invalid restore ordering", err)
			}
			return failure
		}
		for range 2 {
			if err := a.reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		r := result(t, a, c.Operation.ID)
		if calls != 1 || rt.creates != 1 || strings.Contains(r.Error, "private") || a.local[c.Sandbox.ID].State.Ready != (failure == nil) {
			t.Fatal(calls, r)
		}
		if failure == nil && (r.State != "succeeded" || r.Snapshot == nil || r.Snapshot.SnapshotID != "snap-one") {
			t.Fatal(r)
		}
	}
}

func TestBDSBypassPool(t *testing.T) {
	a, rt, _, c := fixture(t)
	c.Sandbox.Runtime = "linux-firecracker"
	c.Sandbox.VolumeID = "vol-test"
	c.Sandbox.VolumeWriterEpoch = 1
	c.Sandbox.Environment.Kernel = "kernel"
	c.Sandbox.Environment.KernelSHA256 = strings.Repeat("b", 64)
	a.recipes[c.Sandbox.Environment.ID] = c.Sandbox.Environment
	a.desired.Commands[0] = c
	a.desired.Sandboxes[0] = c.Sandbox
	pool := &poolFixture{fakeRuntime: rt}
	a.runtimes[c.Sandbox.Runtime] = pool
	if err := a.command(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if pool.claimed || rt.creates != 1 {
		t.Fatal("expected one cold launch", result(t, a, c.Operation.ID))
	}
}
