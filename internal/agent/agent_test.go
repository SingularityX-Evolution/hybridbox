package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

// Test doubles exercise reconciliation contracts only. They are inaccessible
// from production Run, whose runtime adapters and SSH implementations are fixed.
type fakeRuntime struct {
	mu                              sync.Mutex
	state                           protocol.RuntimeState
	creates, starts, stops, deletes int
	last                            protocol.Sandbox
	createError, inspectError       error
	entered                         chan struct{}
	wait                            bool
	forced                          bool
}

func (f *fakeRuntime) Probe(context.Context) protocol.Capability {
	return protocol.Capability{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}
}
func (f *fakeRuntime) Inspect(_ context.Context, id string) (protocol.RuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.state
	s.ID = id
	return s, f.inspectError
}
func (f *fakeRuntime) Create(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	f.mu.Lock()
	f.creates++
	f.last = s
	wait, entered := f.wait, f.entered
	f.state = protocol.RuntimeState{ID: s.ID, State: "running", Ready: true, BootID: "boot-one"}
	state, err := f.state, f.createError
	f.mu.Unlock()
	if entered != nil {
		close(entered)
	}
	if wait {
		<-ctx.Done()
		return state, ctx.Err()
	}
	return state, err
}
func (f *fakeRuntime) Start(_ context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.state = protocol.RuntimeState{ID: s.ID, State: "running", Ready: true, BootID: "boot-two"}
	return f.state, nil
}
func (f *fakeRuntime) Stop(_ context.Context, id string, force bool) (protocol.RuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops++
	f.forced = force
	f.state = protocol.RuntimeState{ID: id, State: "stopped", Unclean: force}
	return f.state, nil
}
func (f *fakeRuntime) DeleteCompute(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state.State != "stopped" && f.state.State != "absent" {
		return errors.New("not stopped")
	}
	f.deletes++
	f.state = protocol.RuntimeState{ID: id, State: "deleted"}
	return nil
}
func (f *fakeRuntime) Endpoint(context.Context, string) (protocol.GuestEndpoint, error) {
	return protocol.GuestEndpoint{Address: "unit-test-only"}, nil
}

type fakeGuest struct {
	boot         string
	mountFails   bool
	unmountFails bool
	readonly     bool
	calls        []string
}

func (f *fakeGuest) Call(_ context.Context, r guest.Request) (guest.Reply, error) {
	f.calls = append(f.calls, r.Action)
	if r.Action == "mount" && f.mountFails {
		return guest.Reply{Error: "fixture-mount-failed"}, nil
	}
	if r.Action == "unmount" && f.unmountFails {
		return guest.Reply{Error: "fixture-unmount-failed"}, nil
	}
	return guest.Reply{Mounted: true, ReadOnly: f.readonly}, nil
}
func (f *fakeGuest) Ready(context.Context) (string, error) { return f.boot, nil }
func (f *fakeGuest) Run(context.Context, protocol.ExecRequest) (protocol.ExecResult, error) {
	return protocol.ExecResult{}, errors.New("unused test endpoint")
}
func (f *fakeGuest) DialGuest(context.Context, int) (net.Conn, error) {
	return nil, errors.New("unused test endpoint")
}
func fixture(t *testing.T) (*agent, *fakeRuntime, *fakeGuest, protocol.Command) {
	t.Helper()
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipe := protocol.Environment{ID: "approved", Arch: "arm64", Image: "/approved/disk", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/approved/helper"}
	b := protocol.Sandbox{ID: "sbx-test", Name: "research", Owner: "alice", Project: "poc", NodeID: "node-test", Runtime: "mac-vz", Environment: recipe, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4}, WorkDiskID: "disk-test", Generation: 1, Revision: 1, Desired: "running", Observed: "provisioning", Readiness: "notready"}
	op := protocol.Operation{ID: "op-test", NodeID: b.NodeID, Project: b.Project, SandboxID: b.ID, ExpectedRevision: 1, Action: "create", State: "pending"}
	c := protocol.Command{Operation: op, Sandbox: b}
	rt := &fakeRuntime{state: protocol.RuntimeState{ID: b.ID, State: "absent"}}
	g := &fakeGuest{boot: "boot-one"}
	j, _ := loadJournal(dir)
	a := &agent{cfg: Config{StateDir: dir, RuntimeStateDir: filepath.Join(dir, "runtime"), HelperPath: recipe.HelperPath, Client: client.Config{NodeID: b.NodeID, Project: b.Project}, CommandTimeout: time.Second}, recipes: map[string]protocol.Environment{recipe.ID: recipe}, endpoints: map[string][]string{}, runtimes: map[string]protocol.Runtime{"mac-vz": rt}, guest: func(protocol.GuestEndpoint) guestAPI { return g }, public: pub, journal: j, journalDir: dir, local: map[string]observed{}, pending: map[string]protocol.OperationResult{}, observations: map[string]protocol.Observation{}, forwards: map[string]*storage.ForwardSet{}, forwardBoot: map[string]string{}, prepared: map[string]string{}, runContext: context.Background(), refreshed: time.Now(), desired: protocol.Desired{Commands: []protocol.Command{c}, Sandboxes: []protocol.Sandbox{b}, GrantPublicKey: base64.StdEncoding.EncodeToString(pub)}}
	return a, rt, g, c
}
func result(t *testing.T, a *agent, id string) protocol.OperationResult {
	t.Helper()
	a.mu.RLock()
	defer a.mu.RUnlock()
	r, ok := a.pending[id]
	if !ok {
		t.Fatal("result not queued")
	}
	return r
}
func TestLostCreateReplyAndJournalRestartNeverDuplicateVM(t *testing.T) {
	a, rt, _, c := fixture(t)
	rt.createError = context.DeadlineExceeded
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if r := result(t, a, c.Operation.ID); r.State != "unknown" {
		t.Fatalf("timeout outcome %s", r.State)
	}
	j, err := loadJournal(a.journalDir)
	if err != nil {
		t.Fatal(err)
	}
	if j.Operations[c.Operation.ID].Result == nil {
		t.Fatal("result not durable")
	}
	// Reconstruct the worker's process state while the actual runtime still has
	// the previously created machine. Recovery must inspect, not create again.
	a.journal = j
	a.pending = map[string]protocol.OperationResult{}
	a.prepared = map[string]string{}
	rt.createError = nil
	if err = a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if r := result(t, a, c.Operation.ID); r.State != "succeeded" || !r.Runtime.Ready {
		t.Fatalf("recovery %+v", r)
	}
	if rt.creates != 1 {
		t.Fatalf("created %d machines", rt.creates)
	}
	if err = a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.creates != 1 {
		t.Fatal("terminal retry recreated compute")
	}
}
func TestCrashAfterIntentBeforeResultReconcilesExistingVM(t *testing.T) {
	a, rt, _, c := fixture(t)
	a.journal.Operations[c.Operation.ID] = savedOperation{Command: c}
	a.journal.Sandboxes[c.Sandbox.ID] = savedSandbox{Sandbox: c.Sandbox}
	if err := a.journal.save(a.journalDir); err != nil {
		t.Fatal(err)
	}
	rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: "running", Ready: true, BootID: "boot-one"}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.creates != 0 || result(t, a, c.Operation.ID).State != "succeeded" {
		t.Fatal("recovery did not adopt exact existing owned instance")
	}
}
func TestRecipeBoundaryAndStaleOperation(t *testing.T) {
	a, rt, _, c := fixture(t)
	c.Sandbox.Environment.HelperPath = "/users/private/secret" // Never read or installed.
	a.desired.Commands = []protocol.Command{c}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.last.Environment.HelperPath != "/approved/helper" {
		t.Fatal("remote host helper path trusted")
	}
	a2, rt2, _, c2 := fixture(t)
	c2.Sandbox.Environment.Image = "/users/private/disk"
	a2.desired.Commands = []protocol.Command{c2}
	if err := a2.command(context.Background(), c2); err != nil {
		t.Fatal(err)
	}
	if rt2.creates != 0 || result(t, a2, c2.Operation.ID).State != "failed" {
		t.Fatal("remote image path trusted")
	}
	a3, rt3, _, c3 := fixture(t)
	a3.desired.Commands = nil
	if err := a3.command(context.Background(), c3); err != nil {
		t.Fatal(err)
	}
	if rt3.creates != 0 || len(a3.journal.Operations) != 0 {
		t.Fatal("stale revision executed")
	}
}
func TestRequiredMountFailureNeverReady(t *testing.T) {
	a, _, g, c := fixture(t)
	g.mountFails = true
	driver := &testStorageDriver{name: "juicefs"}
	a.storageByName = StorageRegistry{legacyJuiceFS: driver}
	c.Sandbox.Mounts = []protocol.Mount{{Dataset: "market", Target: "/data/market", Required: true}}
	c.StorageProfiles = []protocol.StorageProfile{{ID: "market", Name: "market", Project: "poc", MetaURL: "sqlite3:///workspace/meta.db"}}
	a.desired.Commands = []protocol.Command{c}
	a.desired.Sandboxes = []protocol.Sandbox{c.Sandbox}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	r := result(t, a, c.Operation.ID)
	if r.State == "succeeded" || r.Runtime.Ready || driver.ready != 1 {
		t.Fatal("required mount failure became ready")
	}
}
func TestReconcilePreservesRuntimeReadinessFailure(t *testing.T) {
	for _, reason := range []string{"HelperDigestMismatch", "WorkspaceUnavailable", "RuntimeIdentityMismatch"} {
		t.Run(reason, func(t *testing.T) {
			a, rt, _, c := fixture(t)
			a.desired.Commands = nil
			a.journal.Sandboxes[c.Sandbox.ID] = savedSandbox{Sandbox: c.Sandbox}
			rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: "running", Ready: false, BootID: "boot-one", Reason: reason}
			a.prepared[c.Sandbox.ID] = "boot-one"
			if err := a.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			state := a.observations[c.Sandbox.ID].Runtime
			if state.Ready || state.State != "running" || state.BootID != "boot-one" {
				t.Fatalf("healthy guest replaced failed runtime readiness: %+v", state)
			}
			if _, ok := a.prepared[c.Sandbox.ID]; ok {
				t.Fatal("runtime readiness failure retained prepared storage state")
			}
			// Recovery requires the runtime itself to pass before guest readiness
			// can make this same observed VM available again.
			rt.state.Ready, rt.state.Reason = true, ""
			if err := a.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !a.observations[c.Sandbox.ID].Runtime.Ready {
				t.Fatal("verified runtime did not recover")
			}
		})
	}
}
func TestDeleteStopsNormallyAndRetainsDiskIdentity(t *testing.T) {
	a, rt, _, c := fixture(t)
	rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: "running", Ready: true, BootID: "boot-one"}
	c.Operation.Action = "delete-compute"
	c.Sandbox.Desired = "deleted"
	a.desired.Commands = []protocol.Command{c}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.stops != 1 || rt.forced || rt.deletes != 1 || result(t, a, c.Operation.ID).State != "succeeded" {
		t.Fatal("delete did not stop normally before compute removal")
	}
	if a.journal.Sandboxes[c.Sandbox.ID].Sandbox.WorkDiskID != "disk-test" {
		t.Fatal("work disk identity discarded")
	}
}
func TestRemovedRecipeAllowsOwnedCleanupWithoutTrustingReplacementPaths(t *testing.T) {
	a, rt, _, c := fixture(t)
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	delete(a.recipes, c.Sandbox.Environment.ID)
	c.Operation.ID = "op-delete"
	c.Operation.Action = "delete-compute"
	c.Operation.ExpectedRevision++
	c.Sandbox.Revision++
	c.Sandbox.Desired = "deleted"
	c.Sandbox.Environment.Image = "/untrusted/replacement"
	a.desired.Commands = []protocol.Command{c}
	a.desired.Sandboxes = []protocol.Sandbox{c.Sandbox}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.creates != 1 || rt.stops != 1 || rt.deletes != 1 || result(t, a, c.Operation.ID).State != "succeeded" {
		t.Fatal("removed recipe prevented safe cleanup of existing owned compute")
	}
	saved := a.journal.Sandboxes[c.Sandbox.ID].Sandbox
	if saved.Environment.Image != "/approved/disk" || saved.WorkDiskID != "disk-test" {
		t.Fatal("cleanup trusted remote replacement path or discarded work disk")
	}
	a.desired.Commands = nil
	if err := a.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := a.observations[c.Sandbox.ID].Runtime.State; state != "deleted" {
		t.Fatalf("catalog removal obscured observed cleanup state: %s", state)
	}
}
func TestAuthorizationRejectsStalePolicyGenerationAndRevocation(t *testing.T) {
	a, _, _, c := fixture(t)
	b := c.Sandbox
	b.Observed = "running"
	b.Readiness = "ready"
	b.BootID = "boot-one"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.observe(b, protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID})
	if _, _, err := a.lookup(context.Background(), b.ID, ""); err != nil {
		t.Fatal(err)
	}
	a.local[b.ID] = observed{Revision: 1, Generation: 2, State: protocol.RuntimeState{State: "running", Ready: true, BootID: b.BootID}}
	if _, _, err := a.lookup(context.Background(), b.ID, ""); err == nil {
		t.Fatal("wrong local generation accepted")
	}
	a.refreshed = time.Now().Add(-31 * time.Second)
	if err := a.authorize(context.Background(), protocol.Grant{Project: "poc"}); err == nil {
		t.Fatal("stale policy accepted")
	}
	a.refreshed = time.Now()
	a.desired.RevokedGrants = []string{"grant-test"}
	if err := a.authorize(context.Background(), protocol.Grant{Project: "poc", ID: "grant-test"}); err == nil {
		t.Fatal("revoked grant accepted")
	}
	if err := a.authorize(context.Background(), protocol.Grant{Project: "poc", ID: "grant-ok", LinkID: "link-missing"}); err == nil {
		t.Fatal("unknown link accepted")
	}
}

func TestAccessRevocationUnmountsWithoutInventingStoppedCompute(t *testing.T) {
	for _, unmountFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean", true: "guest-refuses-cleanup"}[unmountFails], func(t *testing.T) {
			a, rt, g, c := fixture(t)
			b := c.Sandbox
			b.Mounts = []protocol.Mount{{Dataset: "market", Target: "/data/market", Required: true}}
			b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-one"
			a.journal.Sandboxes[b.ID] = savedSandbox{Sandbox: b}
			rt.state = protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}
			a.observe(b, rt.state)
			a.desired.Commands = nil
			a.desired.Sandboxes = []protocol.Sandbox{b}
			if _, _, err := a.lookup(context.Background(), b.ID, ""); err != nil {
				t.Fatal(err)
			}
			b.AccessRevoked = true
			a.desired.Sandboxes = []protocol.Sandbox{b}
			g.unmountFails = unmountFails
			a.prepared[b.ID] = b.BootID
			if _, _, err := a.lookup(context.Background(), b.ID, ""); err == nil {
				t.Fatal("cached ready state bypassed access revocation")
			}
			if err := a.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			state := a.observations[b.ID].Runtime
			want := "AccessRevoked"
			if unmountFails {
				want = "StorageCleanupIncomplete"
			}
			if state.State != "running" || state.Ready || state.Reason != want {
				t.Fatalf("revocation report %+v", state)
			}
			if rt.stops != 0 || rt.deletes != 0 || a.prepared[b.ID] != "" || len(g.calls) != 1 || g.calls[0] != "unmount" {
				t.Fatal("revocation did not clear owned storage state while preserving compute")
			}
		})
	}
}
func TestHeartbeatRunsDuringMutationAndRevocationCancelsIt(t *testing.T) {
	a, rt, _, c := fixture(t)
	rt.wait = true
	rt.entered = make(chan struct{})
	a.cfg.CommandTimeout = 5 * time.Second
	var mu sync.Mutex
	desired := a.desired
	reports := 0
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			reports++
			json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
			return
		}
		json.NewEncoder(w).Encode(desired)
	}))
	defer h.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	der := h.Certificate().Raw
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	cc, err := client.New(client.Config{URL: h.URL, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	a.control = cc
	done := make(chan error, 1)
	go func() { done <- a.command(context.Background(), c) }()
	select {
	case <-rt.entered:
	case <-time.After(time.Second):
		t.Fatal("mutation did not start")
	}
	mu.Lock()
	desired.Commands = nil
	mu.Unlock()
	if err = a.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("authorization removal did not cancel active mutation")
	}
	mu.Lock()
	count := reports
	mu.Unlock()
	if count != 1 {
		t.Fatal("heartbeat blocked by VM operation")
	}
	if result(t, a, c.Operation.ID).State != "unknown" {
		t.Fatal("cancelled mutation reported definite success")
	}
}

func TestWorkloadReportRetainsCredentialAndProcessAcknowledgements(t *testing.T) {
	a, _, _, cmd := fixture(t)
	b := cmd.Sandbox
	state := protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-one"}
	code := 0
	workload := &protocol.WorkloadObservation{
		CredentialSerial: "abc",
		Processes: []protocol.ProcessObservation{{
			ID: "proc-example", Revision: 1, Acknowledged: true,
			Status: protocol.ProcessStatus{State: "exited", ExitCode: &code},
		}},
	}
	a.observeWorkload(b, state, workload)
	got := a.observations[b.ID]
	if got.Workload != workload || got.Runtime != state || got.Generation != b.Generation {
		t.Fatalf("lost workload update before node report: %+v", got)
	}
	a.observe(b, state)
	if a.observations[b.ID].Workload != nil {
		t.Fatal("replayed a stale acknowledgement")
	}
}

type sizingRuntime struct {
	*fakeRuntime
	applied protocol.VMSizing
	calls   int
}

func (r *sizingRuntime) ResizeStopped(_ context.Context, original protocol.Sandbox, target protocol.VMSizing, recoveryOnly bool) (protocol.RuntimeState, error) {
	r.calls++
	state := protocol.RuntimeState{ID: original.ID, State: "stopped"}
	if r.applied == target {
		return state, nil
	}
	if recoveryOnly {
		return state, protocol.ErrResizeRejected
	}
	r.applied = target
	return state, errors.New("simulated loss of host reply after changing the record")
}

func TestResizeAgentRecoversDurableIntentWithoutStoppingOrRecreating(t *testing.T) {
	a, oldRuntime, _, command := fixture(t)
	rt := &sizingRuntime{fakeRuntime: oldRuntime}
	a.runtimes[command.Sandbox.Runtime] = rt
	command.Sandbox.Desired, command.Sandbox.Observed = "stopped", "stopped"
	command.Operation.Action = "resize"
	command.Operation.Resize = &protocol.VMSizing{VCPU: 1, MemoryMiB: 1536}
	a.desired.Commands = []protocol.Command{command}
	a.journal.Sandboxes[command.Sandbox.ID] = savedSandbox{Sandbox: command.Sandbox}
	if err := a.command(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	if got := result(t, a, command.Operation.ID); got.State != "unknown" {
		t.Fatalf("lost response was treated as definite: %+v", got)
	}
	j, err := loadJournal(a.journalDir)
	if err != nil {
		t.Fatal(err)
	}
	a.journal = j
	command.ResizeRecoveryOnly = true
	a.desired.Commands = []protocol.Command{command}
	if err := a.command(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	if got := result(t, a, command.Operation.ID); got.State != "succeeded" || got.Resized != *command.Operation.Resize {
		t.Fatalf("did not recover applied runtime sizing: %+v", got)
	}
	if saved := a.journal.Sandboxes[command.Sandbox.ID].Sandbox; saved.Resources.Sizing() != *command.Operation.Resize || saved.WorkDiskID != command.Sandbox.WorkDiskID {
		t.Fatalf("node saved the wrong machine after recovery: %+v", saved)
	}
	if err := a.command(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	if rt.calls != 2 || rt.creates != 0 || rt.starts != 0 || rt.stops != 0 || rt.deletes != 0 {
		t.Fatal("resize recovery replayed a lifecycle mutation")
	}
}

func TestReconnectDoesNotStartOrStopMismatchedComputeWithoutACommand(t *testing.T) {
	for _, tc := range []struct{ desired, observed string }{{"stopped", "running"}, {"running", "stopped"}} {
		t.Run(tc.desired+"/"+tc.observed, func(t *testing.T) {
			a, rt, _, c := fixture(t)
			c.Sandbox.Desired, c.Sandbox.Observed = tc.desired, tc.observed
			rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: tc.observed}
			a.desired.Commands = nil
			a.desired.Sandboxes = []protocol.Sandbox{c.Sandbox}
			if err := a.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if rt.creates+rt.starts+rt.stops+rt.deletes != 0 {
				t.Fatal("inventory reconciliation mutated a VM without a command")
			}
		})
	}
}

type testStorageDriver struct {
	name          string
	checks, ready int
}

func (d *testStorageDriver) Name() string    { return d.name }
func (d *testStorageDriver) Installed() bool { d.checks++; return true }
func (d *testStorageDriver) EnsureReady(context.Context, protocol.GuestEndpoint, string) error {
	d.ready++
	return nil
}

func TestReconcileWithoutStoragePlugin(t *testing.T) {
	for _, mounted := range []bool{false, true} {
		a, rt, g, c := fixture(t)
		a.storageByName = storageDrivers(a.cfg)
		if len(a.storageByName) != 5 {
			t.Fatal("typed storage drivers not registered")
		}
		if mounted {
			c.Sandbox.Mounts = []protocol.Mount{{Dataset: "market", Target: "/data/market", Required: true}}
			c.StorageProfiles = []protocol.StorageProfile{{ID: "market", Name: "market", Project: c.Sandbox.Project, MetaURL: "sqlite3:///workspace/meta.db"}}
			a.desired.Commands = []protocol.Command{c}
			a.desired.Sandboxes = []protocol.Sandbox{c.Sandbox}
		}
		if err := a.reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		r := result(t, a, c.Operation.ID)
		if mounted {
			if r.State != "failed" || r.Runtime.Ready || !strings.Contains(r.Error, `storage plugin "juicefs" is not installed`) || rt.creates != 0 {
				t.Fatalf("missing plugin: %+v", r)
			}
		} else if r.State != "succeeded" || !r.Runtime.Ready || rt.creates != 1 || !a.observations[c.Sandbox.ID].Runtime.Ready {
			t.Fatalf("pure sandbox: %+v", r)
		}
		if len(g.calls) != 0 {
			t.Fatalf("unexpected guest storage calls: %v", g.calls)
		}
	}
}

func TestStorageRegistrySelectsEachRequestedDriverOnce(t *testing.T) {
	a, _, _, _ := fixture(t)
	legacy := &testStorageDriver{name: "juicefs"}
	other := &testStorageDriver{name: "sshfs"}
	a.storageByName = StorageRegistry{legacyJuiceFS: legacy, typedPlugin(other.Name()): other}
	if err := a.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if legacy.checks+legacy.ready+other.checks+other.ready != 0 {
		t.Fatal("pure sandbox touched storage drivers")
	}
	ssh, _ := pluginTestProfile("sshfs")
	ssh.ID = "c"
	drivers, err := a.storageByName.resolve([]protocol.Mount{{Dataset: "a", Target: "/data/a"}, {Dataset: "b", Target: "/data/b"}, {Dataset: "c", Target: "/data/c"}}, []protocol.StorageProfile{{ID: "a", Name: "a", Project: "p", MetaURL: "redis://metadata/0"}, {ID: "b", Name: "b", Project: "p", MetaURL: "redis://metadata/1"}, ssh})
	if err != nil || len(drivers) != 2 || drivers[0].driver != legacy || drivers[1].driver != other || legacy.checks != 1 || other.checks != 1 {
		t.Fatalf("drivers: %v, %v", drivers, err)
	}
	if _, err := a.storageByName.resolve([]protocol.Mount{{Dataset: "bad", Target: "/data/bad"}}, []protocol.StorageProfile{{ID: "bad", MetaURL: "example://volume"}}); err == nil {
		t.Fatal("unknown legacy driver did not fail closed")
	}
	archive := filepath.Join(t.TempDir(), "plugin.tar.gz")
	r := storageDrivers(Config{JuiceFSPath: archive})
	if r[legacyJuiceFS].Installed() {
		t.Fatal("missing archive reported installed")
	}
	if err := os.WriteFile(archive, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if !r[legacyJuiceFS].Installed() {
		t.Fatal("staged archive unavailable")
	}
}
