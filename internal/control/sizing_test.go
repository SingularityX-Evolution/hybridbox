package control

import (
	"net/http"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func testSizing(t *testing.T, f *fixture, node protocol.Node, device *http.Client, runtime, arch string) protocol.Report {
	t.Helper()
	limits := protocol.DefaultNodeLimits()
	limits.VMLimits = protocol.VMLimits{MaxVCPUPerVM: 4, MaxMemoryMiBPerVM: 4096, MaxDiskGiBPerVM: 12}
	topology := &protocol.NodeCapabilities{VMLimits: limits.VMLimits,
		TotalVCPU: 8, AllocatableVCPU: 4, TotalMemoryMiB: 8192, AllocatableMemoryMiB: 4096, NUMANodes: 1}
	platform := "darwin"
	if runtime == "linux-firecracker" {
		platform = "linux"
	}
	report := protocol.Report{
		Status: &protocol.NodeStatus{NodeCapabilities: topology, Platform: platform, Arch: arch, Phase: "notready",
			Reason: "node recipes are locally managed", Limits: limits, Capacity: protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 8192}},
		Capabilities: []protocol.Capability{{Runtime: runtime, Arch: arch, Available: true, NetworkIsolation: true,
			Topology: topology, ResourceSizing: true, ResourceLimits: &limits}},
	}
	status, raw := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report)
	decode[protocol.ReportReceipt](t, status, raw, 200)
	return report
}

func TestCreateSizingAdmissionAndLegacyCompatibility(t *testing.T) {
	for _, recipe := range []struct{ runtime, arch string }{
		{"mac-vz", "arm64"}, {"linux-firecracker", "amd64"}, {"linux-firecracker", "arm64"},
	} {
		t.Run(recipe.runtime+"/"+recipe.arch, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			if recipe.runtime == "mac-vz" {
				legacy := spec(n.ID, "legacy-default")
				status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "legacy-ok", legacy)
				decode[protocol.Operation](t, status, raw, 202)
				legacy.Name, legacy.Resources.VCPU = "legacy-custom", 1
				status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "legacy-blocked", legacy)
				if got := decode[protocol.APIError](t, status, raw, 409).Code; got != "resource_sizing_unavailable" {
					t.Fatal(got)
				}
			}
			testSizing(t, f, n, device, recipe.runtime, recipe.arch)
			b := spec(n.ID, "custom")
			b.Runtime, b.Environment.Arch = recipe.runtime, recipe.arch
			b.Environment.Kernel, b.Environment.KernelSHA256 = b.Environment.Image, b.Environment.ImageSHA256
			b.Resources.VCPU, b.Resources.MemoryMiB = 1, 1536
			status, raw := f.request(f.client, f.bob, "POST", "/v1/sandboxes", "foreign-legacy-node", b)
			decode[protocol.APIError](t, status, raw, 403)
			status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "custom-accepted", b)
			op := decode[protocol.Operation](t, status, raw, 202)
			status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "custom-accepted", b)
			if replay := decode[protocol.Operation](t, status, raw, 202); replay.ID != op.ID {
				t.Fatal("retry created a duplicate operation")
			}
			b.Resources.MemoryMiB = 1537
			status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "bad-ram", b)
			decode[protocol.APIError](t, status, raw, 400)
			if recipe.runtime == "linux-firecracker" {
				b.Resources.VCPU, b.Resources.MemoryMiB = 3, 1536
				status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "odd-vcpu", b)
				decode[protocol.APIError](t, status, raw, 400)
			}
			b.Name, b.Resources.VCPU, b.Resources.MemoryMiB = "second", 4, 2048
			status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "pending-counts", b)
			if got := decode[protocol.APIError](t, status, raw, 409).Code; got != "node_capacity" {
				t.Fatal(got)
			}
		})
	}
}

func TestResizeKeepsOriginalUntilVerifiedResultAndRecoversAcrossRestart(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	testSizing(t, f, n, device, "mac-vz", "arm64")
	created := f.create(n, "resize-me", f.alice, "create-resize-test")
	runtime := protocol.RuntimeState{ID: created.SandboxID, State: "running", Ready: true, BootID: "original-boot"}
	status, raw := f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(created, runtime))
	decode[protocol.ReportReceipt](t, status, raw, 200)
	path := "/v1/sandboxes/" + created.SandboxID + "/actions"
	resize := protocol.ActionRequest{Action: "resize", ExpectedRevision: 1, Resize: &protocol.VMSizing{VCPU: 1, MemoryMiB: 1536}}
	status, raw = f.request(f.client, f.alice, "POST", path, "while-running", resize)
	decode[protocol.APIError](t, status, raw, 409)
	status, raw = f.request(f.client, f.alice, "POST", path, "clean-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
	stop := decode[protocol.Operation](t, status, raw, 202)
	runtime.State, runtime.Ready, runtime.BootID = "stopped", false, ""
	status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(stop, runtime))
	decode[protocol.ReportReceipt](t, status, raw, 200)
	original, err := get[protocol.Sandbox](f.s.store.db, "sandbox", created.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	resize.ExpectedRevision = original.Revision
	status, raw = f.request(f.client, f.alice, "POST", path, "resize-smaller", resize)
	queued := decode[protocol.Operation](t, status, raw, 202)
	status, raw = f.request(f.client, f.alice, "POST", path, "resize-smaller", resize)
	if replay := decode[protocol.Operation](t, status, raw, 202); replay.ID != queued.ID {
		t.Fatal("resize replay changed operation")
	}
	status, raw = f.request(f.client, f.alice, "POST", path, "blocked-start", protocol.ActionRequest{Action: "start", ExpectedRevision: queued.ExpectedRevision})
	if got := decode[protocol.APIError](t, status, raw, 409).Code; got != "operation_pending" {
		t.Fatal(got)
	}
	status, raw = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	command := decode[protocol.Desired](t, status, raw, 200).Commands[0]
	if command.Sandbox.Resources != original.Resources || *command.Operation.Resize != *resize.Resize {
		t.Fatal("dispatch changed the committed sizing or lost the requested sizing")
	}
	status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(queued, runtime))
	decode[protocol.APIError](t, status, raw, 409)
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	status, raw = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	if commands := decode[protocol.Desired](t, status, raw, 200).Commands; len(commands) != 1 || commands[0].Operation.ID != queued.ID {
		t.Fatal("lost resize after control restart")
	}
	done := resultFor(queued, runtime)
	done.Results[0].Resized = *resize.Resize
	status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", done)
	decode[protocol.ReportReceipt](t, status, raw, 200)
	after, err := get[protocol.Sandbox](f.s.store.db, "sandbox", original.ID)
	if err != nil || after.Resources != resize.Resize.Apply(original.Resources) || after.WorkDiskID != original.WorkDiskID ||
		after.BootID != original.BootID || after.Generation != original.Generation || after.Owner != original.Owner {
		t.Fatalf("resize changed identity or result: %+v, %v", after, err)
	}
}

func TestResizeRechecksMemberBeforeDispatchAndCanRecoverAfterRevocation(t *testing.T) {
	for _, dispatched := range []bool{false, true} {
		t.Run(map[bool]string{true: "dispatched", false: "pending"}[dispatched], func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			testSizing(t, f, n, device, "mac-vz", "arm64")
			created := f.create(n, "member-sandbox", f.bob, "member-box")
			runtime := protocol.RuntimeState{ID: created.SandboxID, State: "running", Ready: true, BootID: "initial"}
			status, raw := f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(created, runtime))
			decode[protocol.ReportReceipt](t, status, raw, 200)
			path := "/v1/sandboxes/" + created.SandboxID + "/actions"
			status, raw = f.request(f.client, f.bob, "POST", path, "member-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
			stopped := decode[protocol.Operation](t, status, raw, 202)
			runtime.State, runtime.Ready, runtime.BootID = "stopped", false, ""
			status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(stopped, runtime))
			decode[protocol.ReportReceipt](t, status, raw, 200)
			request := protocol.ActionRequest{Action: "resize", ExpectedRevision: stopped.ExpectedRevision,
				Resize: &protocol.VMSizing{VCPU: 1, MemoryMiB: 1536}}
			status, raw = f.request(f.client, f.bob, "POST", path, "member-resize", request)
			op := decode[protocol.Operation](t, status, raw, 202)
			commands := func() []protocol.Command {
				status, raw := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
				return decode[protocol.Desired](t, status, raw, 200).Commands
			}
			if dispatched {
				if first := commands(); len(first) != 1 || first[0].ResizeRecoveryOnly {
					t.Fatal("authorized resize was not dispatched")
				}
			}
			status, raw = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
			decode[map[string]bool](t, status, raw, 200)
			current := commands()
			if !dispatched {
				if len(current) != 0 {
					t.Fatal("revoked actor reached resize dispatch")
				}
				return
			}
			if len(current) != 1 || !current[0].ResizeRecoveryOnly {
				t.Fatalf("dispatched resize did not enter recovery-only path: %+v", current)
			}
			failed := resultFor(op, runtime)
			failed.Results[0].State = "failed"
			failed.Results[0].Error = "resize authorization changed before commit"
			status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", failed)
			decode[protocol.ReportReceipt](t, status, raw, 200)
			after, err := get[protocol.Sandbox](f.s.store.db, "sandbox", created.SandboxID)
			if err != nil || !after.AccessRevoked || !after.Resources.Sizing().IsDefault() {
				t.Fatalf("rejected resize changed resources or access: %v, %+v", err, after)
			}
		})
	}
}

func TestSizingConcurrentCreatesShareOneBudget(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	testSizing(t, f, n, device, "mac-vz", "arm64")
	start := make(chan struct{})
	codes := make(chan int, 2)
	for _, name := range []string{"concurrent-first", "concurrent-second"} {
		b := spec(n.ID, name)
		b.Resources.VCPU = 4
		go func() {
			<-start
			status, _ := f.request(f.client, f.alice, "POST", "/v1/sandboxes", name, b)
			codes <- status
		}()
	}
	close(start)
	x, y := <-codes, <-codes
	if min(x, y) != 202 || max(x, y) != 409 {
		t.Fatalf("one request must reserve the node budget, got %d and %d", x, y)
	}
}

func TestResizeRejectsMismatchedLifecycleAndOldNodeAcrossControlRestart(t *testing.T) {
	for _, tc := range []struct {
		name, desired, observed, code string
		sizing                        bool
	}{
		{"desired-stopped-observed-running", "stopped", "running", "invalid_state", true},
		{"desired-running-observed-stopped", "running", "stopped", "invalid_state", true},
		{"stopped-on-legacy-node", "stopped", "stopped", "resource_sizing_unavailable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			if tc.sizing {
				testSizing(t, f, n, device, "mac-vz", "arm64")
			}
			box := spec(n.ID, "existing")
			box.ID, box.WorkDiskID, box.Project, box.Owner = "sbx-existing", "disk-existing", f.cfg.Project, "alice"
			box.Desired, box.Observed, box.Readiness = tc.desired, tc.observed, "notready"
			box.Revision, box.Generation = 5, 2
			if err := put(f.s.store.db, "sandbox", box.ID, box); err != nil {
				t.Fatal(err)
			}
			f.http.Close()
			if err := f.s.Close(); err != nil {
				t.Fatal(err)
			}
			f.start()
			status, raw := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
			if desired := decode[protocol.Desired](t, status, raw, 200); len(desired.Commands) != 0 {
				t.Fatal("reconnecting a mismatched sandbox triggered automatic mutation")
			}
			body := protocol.ActionRequest{Action: "resize", ExpectedRevision: box.Revision,
				Resize: &protocol.VMSizing{VCPU: 1, MemoryMiB: 1536}}
			status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.ID+"/actions", "rejected-resize", body)
			if outcome := decode[protocol.APIError](t, status, raw, 409); outcome.Code != tc.code {
				t.Fatal(outcome)
			}
			after, err := get[protocol.Sandbox](f.s.store.db, "sandbox", box.ID)
			if err != nil || after.ID != box.ID || after.WorkDiskID != box.WorkDiskID || after.Resources != box.Resources ||
				after.Revision != box.Revision || after.Generation != box.Generation {
				t.Fatalf("rejected resize changed existing data: %+v, %v", after, err)
			}
			if ops, err := list[protocol.Operation](f.s.store.db, "operation"); err != nil || len(ops) != 0 {
				t.Fatalf("rejected resize queued work: %v, %v", ops, err)
			}
		})
	}
}
