package control

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func TestReviewOwnerAccessAfterPendingStopCancelled(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	setShare(t, f, b.ID, "manage")
	check := func(label string) {
		status, body := f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: b.ID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
		t.Logf("%s: owner connection status %d", label, status)
		if status != 201 {
			t.Errorf("owner connection %s: %s", label, body)
		}
	}
	check("before")
	status, body := f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "pending-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: b.Revision})
	op := decode[protocol.Operation](t, status, body, 202)
	setShare(t, f, b.ID, "view")
	status, body = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	commands := decode[protocol.Desired](t, status, body, 200)
	stored, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || stored.State != "cancelled" || len(commands.Commands) != 0 {
		t.Fatal("did not cancel before dispatch")
	}
	t.Logf("op=%s commands=%d desired=%s observed=%s", stored.State, len(commands.Commands), commands.Sandboxes[0].Desired, commands.Sandboxes[0].Observed)
	check("after")
}

func TestReviewRemoteCleanupAfterRevocation(t *testing.T) {
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/machines" {
			write(w, 202, ProviderOperation{ID: "op_created", MachineID: "m_test", Type: "create", State: "succeeded"})
			return
		}
		if r.Method == "GET" {
			write(w, 200, remoteMachine("m_test"))
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	})
	op := remoteCreate(t, f, f.bob, "review", "create-review")
	if op.State != "succeeded" {
		t.Fatal("create: ", op.State)
	}
	path := "/v1/remote/sandboxes/" + op.SandboxID
	status, raw := f.request(f.client, f.bob, "POST", path+"/actions", "test-suspend", protocol.RemoteActionRequest{Action: "suspend"})
	lost := decode[protocol.RemoteOperation](t, status, raw, 202)
	if lost.State != "unknown" || lost.ProviderOperationID != "" {
		t.Fatalf("unexpected outcome: %+v", lost)
	}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, status, raw, 200)
	f.restart()
	status, raw = f.request(f.client, f.alice, "GET", path, "", nil)
	b := decode[protocol.RemoteSandbox](t, status, raw, 200)
	t.Logf("provider refresh=%s after lost response to suspend, original user revoked", b.State)
	for _, action := range []string{"stop", "delete"} {
		status, raw = f.request(f.client, f.alice, "POST", path+"/actions", "cleanup-"+action, protocol.RemoteActionRequest{Action: action, ConfirmDelete: b.ID})
		if status != 202 {
			t.Errorf("project owner %s: status=%d %s", action, status, raw)
		}
	}
}

func TestReviewLateProviderStatus(t *testing.T) {
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		write(w, 202, ProviderOperation{ID: "op_creating", MachineID: "m_test", Type: "create", State: "running"})
	})
	op := remoteCreate(t, f, f.bob, "review", "create-review")
	if op.State != "running" {
		t.Fatal("create: ", op.State)
	}
	v, err := f.s.saveRemoteResult(op.ID, ProviderOperation{ID: "op_creating", MachineID: "m_test", Type: "create", State: "queued"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.State != "running" {
		t.Errorf("stale queued reply regressed operation from %s to %s", op.State, v.State)
	}
}

// A lost stop is still unknown. Replaying its key after cleanup must not
// reach the provider, mutate a deleted machine, or claim a successful stop.
func TestRemoteCleanupGuardsAndReplay(t *testing.T) {
	var reads, stops, deletes atomic.Int32
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/machines":
			write(w, 202, ProviderOperation{ID: "op_create", MachineID: "m_owned", Type: "create", State: "succeeded"})
		case r.Method == "GET":
			m := remoteMachine("m_owned")
			switch reads.Add(1) {
			case 1:
				m.OperationID = "op_busy"
			case 2:
				m.Metadata = map[string]string{"hybridbox_id": "another"}
			case 3:
				m.DesiredState = "stopped"
			}
			write(w, 200, m)
		case strings.HasSuffix(r.URL.Path, "/stop"):
			stops.Add(1)
			w.WriteHeader(503)
		case r.Method == "DELETE":
			deletes.Add(1)
			write(w, 202, ProviderOperation{ID: "op_delete", MachineID: "m_owned", Type: "delete", State: "succeeded"})
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	create := remoteCreate(t, f, f.bob, "cleanup", "guard-create")
	path := "/v1/remote/sandboxes/" + create.SandboxID + "/actions"
	act := func(action, key, confirm string, want int) protocol.RemoteOperation {
		t.Helper()
		code, raw := f.request(f.client, f.alice, "POST", path, key, protocol.RemoteActionRequest{Action: action, ConfirmDelete: confirm})
		if code != want {
			t.Fatalf("%s want %d got %d: %s", action, want, code, raw)
		}
		if want == 202 {
			return decode[protocol.RemoteOperation](t, code, raw, want)
		}
		return protocol.RemoteOperation{}
	}
	lost := act("stop", "lost-stop", "", 202)
	if lost.State != "unknown" {
		t.Fatal(lost)
	}
	act("delete", "try-delete", create.SandboxID, 409)
	code, raw := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, code, raw, 200)
	act("delete", "try-delete", "", 400)
	act("start", "try-start", "", 403)
	act("stop", "another-stop", "", 409)
	if reads.Load() != 0 {
		t.Fatal("unauthorized cleanup queried provider")
	}
	for range 3 {
		act("delete", "try-delete", create.SandboxID, 409)
	}
	if deletes.Load() != 0 {
		t.Fatal("cleanup raced an outstanding or mismatched machine")
	}
	cleanup := act("delete", "try-delete", create.SandboxID, 202)
	if cleanup.State != "succeeded" {
		t.Fatalf("delete did not finish: %+v", cleanup)
	}
	f.restart()
	old := act("stop", "lost-stop", "", 202)
	if old.ID != lost.ID || old.State != "unknown" || !strings.Contains(old.Error, cleanup.ID) {
		t.Fatal("lost audit link", old)
	}
	again := act("delete", "try-delete", create.SandboxID, 202)
	if again.ID != cleanup.ID || stops.Load() != 1 || deletes.Load() != 1 {
		t.Fatal("duplicate provider operation")
	}
	_, err := f.s.saveRemoteResult(lost.ID, ProviderOperation{ID: "op_late", MachineID: "m_owned", Type: "stop", State: "succeeded"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	box, err := get[protocol.RemoteSandbox](f.s.store.db, "remote-sandbox", create.SandboxID)
	if err != nil || box.State != "deleted" || box.LastOperationID != cleanup.ID {
		t.Fatal("stale result replaced cleanup", box, err)
	}
}

func TestRemoteCleanupConcurrentRequests(t *testing.T) {
	var deletes atomic.Int32
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/machines":
			write(w, 202, ProviderOperation{ID: "op_created", MachineID: "m_shared", Type: "create", State: "succeeded"})
		case r.Method == "GET":
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			write(w, 200, remoteMachine("m_shared"))
		case r.Method == "DELETE":
			deletes.Add(1)
			write(w, 202, ProviderOperation{ID: "op_done", MachineID: "m_shared", Type: "delete", State: "succeeded"})
		default:
			w.WriteHeader(503)
		}
	})
	create := remoteCreate(t, f, f.bob, "cleanup", "concurrent-create")
	path := "/v1/remote/sandboxes/" + create.SandboxID + "/actions"
	code, raw := f.request(f.client, f.bob, "POST", path, "lost-suspend", protocol.RemoteActionRequest{Action: "suspend"})
	if decode[protocol.RemoteOperation](t, code, raw, 202).State != "unknown" {
		t.Fatal("lost fixture")
	}
	code, raw = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, code, raw, 200)
	results := make(chan int, 2)
	for _, key := range []string{"cleanup-1", "cleanup-2"} {
		go func() {
			code, _ := f.request(f.client, f.alice, "POST", path, key, protocol.RemoteActionRequest{Action: "delete", ConfirmDelete: create.SandboxID})
			results <- code
		}()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("cleanup blocked another preflight")
		}
	}
	close(release)
	first, second := <-results, <-results
	if !((first == 202 && second == 409) || (first == 409 && second == 202)) || deletes.Load() != 1 {
		t.Fatalf("cleanup statuses %d/%d, deletes %d", first, second, deletes.Load())
	}
}

func TestRemoteOlderPollCannotReplaceRunningMachine(t *testing.T) {
	now := time.Now().UTC()
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		write(w, 202, ProviderOperation{ID: "op_async", MachineID: "m_test", Type: "create", State: "running", UpdatedAt: now})
	})
	op := remoteCreate(t, f, f.bob, "review", "older-poll")
	f.restart()
	stale := ProviderOperation{ID: "op_async", MachineID: "m_test", Type: "create", State: "running", UpdatedAt: now.Add(-time.Second), Machine: &ProviderMachine{ID: "m_test", State: "stopped"}}
	if _, err := f.s.saveRemoteResult(op.ID, stale, nil, false); err != nil {
		t.Fatal(err)
	}
	box, err := get[protocol.RemoteSandbox](f.s.store.db, "remote-sandbox", op.SandboxID)
	if err != nil || box.State == "stopped" {
		t.Fatal("stale poll changed machine", box, err)
	}
	stale.State = "succeeded"
	stale.Machine = nil
	stale.UpdatedAt = now.Add(time.Second)
	done, err := f.s.saveRemoteResult(op.ID, stale, nil, false)
	if err != nil || done.State != "succeeded" {
		t.Fatal("fresh completion rejected", done, err)
	}
}

func TestSharedLifecycleDispatchIsDurableAndAppliesOnce(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	setShare(t, f, b.ID, "manage")
	path := "/v1/sandboxes/" + b.ID
	code, raw := f.request(f.client, f.alice, "POST", path+"/processes", "workload-before", protocol.ProcessRequest{Name: "trader", Argv: []string{"/bin/true"}, RestartPolicy: "on-failure"})
	proc := decode[protocol.ProcessStatus](t, code, raw, 202)
	request := protocol.ActionRequest{Action: "stop", ExpectedRevision: b.Revision}
	stop := func(key string) protocol.Operation {
		code, raw := f.request(f.client, f.bob, "POST", path+"/actions", key, request)
		return decode[protocol.Operation](t, code, raw, 202)
	}
	cancelled := stop("cancel-first")
	setShare(t, f, b.ID, "view")
	record, err := get[storedProcess](f.s.store.db, "managed-process", proc.ID)
	if err != nil || record.Desired != "running" || len(record.Envelope) == 0 {
		t.Fatal("undispatched stop mutated process", err)
	}
	setShare(t, f, b.ID, "manage")
	if replay := stop("cancel-first"); replay.ID != cancelled.ID || replay.State != "cancelled" {
		t.Fatal("cancelled request revived")
	}
	issued := stop("dispatch-second")
	// Restart the controller without replacing the device's trust root.
	f.restart()

	poll := func() protocol.Desired {
		code, raw := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
		return decode[protocol.Desired](t, code, raw, 200)
	}
	first := poll()
	second := poll()
	for _, snapshot := range []protocol.Desired{first, second} {
		if len(snapshot.Commands) != 1 || snapshot.Commands[0].Operation.ID != issued.ID || snapshot.Commands[0].Sandbox.Revision != b.Revision+1 ||
			snapshot.Sandboxes[0].Desired != "stopped" || snapshot.Sandboxes[0].Revision != b.Revision+1 || len(snapshot.Processes) != 0 {
			t.Fatalf("inconsistent dispatch %+v", snapshot.Commands)
		}
	}
	after, err := get[storedProcess](f.s.store.db, "managed-process", proc.ID)
	if err != nil || after.Desired != "stopped" || after.Revision != record.Revision+1 || first.PolicyRevision != second.PolicyRevision {
		t.Fatal("dispatch repeated workload changes", err)
	}
	setShare(t, f, b.ID, "view")
	current, err := get[protocol.Sandbox](f.s.store.db, "sandbox", b.ID)
	if err != nil || current.Desired != "stopped" {
		t.Fatal("dispatched command incorrectly rolled back")
	}
}
