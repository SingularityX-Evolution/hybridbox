package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestSnapshotCLICommands(t *testing.T) {
	var createdReq protocol.SnapshotCreateRequest
	var gotIdem string
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
			_ = json.NewEncoder(w).Encode([]protocol.Sandbox{{ID: "sbx-one", Name: "my-dev"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-one/snapshots":
			_ = json.NewDecoder(r.Body).Decode(&createdReq)
			gotIdem = r.Header.Get("Idempotency-Key")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.SnapshotCreateResponse{
				SnapshotID: "snap-new",
				Operation:  protocol.Operation{ID: "op-snap", Action: "snapshot-create", State: "pending"},
				Snapshot:   protocol.Snapshot{SnapshotID: "snap-new", Name: createdReq.Name, State: protocol.SnapshotStateCreating},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op-snap":
			_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-snap", Action: "snapshot-create", State: "succeeded"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-new":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-new", Name: "before-refactor", SourceSandboxID: "sbx-one", State: protocol.SnapshotStateReady, Arch: "arm64", LogicalBytes: 1024, StoredBytes: 512, ChunkCount: 1})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots":
			_ = json.NewEncoder(w).Encode([]protocol.Snapshot{{SnapshotID: "snap-new", Name: "before-refactor", SourceSandboxID: "sbx-one", State: protocol.SnapshotStateReady, Arch: "arm64"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/snapshots/snap-new":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-new", State: protocol.SnapshotStateDeleting})
		default:
			t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})

	out, _, err := callRemoteCLI(config, []string{"--json", "snapshot", "create", "my-dev", "--name", "before-refactor", "--parent", "snap-base", "--idempotency-key", "stable-snap-key", "--wait"}, "")
	if err != nil || !strings.Contains(out, `"snapshot_id":"snap-new"`) || !strings.Contains(out, `"state":"ready"`) {
		t.Fatalf("create failed: out=%s err=%v", out, err)
	}
	if createdReq.Name != "before-refactor" || createdReq.ParentSnapshotID != "snap-base" || gotIdem != "stable-snap-key" {
		t.Fatalf("create payload mismatch: %+v idem=%q", createdReq, gotIdem)
	}

	out, _, err = callRemoteCLI(config, []string{"snapshot", "list", "--sandbox", "my-dev"}, "")
	if err != nil || !strings.Contains(out, "snap-new") || !strings.Contains(out, "before-refactor") {
		t.Fatalf("list failed: out=%s err=%v", out, err)
	}

	out, _, err = callRemoteCLI(config, []string{"--json", "snapshot", "get", "snap-new"}, "")
	if err != nil || !strings.Contains(out, `"snapshot_id":"snap-new"`) {
		t.Fatalf("get failed: out=%s err=%v", out, err)
	}

	out, _, err = callRemoteCLI(config, []string{"snapshot", "delete", "snap-new"}, "")
	if err != nil || !strings.Contains(out, "deleting") {
		t.Fatalf("delete failed: out=%s err=%v", out, err)
	}

	if _, _, err := callRemoteCLI(config, []string{"snapshot", "get", "../bad"}, ""); err == nil {
		t.Fatal("invalid snapshot ID accepted")
	}
}
