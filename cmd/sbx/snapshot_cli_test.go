package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestSBXSnapshotCLICommands(t *testing.T) {
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
			_ = json.NewEncoder(w).Encode([]protocol.Sandbox{{ID: "sbx-one", Name: "my-dev"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-one/snapshots":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.SnapshotCreateResponse{
				SnapshotID: "snap-new",
				Operation:  protocol.Operation{ID: "op-snap", Action: "snapshot-create", State: "pending"},
				Snapshot:   protocol.Snapshot{SnapshotID: "snap-new", Name: "cp1", State: protocol.SnapshotStateCreating},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots":
			_ = json.NewEncoder(w).Encode([]protocol.Snapshot{{SnapshotID: "snap-new", Name: "cp1", SourceSandboxID: "sbx-one", State: protocol.SnapshotStateReady, Arch: "amd64"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-new":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-new", Name: "cp1", State: protocol.SnapshotStateReady})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/snapshots/snap-new":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-new", State: protocol.SnapshotStateDeleting})
		default:
			http.NotFound(w, r)
		}
	})

	out, _, err := callRemoteCLI(config, []string{"--json", "snapshot", "create", "my-dev", "--name", "cp1"}, "")
	if err != nil || !strings.Contains(out, `"snapshot_id":"snap-new"`) {
		t.Fatalf("sbx snapshot create failed: %s %v", out, err)
	}
	out, _, err = callRemoteCLI(config, []string{"snapshot", "list"}, "")
	if err != nil || !strings.Contains(out, "snap-new") {
		t.Fatalf("sbx snapshot list failed: %s %v", out, err)
	}
	out, _, err = callRemoteCLI(config, []string{"snapshot", "get", "snap-new"}, "")
	if err != nil || !strings.Contains(out, "snap-new") {
		t.Fatalf("sbx snapshot get failed: %s %v", out, err)
	}
	out, _, err = callRemoteCLI(config, []string{"--json", "snapshot", "delete", "snap-new"}, "")
	if err != nil || !strings.Contains(out, `"state":"deleting"`) {
		t.Fatalf("sbx snapshot delete failed: %s %v", out, err)
	}
}
