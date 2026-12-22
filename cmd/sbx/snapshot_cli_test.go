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

	for _, tc := range []struct{ command, id string }{
		{"create", "my-dev"}, {"get", "snap-new"}, {"delete", "snap-new"}, {"list", ""},
	} {
		for _, position := range []string{"global", "trailing"} {
			t.Run(tc.command+"/"+position, func(t *testing.T) {
				args := []string{"snapshot", tc.command}
				if tc.id != "" {
					args = append(args, tc.id)
				}
				if position == "global" {
					args = append([]string{"--json"}, args...)
				} else {
					args = append(args, "--json")
				}
				out, _, err := callRemoteCLI(config, args, "")
				if err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, "snap-new") {
					t.Fatalf("args=%v output=%q err=%v", args, out, err)
				}
			})
		}
	}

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

func TestSBXSnapshotCLIWaitFailureAndListFilterErrors(t *testing.T) {
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
			_ = json.NewEncoder(w).Encode([]protocol.Sandbox{
				{ID: "sbx-1", Name: "dup"},
				{ID: "sbx-2", Name: "dup"},
				{ID: "sbx-3", Name: "unique"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-3/snapshots":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.SnapshotCreateResponse{
				SnapshotID: "snap-err",
				Operation:  protocol.Operation{ID: "op-err", Action: "snapshot-create", State: "pending"},
				Snapshot:   protocol.Snapshot{SnapshotID: "snap-err", State: protocol.SnapshotStateCreating},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op-err":
			_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-err", Action: "snapshot-create", State: "failed", Error: "snapshot_quota_exceeded"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-err":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-err", State: protocol.SnapshotStateFailed, Reason: "snapshot_quota_exceeded"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots":
			_ = json.NewEncoder(w).Encode([]protocol.Snapshot{{SnapshotID: "snap-old", SourceSandboxID: "sbx-gone", State: protocol.SnapshotStateReady}})
		default:
			http.NotFound(w, r)
		}
	})

	out, _, err := callRemoteCLI(cfg, []string{"--json", "snapshot", "create", "unique", "--wait"}, "")
	if err == nil || !strings.Contains(err.Error(), "op-err") || !strings.Contains(err.Error(), "snapshot_quota_exceeded") {
		t.Fatalf("expected sbx wait failure with op ID and reason, got: %v", err)
	}
	if !strings.Contains(out, `"id":"op-err"`) {
		t.Fatalf("json output missing op-err: %s", out)
	}

	if _, _, err := callRemoteCLI(cfg, []string{"snapshot", "list", "--sandbox", "dup"}, ""); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous name error, got: %v", err)
	}
	out, _, err = callRemoteCLI(cfg, []string{"--json", "snapshot", "list", "--sandbox", "sbx-gone"}, "")
	if err != nil || !strings.Contains(out, "snap-old") {
		t.Fatalf("expected deleted sandbox ID filter to succeed: out=%s err=%v", out, err)
	}
}
