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

	for _, tc := range []struct{ command, id string }{
		{"create", "my-dev"}, {"get", "snap-new"}, {"delete", "snap-new"}, {"list", ""},
	} {
		for _, position := range []string{"global", "trailing"} {
			t.Run(tc.command+"/"+position, func(t *testing.T) {
				args := []string{"snapshot", tc.command}
				if tc.command == "delete" {
					args = append(args, "--yes")
				}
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

	out, _, err = callRemoteCLI(config, []string{"snapshot", "delete", "snap-new", "-y"}, "")
	if err != nil || !strings.Contains(out, "deleting") {
		t.Fatalf("delete failed: out=%s err=%v", out, err)
	}

	if _, _, err := callRemoteCLI(config, []string{"snapshot", "get", "../bad"}, ""); err == nil {
		t.Fatal("invalid snapshot ID accepted")
	}
}

func TestSnapshotCLIWaitFailureAndListFilterErrors(t *testing.T) {
	// 1. Storage quota exceeded: op fails, snapshot failed -> --wait returns non-zero with op ID & reason, and --json outputs structured payload.
	t.Run("wait_operation_failed_quota", func(t *testing.T) {
		cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
				_ = json.NewEncoder(w).Encode([]protocol.Sandbox{{ID: "sbx-one", Name: "dev"}})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-one/snapshots":
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(client.SnapshotCreateResponse{
					SnapshotID: "snap-fail",
					Operation:  protocol.Operation{ID: "op-fail-1", Action: "snapshot-create", State: "pending"},
					Snapshot:   protocol.Snapshot{SnapshotID: "snap-fail", State: protocol.SnapshotStateCreating},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op-fail-1":
				_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-fail-1", Action: "snapshot-create", State: "failed", Error: "snapshot_quota_exceeded"})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-fail":
				_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-fail", State: protocol.SnapshotStateFailed, Reason: "snapshot_quota_exceeded"})
			default:
				http.NotFound(w, r)
			}
		})
		out, _, err := callRemoteCLI(cfg, []string{"--json", "snapshot", "create", "dev", "--idempotency-key", "retry-key-1", "--wait"}, "")
		if err == nil {
			t.Fatal("expected non-zero error for failed snapshot operation")
		}
		if !strings.Contains(err.Error(), "op-fail-1") || !strings.Contains(err.Error(), "snapshot_quota_exceeded") {
			t.Fatalf("error missing op ID or reason: %v", err)
		}
		if !strings.Contains(out, `"id":"op-fail-1"`) || !strings.Contains(out, `"reason":"snapshot_quota_exceeded"`) {
			t.Fatalf("json output missing operation_id or reason: %s", out)
		}
	})

	// 2. Final GET /v1/snapshots/{id} fails after op succeeded -> --wait MUST return non-zero error.
	t.Run("wait_final_get_fails", func(t *testing.T) {
		cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
				_ = json.NewEncoder(w).Encode([]protocol.Sandbox{{ID: "sbx-one", Name: "dev"}})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-one/snapshots":
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(client.SnapshotCreateResponse{
					SnapshotID: "snap-get-err",
					Operation:  protocol.Operation{ID: "op-get-err", Action: "snapshot-create", State: "pending"},
					Snapshot:   protocol.Snapshot{SnapshotID: "snap-get-err", State: protocol.SnapshotStateCreating},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op-get-err":
				_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-get-err", Action: "snapshot-create", State: "succeeded"})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-get-err":
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": "internal", "message": "db down"})
			default:
				http.NotFound(w, r)
			}
		})
		_, _, err := callRemoteCLI(cfg, []string{"snapshot", "create", "dev", "--wait"}, "")
		if err == nil || !strings.Contains(err.Error(), "op-get-err") {
			t.Fatalf("expected error on final GetSnapshot failure, got: %v", err)
		}
	})

	// 3. Operation succeeded but snapshot state is failed -> --wait MUST return non-zero error.
	t.Run("wait_snapshot_not_ready", func(t *testing.T) {
		cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
				_ = json.NewEncoder(w).Encode([]protocol.Sandbox{{ID: "sbx-one", Name: "dev"}})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-one/snapshots":
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(client.SnapshotCreateResponse{
					SnapshotID: "snap-split",
					Operation:  protocol.Operation{ID: "op-split", Action: "snapshot-create", State: "pending"},
					Snapshot:   protocol.Snapshot{SnapshotID: "snap-split", State: protocol.SnapshotStateCreating},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op-split":
				_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-split", Action: "snapshot-create", State: "succeeded"})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-split":
				_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-split", State: protocol.SnapshotStateFailed, Reason: "snapshot_quota_exceeded"})
			default:
				http.NotFound(w, r)
			}
		})
		out, _, err := callRemoteCLI(cfg, []string{"--json", "snapshot", "create", "dev", "--wait"}, "")
		if err == nil || !strings.Contains(err.Error(), "op-split") || !strings.Contains(err.Error(), "snapshot_quota_exceeded") {
			t.Fatalf("expected error for non-ready snapshot, got: %v", err)
		}
		if !strings.Contains(out, `"state":"failed"`) {
			t.Fatalf("expected failed snapshot in json output: %s", out)
		}
	})

	// 4. P2-4: snapshot list --sandbox MUST propagate network/500 and ambiguous-name errors,
	// while still permitting explicit valid IDs for deleted sandboxes.
	t.Run("list_sandbox_errors_and_deleted_id", func(t *testing.T) {
		// 4a. Server error on /v1/sandboxes must NOT be swallowed!
		errCfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/sandboxes" {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": "unavailable", "message": "control unreachable"})
				return
			}
			t.Errorf("should not reach %s when sandbox lookup failed", r.URL.Path)
			http.NotFound(w, r)
		})
		if _, _, err := callRemoteCLI(errCfg, []string{"snapshot", "list", "--sandbox", "sbx-valid-id"}, ""); err == nil {
			t.Fatal("network/503 error on /v1/sandboxes was swallowed")
		}

		// 4b. Ambiguous sandbox name must NOT be swallowed even though "dev" is a ValidID!
		var listQuery string
		ambigCfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/sandboxes":
				_ = json.NewEncoder(w).Encode([]protocol.Sandbox{
					{ID: "sbx-1", Name: "dev"},
					{ID: "sbx-2", Name: "dev"},
				})
			case "/v1/snapshots":
				listQuery = r.URL.RawQuery
				_ = json.NewEncoder(w).Encode([]protocol.Snapshot{{SnapshotID: "snap-del", SourceSandboxID: "sbx-deleted", State: protocol.SnapshotStateReady}})
			default:
				http.NotFound(w, r)
			}
		})
		if _, _, err := callRemoteCLI(ambigCfg, []string{"snapshot", "list", "--sandbox", "dev"}, ""); err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguous sandbox name error, got: %v", err)
		}

		// 4c. Deleted sandbox ID (not in /v1/sandboxes, valid ID) succeeds and filters by sandbox_id.
		out, _, err := callRemoteCLI(ambigCfg, []string{"--json", "snapshot", "list", "--sandbox", "sbx-deleted"}, "")
		if err != nil || listQuery != "sandbox_id=sbx-deleted" || !strings.Contains(out, "snap-del") {
			t.Fatalf("deleted sandbox ID filter failed: query=%q out=%s err=%v", listQuery, out, err)
		}
	})
}
