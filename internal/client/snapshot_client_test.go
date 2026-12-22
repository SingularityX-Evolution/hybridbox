package client

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestSnapshotClientCRUDAndValidation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx-one/snapshots":
			var req protocol.SnapshotCreateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(SnapshotCreateResponse{
				SnapshotID: "snap-one",
				Operation:  protocol.Operation{ID: "op-snap", Action: "snapshot-create", State: "pending"},
				Snapshot:   protocol.Snapshot{SnapshotID: "snap-one", Name: req.Name, State: protocol.SnapshotStateCreating},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots":
			_ = json.NewEncoder(w).Encode([]protocol.Snapshot{{SnapshotID: "snap-one", SourceSandboxID: r.URL.Query().Get("sandbox_id"), State: protocol.SnapshotStateReady}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/snapshots/snap-one":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-one", State: protocol.SnapshotStateReady})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/snapshots/snap-one":
			_ = json.NewEncoder(w).Encode(protocol.Snapshot{SnapshotID: "snap-one", State: protocol.SnapshotStateDeleting})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{URL: srv.URL, CAFile: ca, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx := context.Background()
	resp, err := c.CreateSnapshot(ctx, "sbx-one", protocol.SnapshotCreateRequest{Name: "daily"}, "idem-12345678")
	if err != nil || resp.SnapshotID != "snap-one" || resp.Operation.ID != "op-snap" {
		t.Fatalf("CreateSnapshot: %+v err=%v", resp, err)
	}
	list, err := c.ListSnapshots(ctx, "sbx-one")
	if err != nil || len(list) != 1 || list[0].SourceSandboxID != "sbx-one" {
		t.Fatalf("ListSnapshots: %+v err=%v", list, err)
	}
	got, err := c.GetSnapshot(ctx, "snap-one")
	if err != nil || got.SnapshotID != "snap-one" {
		t.Fatalf("GetSnapshot: %+v err=%v", got, err)
	}
	del, err := c.DeleteSnapshot(ctx, "snap-one")
	if err != nil || del.State != protocol.SnapshotStateDeleting {
		t.Fatalf("DeleteSnapshot: %+v err=%v", del, err)
	}

	// Invalid IDs fail client-side before network.
	if _, err := c.GetSnapshot(ctx, "../bad"); err == nil {
		t.Fatal("invalid snapshot ID accepted")
	}
	if _, err := c.CreateSnapshot(ctx, "../bad", protocol.SnapshotCreateRequest{}, "idem-12345678"); err == nil {
		t.Fatal("invalid sandbox ID accepted")
	}
}
