package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestM2CreateFromSnapshot(t *testing.T) {
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes":
			_ = json.NewEncoder(w).Encode([]protocol.Node{{ID: "node-one"}})
		case "/v1/sandboxes":
			var b protocol.Sandbox
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.FromSnapshotID != "snap-one" || b.WorkDiskID != "" {
				t.Errorf("invalid clone %+v %v", b, err)
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-clone", State: "pending"})
		default:
			http.NotFound(w, r)
		}
	})
	env := filepath.Join(t.TempDir(), "env.json")
	if err := os.WriteFile(env, []byte(`{"id":"env"}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"create", "--no-wait", "clone", "--node", "node-one", "--runtime", "mac-vz", "--environment", env, "--from-snapshot"}
	if _, _, err := callRemoteCLI(config, append(args, "snap-one"), ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := callRemoteCLI(config, append(args, "../invalid"), ""); err == nil {
		t.Fatal("invalid ID accepted")
	}
	if !validCLIMetric("storage_mib_seconds") {
		t.Fatal("storage metric unavailable")
	}
}
