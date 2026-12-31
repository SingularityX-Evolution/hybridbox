package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestVolumeCLI(t *testing.T) {
	for _, tc := range []struct{ cmd, method, path string }{
		{"create data --size-bytes 4096", "POST", ""},
		{"create --name data --size-bytes 4096", "POST", ""},
		{"ls", "GET", ""}, {"list", "GET", ""}, {"get vol-data", "GET", "/vol-data"},
		{"rm vol-data -y", "DELETE", "/vol-data"}, {"delete vol-data --yes", "DELETE", "/vol-data"},
		{"recover-fence vol-data --writer-epoch 3 --yes", "POST", "/vol-data/recover-fence"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.method || r.URL.Path != "/v1/volumes"+tc.path {
					t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
				}
				if tc.method == "POST" {
					if tc.path == "" {
						var q protocol.VolumeCreateRequest
						if json.NewDecoder(r.Body).Decode(&q) != nil || q.Name != "data" || q.SizeBytes != 4096 {
							t.Error(q)
						}
					} else {
						var q protocol.VolumeRecovery
						if json.NewDecoder(r.Body).Decode(&q) != nil || q.WriterEpoch != 3 {
							t.Error(q)
						}
					}
				}
				v := protocol.Volume{ID: "vol-data", Name: "data"}
				if tc.path == "" && tc.method == "GET" {
					_ = json.NewEncoder(w).Encode([]protocol.Volume{v})
				} else {
					_ = json.NewEncoder(w).Encode(v)
				}
			})
			out, _, err := callRemoteCLI(cfg, strings.Fields("volume "+tc.cmd+" --json"), "")
			if err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, "vol-data") {
				t.Fatal(out, err)
			}
		})
	}
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) { t.Error("invalid invocation reached server") })
	for _, args := range []string{"get ../other", "create bad --size-bytes 1", "recover-fence vol-one --yes", "recover-fence vol-one --writer-epoch 1", "delete vol-one"} {
		if _, _, err := callRemoteCLI(config, strings.Fields("volume "+args), ""); err == nil {
			t.Fatal(args)
		}
	}
}

func TestCreateBDSFlag(t *testing.T) {
	var createdVol protocol.VolumeCreateRequest
	var createdBox protocol.CreateSandboxRequest
	var failSandbox bool
	var volumeDeletes int

	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/nodes":
			_ = json.NewEncoder(w).Encode([]protocol.Node{{
				ID: "node-bds", Name: "bds-host", OwnerKind: "project",
				Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true, BDS: true}},
				Status:       &protocol.NodeStatus{Phase: "ready", Environments: []protocol.Environment{{ID: "ubuntu-arm64", Arch: "arm64", Image: "https://example.test/img", ImageSHA256: strings.Repeat("a", 64)}}},
			}})
		case r.Method == "POST" && r.URL.Path == "/v1/volumes":
			if err := json.NewDecoder(r.Body).Decode(&createdVol); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(protocol.Volume{ID: "vol-auto01", Name: createdVol.Name, SizeBytes: createdVol.SizeBytes, State: protocol.VolumeAvailable})
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/volumes/"):
			volumeDeletes++
			w.WriteHeader(200)
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
			if err := json.NewDecoder(r.Body).Decode(&createdBox); err != nil {
				t.Fatal(err)
			}
			if failSandbox {
				w.WriteHeader(409)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "node_capacity", Message: "node full"})
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-bds", SandboxID: "sbx-bds", Action: "create", State: "pending"})
		default:
			t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})

	// Mutual exclusion: --bds and --volume must fail with exact error without contacting server.
	_, stderr, err := callRemoteCLI(cfg, []string{"create", "dev", "--egress", "offline", "--bds", "--volume", "vol-existing"}, "")
	if err == nil || !strings.Contains(stderr, "choose --bds or --volume") {
		t.Fatalf("expected mutual exclusion error, err=%v stderr=%q", err, stderr)
	}
	if _, _, err := callRemoteCLI(cfg, []string{"create", "dev", "--egress", "offline", "--bds", "--disk", "1025"}, ""); err == nil {
		t.Fatal("expected disk > 1024 GiB error")
	}

	// Happy path: --bds creates volume sized to --disk GiB and attaches it (with --json immediately after --bds).
	out, _, err := callRemoteCLI(cfg, []string{"create", "dev-bds", "--egress", "offline", "--node", "node-bds", "--disk", "8", "--no-wait", "--bds", "--json"}, "")
	if err != nil || !strings.Contains(out, `"id":"op-bds"`) {
		t.Fatalf("bds create failed: out=%q err=%v", out, err)
	}
	if createdVol.Name != "dev-bds-vol" || createdVol.SizeBytes != 8<<30 {
		t.Fatalf("unexpected volume create request: %+v", createdVol)
	}
	if createdBox.VolumeID != "vol-auto01" || createdBox.Resources.DiskGiB != 8 || createdBox.Runtime != "mac-vz" {
		t.Fatalf("unexpected sandbox create request: %+v", createdBox)
	}

	// Sandbox creation failure after volume creation must report volume_id in JSON and text stderr and never delete the volume.
	failSandbox = true
	_, jsonStderr, err := callRemoteCLI(cfg, []string{"create", "dev-fail", "--egress", "offline", "--node", "node-bds", "--disk", "4", "--no-wait", "--bds", "--json"}, "")
	if err == nil {
		t.Fatal("expected sandbox creation error")
	}
	var errPayload struct {
		Error errorDetail `json:"error"`
	}
	if json.Unmarshal([]byte(jsonStderr), &errPayload) != nil || errPayload.Error.VolumeID != "vol-auto01" || errPayload.Error.Exit != 5 || !strings.Contains(errPayload.Error.Message, "vol-auto01") {
		t.Fatalf("expected structured volume_id error, got stderr=%q err=%v", jsonStderr, err)
	}
	_, textStderr, err := callRemoteCLI(cfg, []string{"create", "dev-fail-text", "--egress", "offline", "--node", "node-bds", "--disk", "4", "--no-wait", "--bds"}, "")
	if err == nil || !strings.Contains(textStderr, "vol-auto01") {
		t.Fatalf("expected text stderr to report volume_id, got %q err=%v", textStderr, err)
	}
	if volumeDeletes != 0 {
		t.Fatalf("expected zero automatic volume deletions, got %d", volumeDeletes)
	}
}
