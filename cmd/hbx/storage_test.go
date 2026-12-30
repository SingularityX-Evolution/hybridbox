package main

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestStorageCLI(t *testing.T) {
	marker := rand.Text()
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/storage-plugins":
			_ = enc.Encode(protocol.StoragePluginCatalog{ManagedCredentialsSupported: true})
		case "GET /v1/storage-profiles":
			_ = enc.Encode([]protocol.StorageProfile{{ID: "first", Driver: "layerfs"}, {ID: "second", Driver: "sshfs"}})
		case "GET /v1/storage-profiles/first":
			_ = enc.Encode(protocol.StorageProfile{ID: "first", Driver: "layerfs"})
		case "DELETE /v1/storage-profiles/first":
			_ = enc.Encode(map[string]string{"id": "first", "state": "deleted"})
		case "POST /v1/storage-profiles":
			var req profileInput
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Driver != "layerfs" || string(req.Config["store_name"]) != `"data"` || req.Name != "first" || req.ID != "first" {
				t.Error("wrong profile payload")
			}
			if req.SecretRefs != nil {
				if req.SecretRefs["store_dsn"] != "ref" || len(req.Credentials) != 0 {
					t.Error("wrong local reference")
				}
			} else if req.Credentials["store_dsn"] != marker {
				t.Error("wrong managed input")
			}
			_ = enc.Encode(protocol.StorageProfile{ID: req.ID, Driver: req.Driver})
		case "PUT /v1/storage-secrets/shared":
			var req struct {
				Credentials map[string]string `json:"credentials"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Credentials["store_dsn"] != marker {
				t.Error("wrong rotation payload")
			}
			_ = enc.Encode(protocol.StorageSecret{ID: "shared"})
		default:
			t.Error("unexpected storage request")
			w.WriteHeader(400)
		}
	})
	runStorage := func(path, stdin string, args ...string) string {
		t.Helper()
		out, stderr, err := callRemoteCLI(path, append(append([]string{"storage"}, args...), "--json"), stdin)
		if err != nil || strings.Contains(out+stderr, marker) || !json.Valid([]byte(out)) {
			t.Fatal("storage command failed or leaked private input", args[0])
		}
		return out
	}
	var catalog struct {
		protocol.StoragePluginCatalog
		Spec profileInput `json:"spec"`
	}
	if json.Unmarshal([]byte(runStorage(cfg, "", "plugins")), &catalog) != nil || !catalog.ManagedCredentialsSupported || len(catalog.Plugins) != 5 {
		t.Fatal("live catalog overlay")
	}
	if json.Unmarshal([]byte(runStorage(filepath.Join(t.TempDir(), "absent"), "", "catalog", "layerfs", "--offline")), &catalog) != nil || catalog.ManagedCredentialsSupported || len(catalog.Plugins) != 1 || catalog.Spec.Driver != "layerfs" || catalog.Spec.Config["store_name"] == nil || len(catalog.Spec.Credentials) != 1 {
		t.Fatal("offline driver skeleton")
	}
	if strings.Contains(runStorage(cfg, "", "plugins", "nervafs", "--offline"), `"spec"`) {
		t.Fatal("offered preview for creation")
	}
	values := map[string]string{"store_dsn": marker}
	doc, _ := json.Marshal(values)
	spec, _ := json.Marshal(map[string]any{"name": "first", "driver": "layerfs", "config": map[string]string{"store_name": "data"}, "credentials": values})
	runStorage(cfg, string(spec), "create", "--from-json", "-")
	file := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(file, []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	runStorage(cfg, "", "profile", "create", "--name", "first", "--driver", "layerfs", "--config", "store_name=data", "--secret-file", "store_dsn="+file)
	runStorage(cfg, string(doc), "create", "--name", "first", "--driver", "layerfs", "--config=store_name=data", "--credentials-file", "-")
	runStorage(cfg, "", "create", "--name", "first", "--driver", "layerfs", "--config", "store_name=data", "--secret-ref", "store_dsn=ref")
	runStorage(cfg, string(doc), "secret", "rotate", "shared", "--credentials-file", "-")
	if rows := runStorage(cfg, "", "ls", "--driver", "layerfs"); !strings.Contains(rows, "first") || strings.Contains(rows, "second") {
		t.Fatal("driver filter failed")
	}
	if !strings.Contains(runStorage(cfg, "", "get", "first"), "first") || !strings.Contains(runStorage(cfg, "", "rm", "first", "--yes"), "deleted") {
		t.Fatal("profile management")
	}
	for _, flags := range [][]string{{"--credentials", marker}, {"--secret", "store_dsn=" + marker}, {"--secret=" + marker}, {"--config", "endpoint=https://user:" + marker + "@example.org"}, {"--config", "store_dsn=" + marker}, {"--secret-file", "store_dsn=" + marker}, {"--from-json", string(spec)}, {"store_dsn=" + marker}} {
		args := append([]string{"storage", "create", "--json", "--driver", "layerfs", "--name", "first"}, flags...)
		out, stderr, err := callRemoteCLI(cfg, args, "")
		if err == nil || strings.Contains(out+stderr+err.Error(), marker) || !strings.Contains(stderr, "--secret-file") {
			t.Fatal("unsafe argument handling")
		}
	}
}

func TestStorageMountCLI(t *testing.T) {
	want := []protocol.Mount{
		{Dataset: "one", Target: "/data/one", Required: true},
		{Dataset: "one", Target: "/data/copy", ReadOnly: true},
		{Dataset: "two", Target: "/data/two", ReadOnly: true, Required: true},
		{Dataset: "three", Target: "/data/three"},
		{Dataset: "old", Target: "/data/old", ReadOnly: true, Required: true},
		{Dataset: "old", Target: "/data/other", ReadOnly: true, Required: true},
	}
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes":
			n := protocol.Node{ID: "node", Capabilities: []protocol.Capability{{Available: true, NetworkIsolation: true, Arch: "arm64", Runtime: "mac-vz"}}, Status: &protocol.NodeStatus{Environments: []protocol.Environment{{ID: "env", Arch: "arm64"}}}}
			_ = json.NewEncoder(w).Encode([]protocol.Node{n})
		case "/v1/sandboxes":
			var b protocol.Sandbox
			if json.NewDecoder(r.Body).Decode(&b) != nil || !reflect.DeepEqual(b.Mounts, want) || b.SecurityTier != "s1" {
				t.Error("mount contract changed")
			}
			_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op"})
		default:
			t.Error("unexpected sandbox request")
		}
	})
	out, _, err := callRemoteCLI(cfg, []string{"create", "box", "--node", "node", "--egress", "offline", "--no-wait", "--security-tier", "s1", "--mount", "one", "--mount", "one:/data/copy:ro:optional", "--mount", "two:ro", "--mount", "three:rw:optional", "--mount", "old=/data/old", "--storage", "old=other", "--json"}, "")
	if err != nil || !json.Valid([]byte(out)) {
		t.Fatal("create failed", err)
	}
	for _, v := range []string{"one:rw:ro", "one:optional:ro", "one:/workspace/test", "one:/data/../a", "one::ro", "one:optional:optional"} {
		if _, err := parseStorageMount(v, false); err == nil {
			t.Fatal("bad mount accepted")
		}
	}
}
