package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

// The server-side certificate chain and assignment checks run separately
// against a real control server in TestManagedStorageDelivery.
func TestManagedStorageGuestHandoff(t *testing.T) {
	for _, plugin := range protocol.StoragePlugins(true).Plugins {
		if !plugin.Instantiable {
			continue
		}
		t.Run(plugin.Driver, func(t *testing.T) {
			a, _, g, c := fixture(t)
			b := c.Sandbox
			b.SecurityTier = "s1"
			b.Mounts = []protocol.Mount{{Dataset: "data", Target: "/data/demo", Required: true}}
			p := protocol.StorageProfile{ID: "data", Name: "data", Project: b.Project, Driver: plugin.Driver, SecretID: "bundle", CredentialMode: protocol.StorageManaged,
				StorageCredentialInfo: &protocol.StorageCredentialInfo{HasCredentials: true}}
			config := map[string]json.RawMessage{}
			for _, f := range plugin.ConfigFields {
				if f.Key == "host_key_fingerprint" {
					continue
				}
				if f.InputKind == "integer" || f.InputKind == "boolean" {
					config[f.Key] = json.RawMessage(f.Placeholder)
				} else {
					config[f.Key], _ = json.Marshal(f.Placeholder)
				}
			}
			values, refs := map[string]string{}, map[string]string{}
			for _, f := range plugin.SecretFields {
				values[f.Key] = rand.Text()
				refs[f.Key] = protocol.ManagedStorageRef(p.SecretID, f.Key)
				p.FieldKeys = append(p.FieldKeys, f.Key)
			}
			if p.ConfigureStorage(config, refs) != nil || protocol.ValidateStorageProfile(p) != nil {
				t.Fatal("catalog rejected by typed validator")
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var scope protocol.StorageCredentialRequest
				if r.Method != "POST" || r.URL.Path != "/v1/nodes/self/storage-credentials" || r.URL.Query().Get("instance_id") != "worker" || r.URL.Query().Get("lease_epoch") != "3" ||
					r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || json.NewDecoder(r.Body).Decode(&scope) != nil ||
					scope.Project != b.Project || scope.NodeID != b.NodeID || scope.SandboxID != b.ID || scope.Generation != b.Generation || scope.ProfileID != p.ID || scope.SecretID != p.SecretID {
					t.Error("incomplete fetch scope")
					w.WriteHeader(403)
					return
				}
				_ = json.NewEncoder(w).Encode(values)
			}))
			server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()
			cert := server.TLS.Certificates[0]
			dir := t.TempDir()
			file := func(name, kind string, data []byte) string {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			ca := file("ca.pem", "CERTIFICATE", cert.Certificate[0])
			a.cfg.Client = client.Config{URL: server.URL, NodeID: b.NodeID, Project: b.Project, CAFile: ca, CertFile: ca, KeyFile: file("key.pem", "PRIVATE KEY", key)}
			a.control, err = client.New(a.cfg.Client)
			if err != nil {
				t.Fatal(err)
			}
			defer a.control.Close()
			a.instanceID = "worker"
			a.lease = protocol.NodeLease{InstanceID: a.instanceID, Epoch: 3}
			a.cfg.Limits = &protocol.NodeLimits{}
			manager := storage.Manager{SecretDir: t.TempDir(), ManagedCredentials: a.storageCredentials}
			registry, driver, _, _ := pluginTestRegistry(t, p.Driver, nil)
			var handles []*os.File
			flags := map[string]string{"--dsn-file": "store_dsn", "--access-key-file": "access_key", "--secret-key-file": "secret_key", "--meta-url-file": "meta_url", "--access-key-id-file": "access_key_id", "--secret-access-key-file": "secret_access_key", "--identity-file": "private_key", "--known-hosts-file": "known_hosts"}
			driver.Engine.Command = func(ctx context.Context, dir, binary string, args []string) *exec.Cmd {
				for _, marker := range values {
					if strings.Contains(strings.Join(args, " "), marker) {
						t.Fatal("private material on argv")
					}
				}
				for i, arg := range args {
					field, ok := flags[arg]
					if !ok {
						continue
					}
					path := args[i+1]
					raw, err := os.ReadFile(path)
					if err != nil || string(raw) != values[field] || filepath.Dir(path) != dir {
						t.Fatal("invalid Protocol v1 file")
					}
					clear(raw)
					f, err := os.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					handles = append(handles, f)
				}
				return exec.CommandContext(ctx, "/usr/bin/true")
			}
			var captured map[string]map[string]string
			caller := storageGuest{g, func(r guest.Request) guest.Reply {
				if r.Action != "mount" || r.Mount == nil || r.Mount.Profile == nil || len(r.Mount.PluginSecrets) != len(values) {
					t.Fatal("wrong handoff")
				}
				captured = r.Mount.PluginSecrets
				if err := registry.Mount(t.Context(), *r.Mount.Profile, b.Mounts[0], captured); err != nil {
					t.Fatal("adapter launch failed")
				}
				return guest.Reply{Mounted: true}
			}}
			results, err := manager.MountAll(t.Context(), caller, b, []protocol.StorageProfile{p})
			if err != nil || !results[0].Mounted || len(handles) != len(values) {
				t.Fatal("managed mount failed")
			}
			for _, f := range handles {
				info, err := f.Stat()
				_ = f.Close()
				if err != nil || info.Size() != 0 {
					t.Fatal("credential retained on open descriptor")
				}
			}
			for _, doc := range captured {
				if len(doc) != 0 {
					t.Fatal("plaintext retained after mount")
				}
			}
			for _, path := range []string{manager.SecretDir, driver.Engine.RuntimeDir} {
				entries, err := os.ReadDir(path)
				if err != nil || len(entries) != 0 {
					t.Fatal("credential files retained")
				}
			}
			raw, _ := json.Marshal(savedSandbox{Sandbox: b, Profiles: []protocol.StorageProfile{p}, MountResults: results})
			for _, marker := range values {
				if bytes.Contains(raw, []byte(marker)) {
					t.Fatal("private material in journal")
				}
			}
			b.SecurityTier = "s0"
			if _, err := manager.MountAll(t.Context(), caller, b, []protocol.StorageProfile{p}); err == nil {
				t.Fatal("S0 fetch accepted")
			}
		})
	}
}
