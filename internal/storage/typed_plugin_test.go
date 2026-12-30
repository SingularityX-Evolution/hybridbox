package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestManagedStorageLegacyGuestProfile(t *testing.T) {
	// Freeze the guest wire shape from before managed credentials.
	type legacyProfile struct {
		ID, Project, Name, Driver string
		MetaURL                   string `json:"meta_url"`
		SecretRef                 string `json:"secret_ref"`
		ReadOnly                  bool   `json:"read_only"`
		LayerFS                   *protocol.LayerFSConfig
		JuiceFS                   *protocol.JuiceFSConfig
		SSHFS                     *protocol.SSHFSConfig
		OSSFS                     *protocol.OSSFSConfig
	}
	type legacyMount struct {
		ID, Target    string
		MetaURL       string `json:"meta_url"`
		ReadOnly      bool   `json:"read_only"`
		Secrets       map[string]string
		Network       []guest.EndpointMapping
		Profile       *legacyProfile
		PluginSecrets map[string]map[string]string `json:"plugin_secrets"`
	}
	const id = "managed-bundle"
	slot := protocol.ManagedStorageRef(id, "store_dsn")
	p := protocol.StorageProfile{ID: "data", Name: "data", Project: "p", Driver: "layerfs", CredentialMode: protocol.StorageManaged, SecretID: id,
		StorageCredentialInfo: &protocol.StorageCredentialInfo{HasCredentials: true, KEKID: "k1", FieldKeys: []string{"store_dsn"}, CreatedAt: time.Now(), UpdatedAt: time.Now()},
		LayerFS:               &protocol.LayerFSConfig{StoreName: "data", StoreDSNSecretRef: slot}}
	profiles := []protocol.StorageProfile{p}
	sb := protocol.Sandbox{Project: p.Project, Mounts: []protocol.Mount{{Dataset: p.ID, Target: "/data/data", Required: true}}}
	m := Manager{ManagedCredentials: func(_ context.Context, _ protocol.Sandbox, host protocol.StorageProfile) (map[string]map[string]string, error) {
		if host.SecretID != id || host.CredentialMode != protocol.StorageManaged || host.StorageCredentialInfo == nil {
			t.Fatal("credential binding stripped before host resolution")
		}
		return map[string]map[string]string{slot: {"VALUE": rand.Text()}}, nil
	}}
	var actions []string
	caller := callerFunc(func(_ context.Context, req guest.Request) (guest.Reply, error) {
		actions = append(actions, req.Action)
		raw, err := json.Marshal(req.Mount)
		defer clear(raw)
		var mount legacyMount
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err != nil || decoder.Decode(&mount) != nil || mount.Profile == nil || mount.Profile.LayerFS == nil || mount.Profile.LayerFS.StoreDSNSecretRef != slot {
			t.Fatal("incompatible legacy guest request", req.Action)
		}
		if (req.Action == "mount") != (mount.PluginSecrets[slot]["VALUE"] != "") || protocol.ValidateStorageProfile(*req.Mount.Profile) != nil {
			t.Fatal("unexpected guest credential binding")
		}
		return guest.Reply{Mounted: req.Action != "unmount"}, nil
	})
	if _, err := m.MountAll(t.Context(), caller, sb, profiles); err != nil {
		t.Fatal(err)
	}
	if _, err := m.HealthProfiles(t.Context(), caller, sb, profiles); err != nil {
		t.Fatal(err)
	}
	if err := m.UnmountProfiles(t.Context(), caller, sb, profiles); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actions, []string{"mount", "mount-health", "unmount"}) || !reflect.DeepEqual(profiles[0], p) {
		t.Fatal("missing guest action or modified host profile")
	}
}

func TestTypedMountUsesGuestRequestAndZeroizesSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte(`{"VALUE":"postgres://user:sensitive@metadata.example/db"}`), 0600); err != nil {
		t.Fatal(err)
	}
	profile := protocol.StorageProfile{ID: "data", Name: "data", Project: "project", Driver: protocol.StorageDriverJuiceFS, ReadOnly: true, JuiceFS: &protocol.JuiceFSConfig{VolumeName: "shared", MetaURLSecretRef: "meta"}}
	sandbox := protocol.Sandbox{Project: "project", Mounts: []protocol.Mount{{Dataset: "data", Target: "/data/agent", Required: true}}}
	var captured guest.MountRequest
	caller := callerFunc(func(_ context.Context, request guest.Request) (guest.Reply, error) {
		if request.Action != "mount" || request.Mount == nil || request.Mount.Profile == nil {
			t.Fatal("typed mount did not use guest helper")
		}
		captured = *request.Mount
		if captured.PluginSecrets["meta"]["VALUE"] == "" || captured.MetaURL != "" || !captured.ReadOnly {
			t.Fatal("typed mount contract mismatch")
		}
		return guest.Reply{Mounted: true, ReadOnly: true}, nil
	})
	results, err := (Manager{SecretDir: dir}).MountAll(context.Background(), caller, sandbox, []protocol.StorageProfile{profile})
	if err != nil || len(results) != 1 || !results[0].Mounted {
		t.Fatalf("typed mount failed: %+v %v", results, err)
	}
	if captured.PluginSecrets["meta"]["VALUE"] != "" {
		t.Fatal("manager retained plaintext after guest call")
	}
}

func TestTypedMountDiagnosticAndLifecycleProfiles(t *testing.T) {
	profile := protocol.StorageProfile{ID: "data", Name: "data", Project: "project", Driver: protocol.StorageDriverOSSFS, OSSFS: &protocol.OSSFSConfig{Endpoint: "https://objects.example", Bucket: "agent-data", AccessKeyIDSecretRef: "access", SecretAccessKeySecretRef: "secret"}}
	sandbox := protocol.Sandbox{Project: "project", Mounts: []protocol.Mount{{Dataset: "data", Target: "/data/agent", Required: true}}}
	manager := Manager{SecretDir: t.TempDir()}
	if err := os.Chmod(manager.SecretDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"access", "secret"} {
		if err := os.WriteFile(filepath.Join(manager.SecretDir, ref+".json"), []byte(`{"VALUE":"fixture"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	caller := callerFunc(func(context.Context, guest.Request) (guest.Reply, error) {
		return guest.Reply{}, &protocol.StorageDiagnostic{Code: protocol.FuseUnavailable, Message: "FUSE unavailable"}
	})
	results, err := manager.MountAll(context.Background(), caller, sandbox, []protocol.StorageProfile{profile})
	var diagnostic *protocol.StorageDiagnostic
	if !errors.As(err, &diagnostic) || diagnostic.Code != protocol.FuseUnavailable || results[0].Code != protocol.FuseUnavailable {
		t.Fatalf("structured diagnostic lost: %+v %v", results, err)
	}
	for _, action := range []string{"mount-health", "unmount"} {
		called := false
		caller = callerFunc(func(_ context.Context, request guest.Request) (guest.Reply, error) {
			called = true
			if request.Action != action || request.Mount.Profile == nil || len(request.Mount.PluginSecrets) != 0 {
				t.Fatalf("unsafe lifecycle request: %+v", request)
			}
			return guest.Reply{Mounted: action == "mount-health"}, nil
		})
		if action == "mount-health" {
			if _, err := manager.HealthProfiles(context.Background(), caller, sandbox, []protocol.StorageProfile{profile}); err != nil || !called {
				t.Fatalf("typed health failed: %v", err)
			}
		} else if err := manager.UnmountProfiles(context.Background(), caller, sandbox, []protocol.StorageProfile{profile}); err != nil || !called {
			t.Fatalf("typed unmount failed: %v", err)
		}
	}
}

func TestStorageSecretSizeEnvelope(t *testing.T) {
	m := Manager{SecretDir: t.TempDir()}
	if err := os.Chmod(m.SecretDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size, outer int
		ok          bool
	}{{65536, 0, true}, {65536, 131072, true}, {65537, 0, false}, {1, 131073, false}} {
		value := strings.Repeat("a\n", tc.size/2) + strings.Repeat("b", tc.size%2)
		raw, _ := json.Marshal(map[string]string{"VALUE": value})
		if tc.outer != 0 {
			raw = append(raw, bytes.Repeat([]byte(" "), tc.outer-len(raw))...)
		}
		if err := os.WriteFile(filepath.Join(m.SecretDir, "large.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := m.LoadPluginSecret("large")
		if (err == nil) != tc.ok || tc.ok && got["VALUE"] != value {
			t.Fatalf("value %d envelope %d: %v", tc.size, len(raw), err)
		}
	}
}

func TestStorageOfflineTypedApproval(t *testing.T) {
	p := protocol.StorageProfile{ID: "remote", Project: "p", Name: "remote", Driver: "layerfs", LayerFS: &protocol.LayerFSConfig{StoreName: "sample", StoreDSNSecretRef: "dsn", Endpoint: "https://objects.example"}}
	sb := protocol.Sandbox{Project: p.Project, NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled}, Mounts: []protocol.Mount{{Dataset: p.ID, Target: "/data/shared", Required: true}}}
	m := Manager{SecretDir: t.TempDir()}
	if err := os.Chmod(m.SecretDir, 0700); err != nil {
		t.Fatal(err)
	}
	routes := []guest.EndpointMapping{{Hostname: "db.example", Port: 5432, LoopbackIP: "127.80.0.1", ReversePort: 39001}, {Hostname: "objects.example", Port: 443, LoopbackIP: "127.80.0.2", ReversePort: 39002}}
	for _, tc := range []struct {
		dsn   string
		count int
		ok    bool
	}{
		{"postgres://user:private@db.example/db", 0, false},
		{"postgres://user:private@db.example/db", 1, false},
		{"postgres://user:private@db.example:5433/db", 2, false},
		{"postgres://user:private@elsewhere.example/db", 2, false},
		{"postgres://user:private@db.example/db?host=elsewhere.example", 2, false},
		{"postgres://user:private@db.example/db?sslmode=require", 2, true},
		{"private malformed DSN", 2, false},
	} {
		raw, _ := json.Marshal(map[string]string{"VALUE": tc.dsn})
		if err := os.WriteFile(filepath.Join(m.SecretDir, "dsn.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		m.PrepareNetwork = func(context.Context, protocol.Sandbox, protocol.StorageProfile) ([]guest.EndpointMapping, error) {
			return routes[:tc.count], nil
		}
		calls := 0
		caller := callerFunc(func(_ context.Context, r guest.Request) (guest.Reply, error) {
			calls++
			if !reflect.DeepEqual(r.Mount.Network, routes) || r.Action == "mount-health" && len(r.Mount.PluginSecrets) > 0 {
				t.Fatal("lost approved routing or health carried credentials")
			}
			return guest.Reply{Mounted: true}, nil
		})
		results, err := m.MountAll(t.Context(), caller, sb, []protocol.StorageProfile{p})
		if tc.ok {
			if err != nil {
				t.Fatal(err)
			}
			if _, err = m.HealthProfiles(t.Context(), caller, sb, []protocol.StorageProfile{p}); err != nil || calls != 2 {
				t.Fatal("health failed", err)
			}
		} else if err == nil || calls != 0 || results[0].Code != protocol.StorageNetworkUnapproved || strings.Contains(err.Error()+results[0].Error, "private") {
			t.Fatalf("offline preflight failed: calls=%d", calls)
		}
	}
	ssh := protocol.StorageProfile{Driver: "sshfs", SSHFS: &protocol.SSHFSConfig{Host: "db.example"}}
	if requireTypedEndpoints(ssh, nil, routes) == nil {
		t.Fatal("wrong SSH port approved")
	}
	routes[0].Port = 22
	if requireTypedEndpoints(ssh, nil, routes) != nil {
		t.Fatal("SSH default port rejected")
	}
	local := protocol.StorageProfile{Driver: "juicefs", JuiceFS: &protocol.JuiceFSConfig{MetaURLSecretRef: "meta"}}
	if requireTypedEndpoints(local, map[string]map[string]string{"meta": {"VALUE": "sqlite3:///workspace/local.db"}}, nil) != nil {
		t.Fatal("local SQLite requires no forward")
	}
}
