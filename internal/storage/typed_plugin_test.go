package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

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
