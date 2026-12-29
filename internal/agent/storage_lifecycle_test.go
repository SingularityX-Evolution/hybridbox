package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

type storageGuest struct {
	*fakeGuest
	call func(guest.Request) guest.Reply
}

func (g storageGuest) Call(_ context.Context, r guest.Request) (guest.Reply, error) {
	return g.call(r), nil
}

func TestStorageJournalTeardown(t *testing.T) {
	for _, action := range []string{"stop", "force-stop", "delete-compute", "revoke", "shutdown"} {
		t.Run(action, func(t *testing.T) {
			a, rt, g, c := fixture(t)
			p, _ := pluginTestProfile("juicefs")
			p.ReadOnly, p.Project = true, c.Sandbox.Project
			b := c.Sandbox
			b.Mounts = []protocol.Mount{{Target: "/data/share", Dataset: p.ID, Required: true}}
			a.journal.Sandboxes[b.ID] = savedSandbox{Sandbox: b, Profiles: []protocol.StorageProfile{p}}
			a.prepared[b.ID] = "boot-one"
			rt.state = protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-one"}
			calls := 0
			a.guest = func(protocol.GuestEndpoint) guestAPI {
				return storageGuest{g, func(r guest.Request) guest.Reply {
					calls++
					m := r.Mount
					if r.Action != "unmount" || m == nil || !reflect.DeepEqual(m.Profile, &p) || !m.ReadOnly || m.Target != "/data/share" ||
						m.MetaURL != "" || len(m.Secrets) != 0 || len(m.PluginSecrets) != 0 {
						t.Fatal("cleanup needs the original typed recipe without credentials")
					}
					return guest.Reply{}
				}}
			}
			var err error
			switch action {
			case "revoke":
				err = a.suspendStorage(t.Context(), b, rt.state)
			case "shutdown":
				err = a.cleanupStorage(t.Context(), "AgentShutdown")
			default:
				c.Operation.Action = action
				c.Sandbox = b
				c.Sandbox.Desired = "stopped"
				if action == "delete-compute" {
					c.Sandbox.Desired = "deleted"
				}
				// The row may have been removed, or the control snapshot may differ.
				if action == "stop" {
					c.StorageProfiles = []protocol.StorageProfile{{ID: p.ID, MetaURL: "redis://metadata.example/0"}}
				}
				a.desired.Commands = []protocol.Command{c}
				err = a.command(t.Context(), c)
				j, e := loadJournal(a.journalDir)
				if e != nil || !reflect.DeepEqual(j.Sandboxes[b.ID].Profiles, []protocol.StorageProfile{p}) || result(t, a, c.Operation.ID).State != "succeeded" {
					t.Fatal("lost cleanup recipe or command failed", e)
				}
			}
			if err != nil || calls != 1 || a.prepared[b.ID] != "" {
				t.Fatalf("cleanup: %d %v", calls, err)
			}
		})
	}
}

func TestStorageLegacySelectionAndRestart(t *testing.T) {
	d := &testStorageDriver{name: "juicefs"}
	registry := StorageRegistry{legacyJuiceFS: d}
	p := protocol.StorageProfile{ID: "old", Name: "old", Project: "poc"}
	mounts := []protocol.Mount{{Dataset: p.ID, Target: "/data/old/data.v1", Required: true}}
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"", false}, {"metadata", false}, {"redis:///0", false}, {"postgres://:5432/db", false}, {"unknown://example", false},
		{"redis://metadata/0", true}, {"rediss://metadata/0", true}, {"postgres://user@metadata/db", true}, {"postgresql://metadata/db", true}, {"sqlite3:///workspace/meta.db", true},
	} {
		p.MetaURL = tc.raw
		_, err := registry.resolve(mounts, []protocol.StorageProfile{p})
		if (err == nil) != tc.ok || (protocol.ValidateLegacyMetaURL(tc.raw) == nil) != tc.ok || (guest.ValidateMetaURL(tc.raw) == nil) != tc.ok || (storage.ValidateProfile(p) == nil) != tc.ok {
			t.Errorf("legacy selection differs for %q", tc.raw)
		}
	}
	a, rt, g, c := fixture(t)
	a.storageByName = registry
	rt.state = protocol.RuntimeState{State: "running", Ready: true, BootID: "boot-one"}
	c.Sandbox.Mounts = mounts
	c.StorageProfiles = []protocol.StorageProfile{p}
	g.boot = "boot-two"
	for _, action := range []string{"stop", "start"} {
		c.Operation.ID = "op-" + action
		c.Operation.Action = action
		c.Sandbox.Desired = "stopped"
		if action == "start" {
			c.Sandbox.Desired = "running"
			c.Sandbox.Generation++
		}
		c.Sandbox.Revision++
		c.Operation.ExpectedRevision = c.Sandbox.Revision
		a.desired.Commands = []protocol.Command{c}
		if err := a.command(t.Context(), c); err != nil || result(t, a, c.Operation.ID).State != "succeeded" {
			t.Fatalf("%s failed: %v", action, err)
		}
	}
	if !reflect.DeepEqual(g.calls, []string{"unmount", "mount", "mount-health"}) {
		t.Fatal(g.calls)
	}
	typed, _ := pluginTestProfile("juicefs")
	typed.ID = p.ID
	if _, err := registry.resolve(mounts, []protocol.StorageProfile{typed}); protocol.StorageErrorCode(err, "") != protocol.InvalidMountTarget {
		t.Fatal("typed nested path accepted")
	}
}

type brokenInstaller struct{ *testStorageDriver }

func (d brokenInstaller) EnsureReady(context.Context, protocol.GuestEndpoint, string) error {
	d.ready++
	return errors.New("private installer output")
}

func TestStorageOptionalPluginReadiness(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		hasRequired, shared, installError bool
	}{
		{"optional", false, false, false}, {"mixed", true, false, false}, {"shared", true, true, false},
		{"optional-install", false, false, true}, {"mixed-install", true, false, true}, {"shared-install", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, rt, g, c := fixture(t)
			p, _ := pluginTestProfile("sshfs")
			p.Project = c.Sandbox.Project
			c.StorageProfiles = []protocol.StorageProfile{p}
			c.Sandbox.Mounts = []protocol.Mount{{Dataset: p.ID, Target: "/data/optional"}}
			a.storageByName = StorageRegistry{legacyJuiceFS: &testStorageDriver{name: "juicefs"}}
			if tc.installError {
				a.storageByName[typedPlugin("sshfs")] = brokenInstaller{&testStorageDriver{name: "sshfs"}}
			}
			if tc.hasRequired {
				required := protocol.StorageProfile{ID: "other", Name: "other", Project: p.Project, MetaURL: "sqlite3:///workspace/meta.db"}
				if tc.shared {
					required = p
					required.ID = "other"
				}
				c.StorageProfiles = append(c.StorageProfiles, required)
				c.Sandbox.Mounts = append(c.Sandbox.Mounts, protocol.Mount{Dataset: required.ID, Target: "/data/required", Required: true})
			}
			a.desired.Commands = []protocol.Command{c}
			if err := a.command(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			got := result(t, a, c.Operation.ID)
			wantCode := protocol.StoragePluginNotInstalled
			if tc.installError {
				wantCode = protocol.StorageInstallFailed
			}
			if tc.shared {
				if got.State != "failed" || got.Runtime.Reason != wantCode || (!tc.installError && rt.creates != 0) {
					t.Fatalf("shared requirement: %+v", got)
				}
				return
			}
			j, err := loadJournal(a.journalDir)
			results := j.Sandboxes[c.Sandbox.ID].MountResults
			if err != nil || !got.Runtime.Ready || got.Runtime.Reason != "OptionalDatasetUnavailable" || len(results) != len(c.Sandbox.Mounts) ||
				results[0].Code != wantCode || results[0].Mounted || (tc.hasRequired && (!results[1].Mounted || len(g.calls) != 2)) || (!tc.hasRequired && len(g.calls) != 0) {
				t.Fatalf("optional readiness: %+v %+v %v", got, results, err)
			}
		})
	}
}

func TestStorageJuiceFSInstallMatrix(t *testing.T) {
	typed, _ := pluginTestProfile("juicefs")
	legacy := protocol.StorageProfile{ID: "legacy", Name: "legacy", Project: typed.Project, MetaURL: "redis://metadata/0"}
	for _, profiles := range [][]protocol.StorageProfile{{legacy}, {typed}, {legacy, typed}, {typed, legacy}} {
		archive, adapter := &testStorageDriver{name: "juicefs"}, &testStorageDriver{name: "juicefs"}
		registry := StorageRegistry{legacyJuiceFS: archive, typedPlugin("juicefs"): adapter}
		var mounts []protocol.Mount
		for _, p := range profiles {
			mounts = append(mounts, protocol.Mount{Dataset: p.ID, Target: "/data/" + p.ID, Required: true})
		}
		plan, err := registry.resolve(mounts, profiles)
		if err != nil {
			t.Fatal(err)
		}
		_, err = installStorage(t.Context(), protocol.GuestEndpoint{}, "arm64", plan)
		if err != nil || archive.ready+adapter.ready != len(profiles) || archive.ready != archive.checks || adapter.ready != adapter.checks ||
			(len(profiles) == 2 && (archive.ready != 1 || adapter.ready != 1)) || (len(profiles) == 1 && (archive.ready == 1) != (profiles[0].Driver == "")) {
			t.Fatal("archive and adapter installations overlapped")
		}
	}
	dir := t.TempDir()
	reg := storageDrivers(Config{StoragePluginDir: dir, JuiceFSPath: filepath.Join(dir, "missing")})
	if err := os.WriteFile(filepath.Join(dir, "juicefs"), []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if reg[legacyJuiceFS].Installed() || !reg[typedPlugin("juicefs")].Installed() {
		t.Fatal("typed binary shadowed the archive")
	}
}

func TestStorageRequiredDiagnosticReachesOperation(t *testing.T) {
	for _, failure := range []string{"mount", "mount-health"} {
		a, _, g, c := fixture(t)
		p, documents := pluginTestProfile("juicefs")
		p.Project = c.Sandbox.Project
		a.cfg.SecretDir = t.TempDir()
		if err := os.Chmod(a.cfg.SecretDir, 0700); err != nil {
			t.Fatal(err)
		}
		for id, doc := range documents {
			raw, _ := json.Marshal(doc)
			if err := os.WriteFile(filepath.Join(a.cfg.SecretDir, id+".json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		a.storageByName = StorageRegistry{typedPlugin("juicefs"): &testStorageDriver{name: "juicefs"}}
		c.StorageProfiles = []protocol.StorageProfile{p}
		c.Sandbox.Mounts = []protocol.Mount{{Dataset: p.ID, Target: "/data/optional"}, {Dataset: p.ID, Target: "/data/required", Required: true}}
		a.guest = func(protocol.GuestEndpoint) guestAPI {
			return storageGuest{g, func(r guest.Request) guest.Reply {
				if r.Action != failure {
					return guest.Reply{Mounted: true}
				}
				code := protocol.FuseUnavailable
				if r.Mount.Target == "/data/optional" {
					code = protocol.StorageMountFailed
				}
				return guest.Reply{Error: "unavailable", ErrorCode: code}
			}}
		}
		a.desired.Commands = []protocol.Command{c}
		if err := a.command(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if got := result(t, a, c.Operation.ID); got.State != "failed" || got.Error != protocol.FuseUnavailable || got.Runtime.Reason != got.Error {
			t.Fatalf("%s: %+v", failure, got)
		}
	}
}
