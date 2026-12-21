package storage

import (
	"context"
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"os"
	"path/filepath"
	"testing"
)

type callerFunc func(context.Context, guest.Request) (guest.Reply, error)

func (f callerFunc) Call(ctx context.Context, r guest.Request) (guest.Reply, error) { return f(ctx, r) }
func TestSecretPrivateFileAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	m := Manager{SecretDir: dir}
	path := filepath.Join(dir, "secret-a.json")
	if err := os.WriteFile(path, []byte(`{"META_PASSWORD":"sensitive-value"}`), 0600); err != nil {
		t.Fatal(err)
	}
	secret, err := m.LoadSecret("secret-a")
	if err != nil || secret["META_PASSWORD"] != "sensitive-value" {
		t.Fatalf("%v", err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = m.LoadSecret("secret-a"); err == nil {
		t.Fatal("public secret accepted")
	}
	os.Chmod(path, 0600)
	os.Symlink(path, filepath.Join(dir, "alias.json"))
	if _, err = m.LoadSecret("alias"); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err = m.LoadSecret("../secret-a"); err == nil {
		t.Fatal("traversal accepted")
	}
}
func TestMountRequiredFailureAndReadOnlyProfile(t *testing.T) {
	m := Manager{}
	sb := protocol.Sandbox{Project: "research", TrustedLab: true, Mounts: []protocol.Mount{{Dataset: "data-a", Target: "/data/a", Required: true}}}
	profiles := []protocol.StorageProfile{{ID: "data-a", Name: "market", Project: "research", MetaURL: "redis://metadata/0", ReadOnly: true}}
	observed := false
	call := callerFunc(func(_ context.Context, r guest.Request) (guest.Reply, error) {
		observed = true
		if !r.Mount.ReadOnly {
			t.Fatal("read-only profile weakened")
		}
		return guest.Reply{Mounted: true, ReadOnly: true}, nil
	})
	results, err := m.MountAll(context.Background(), call, sb, profiles)
	if err != nil || !observed || !results[0].Mounted {
		t.Fatalf("%+v %v", results, err)
	}
	call = func(context.Context, guest.Request) (guest.Reply, error) {
		return guest.Reply{}, errors.New("sensitive-value")
	}
	results, err = m.MountAll(context.Background(), call, sb, profiles)
	if err == nil || results[0].Error != "dataset mount failed" {
		t.Fatal("required failure incorrectly ready or error leaked")
	}
	sb.Mounts[0].Required = false
	results, err = m.MountAll(context.Background(), call, sb, profiles)
	if err != nil || results[0].Mounted || results[0].Error == "" {
		t.Fatal("optional failure not visible")
	}
}
func TestStorageProjectBoundary(t *testing.T) {
	sb := protocol.Sandbox{Project: "a", Mounts: []protocol.Mount{{Dataset: "data-a", Target: "/data/a", Required: true}}}
	profiles := []protocol.StorageProfile{{ID: "data-a", Name: "a", Project: "b", MetaURL: "redis://metadata/0"}}
	called := false
	_, err := (Manager{}).MountAll(context.Background(), callerFunc(func(context.Context, guest.Request) (guest.Reply, error) { called = true; return guest.Reply{}, nil }), sb, profiles)
	if err == nil || called {
		t.Fatal("cross-project profile used")
	}
}

func TestUnmountChildrenFirstAndReportFailure(t *testing.T) {
	sb := protocol.Sandbox{Mounts: []protocol.Mount{{Dataset: "data-parent", Target: "/data/a"}, {Dataset: "data-child", Target: "/data/a/b"}}}
	var order []string
	err := (Manager{}).UnmountAll(context.Background(), callerFunc(func(_ context.Context, r guest.Request) (guest.Reply, error) {
		order = append(order, r.Mount.ID)
		if r.Action != "unmount" {
			t.Fatal("wrong cleanup action")
		}
		return guest.Reply{}, nil
	}), sb)
	if err != nil || len(order) != 2 || order[0] != "data-child" {
		t.Fatalf("%v %v", order, err)
	}
	err = (Manager{}).UnmountAll(context.Background(), callerFunc(func(context.Context, guest.Request) (guest.Reply, error) {
		return guest.Reply{}, errors.New("secret detail")
	}), sb)
	if err == nil || err.Error() == "secret detail" {
		t.Fatal("cleanup failure not safely reported")
	}
}
