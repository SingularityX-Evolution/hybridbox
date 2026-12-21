package hoststorage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func policyFile(t *testing.T, p Policy) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]Policy{"clean": p})
	name := filepath.Join(dir, "policy.json")
	if err = os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

func testPolicy() Policy {
	return Policy{Project: "p", Owner: "alice", MountRoot: "/approved/mount", Subdir: "clean", Device: 1, RootInode: 2, Inode: 3}
}

func TestOpaqueReadOnlyProfileBoundary(t *testing.T) {
	good := protocol.StorageProfile{ID: "clean", Project: "p", Name: "clean", MetaURL: Scheme + "clean", ReadOnly: true}
	if err := ValidateProfile(good); err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{Scheme + "other", Scheme + "clean/path", Scheme + "clean?path=/secret", Scheme + "user@clean", Scheme + "clean#secret", Scheme + "clean:90", Scheme + "clean/"} {
		p := good
		p.MetaURL = uri
		if ValidateProfile(p) == nil {
			t.Fatalf("accepted URI %q", uri)
		}
	}
	p := good
	p.ReadOnly = false
	if ValidateProfile(p) == nil {
		t.Fatal("accepted writable profile")
	}
	p = good
	p.SecretRef = "credential"
	if ValidateProfile(p) == nil {
		t.Fatal("accepted credential on host profile")
	}
}

func TestPrivatePolicyRejectsUnsafeFileAndSourceShapes(t *testing.T) {
	p := testPolicy()
	file := policyFile(t, p)
	if _, err := Load(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file); err == nil {
		t.Fatal("accepted public file")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(file), "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("accepted symlink")
	}
	for _, sub := range []string{"", ".", "..", "../private", "/private", "clean/../private"} {
		q := p
		q.Subdir = sub
		if _, err := Load(policyFile(t, q)); err == nil {
			t.Fatalf("accepted subdir %q", sub)
		}
	}
	if err := os.WriteFile(file, []byte(`{"clean":{"unknown":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file); err == nil {
		t.Fatal("accepted unknown fields")
	}
}

func TestOwnerProjectRuntimeAndMountFlagsRejectBeforeSourceAccess(t *testing.T) {
	file := policyFile(t, testPolicy())
	good := protocol.Sandbox{Project: "p", Owner: "alice", Runtime: "mac-vz", Mounts: []protocol.Mount{{Dataset: "clean", Target: "/data/clean", ReadOnly: true, Required: true}}}
	for _, field := range []string{"owner", "project", "runtime", "trusted-lab", "writable", "optional", "target"} {
		b := good
		b.Mounts = append([]protocol.Mount(nil), good.Mounts...)
		switch field {
		case "owner":
			b.Owner = "bob"
		case "project":
			b.Project = "other"
		case "runtime":
			b.Runtime = "docker"
		case "trusted-lab":
			b.TrustedLab = true
		case "writable":
			b.Mounts[0].ReadOnly = false
		case "optional":
			b.Mounts[0].Required = false
		case "target":
			b.Mounts[0].Target = "/workspace"
		}
		if _, err := Resolve(file, b); err == nil || !strings.Contains(err.Error(), "boundary rejected") {
			t.Fatalf("%s: %v", field, err)
		}
	}
}

func TestLocalDirectoryCannotReplaceMountedFilesystem(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(root, "clean"), 0700); err != nil {
		t.Fatal(err)
	}
	r, _ := os.Stat(root)
	s, _ := os.Stat(filepath.Join(root, "clean"))
	rs := r.Sys().(*syscall.Stat_t)
	ss := s.Sys().(*syscall.Stat_t)
	p := testPolicy()
	p.MountRoot = root
	p.Device = uint64(rs.Dev)
	p.RootInode = uint64(rs.Ino)
	p.Inode = uint64(ss.Ino)
	if _, err = source(p); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("fallback directory accepted: %v", err)
	}
	if err = os.Remove(filepath.Join(root, "clean")); err != nil {
		t.Fatal(err)
	}
	if _, err = source(p); err == nil {
		t.Fatal("missing source accepted")
	}
	if err = os.Symlink(filepath.Dir(root), filepath.Join(root, "clean")); err != nil {
		t.Fatal(err)
	}
	if _, err = source(p); err == nil {
		t.Fatal("symlink source accepted")
	}
}

func TestHostProfileCannotRunWithoutPrivateApproval(t *testing.T) {
	b := protocol.Sandbox{Project: "p", Owner: "alice", Runtime: "mac-vz", Mounts: []protocol.Mount{{Dataset: "clean", Target: "/data/clean", ReadOnly: true, Required: true}}}
	p := protocol.StorageProfile{ID: "clean", Project: "p", Name: "clean", MetaURL: Scheme + "clean", ReadOnly: true}
	if ValidateSandbox("", b, []protocol.StorageProfile{p}) == nil {
		t.Fatal("host profile without private approval accepted")
	}
	// Legacy optional CE resolution remains in the existing storage manager.
	p.MetaURL = "redis://metadata/1"
	if err := ValidateSandbox("", b, []protocol.StorageProfile{p}); err != nil {
		t.Fatal(err)
	}
}
