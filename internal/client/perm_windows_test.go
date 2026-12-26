//go:build windows

package client

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
	"golang.org/x/sys/windows"
)

// readSnapshot returns the owner/DACL snapshot and descriptor control flags
// of path as hbx sees them, read from one no-follow handle.
func readSnapshot(t *testing.T, path string, directory bool) (securitySnapshot, windows.SECURITY_DESCRIPTOR_CONTROL) {
	t.Helper()
	h, err := openNoFollow(path, directory, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	s, err := handleSecurity(h)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	return s, control
}

// makeJunction creates a directory junction (no privilege needed), falling
// back to a directory symlink; both are reparse points.
func makeJunction(t *testing.T, link, target string) {
	t.Helper()
	if err := exec.Command("cmd", "/c", "mklink", "/J", link, target).Run(); err == nil {
		return
	}
	testutil.Symlink(t, target, link)
}

// setDACL replaces path's DACL with the given SDDL DACL.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("%s gained entries %v", dir, names)
	}
}

func TestWindowsSaveAppliesProtectedOwnerOnlyDACL(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "hbx-config")
	p := filepath.Join(dir, "client.json")
	if err = Save(p, Config{URL: "https://localhost:8443", Token: "test-secret", CAFile: "ca.pem"}); err != nil {
		t.Fatal(err)
	}
	if err = Save(p, Config{URL: "https://localhost:8443", Token: "rotated", CAFile: "ca.pem"}); err != nil {
		t.Fatalf("replacing an existing credential failed: %v", err)
	}
	for _, target := range []struct {
		path      string
		directory bool
	}{{dir, true}, {p, false}} {
		s, control := readSnapshot(t, target.path, target.directory)
		if control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("%s DACL is not protected (control %#x)", target.path, control)
		}
		if err = evaluatePrivateSecurity(s, user); err != nil {
			t.Fatalf("%s not private: %v", target.path, err)
		}
		for _, ace := range s.ACEs {
			if ace.Kind == aceAllow && ace.SID != user && ace.SID != sidLocalSystem {
				t.Fatalf("%s grants %s beyond the protected user/SYSTEM DACL", target.path, ace.SID)
			}
		}
	}
	if _, err = LstatPrivateFile(p); err != nil {
		t.Fatalf("saved configuration rejected: %v", err)
	}
	if v, err := Load(p); err != nil || v.Token != "rotated" {
		t.Fatalf("saved configuration not loadable: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v %v", entries, err)
	}
}

func TestWindowsRejectsInheritedSharedDACL(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "shared.json")
	if err = os.WriteFile(p, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	setDACL(t, p, "D:(A;;FA;;;"+user+")(A;;FR;;;WD)")
	if _, err = ReadPrivateFile(p, 0); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("Everyone-readable file accepted: %v", err)
	}
	if _, err = Load(p); err == nil {
		t.Fatal("Everyone-readable configuration loaded")
	}
}

func TestWindowsReparseAncestorIsRejectedWithoutSideEffects(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	makeJunction(t, link, target)
	deep := filepath.Join(link, "missing", "private")
	if err := EnsurePrivateDir(deep); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("directory created through reparse-point ancestor: %v", err)
	}
	if err := Save(filepath.Join(deep, "client.json"), Config{Token: "secret"}); err == nil {
		t.Fatal("credential saved through reparse-point ancestor")
	}
	if err := CreatePrivateFile(filepath.Join(link, "key"), []byte("secret")); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("credential created through reparse-point ancestor: %v", err)
	}
	if err := WritePrivateFile(filepath.Join(link, "client.json"), []byte("secret")); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("credential written through reparse-point ancestor: %v", err)
	}
	assertEmptyDir(t, target)
}

func TestWindowsReadRejectsReparseAncestor(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := Save(filepath.Join(target, "client.json"), Config{Token: "secret"}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	makeJunction(t, link, target)
	if _, err := ReadPrivateFile(filepath.Join(link, "client.json"), 0); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("credential read through reparse-point ancestor: %v", err)
	}
	if _, err := LstatPrivateFile(filepath.Join(link, "client.json")); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("credential verified through reparse-point ancestor: %v", err)
	}
}

func TestWindowsNonPrivateExistingParentIsRefused(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(t.TempDir(), "shared")
	if err = os.Mkdir(shared, 0700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, shared, "D:(A;OICI;FA;;;"+user+")(A;OICI;FA;;;WD)")
	if err = EnsurePrivateDir(shared); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("Everyone-writable directory accepted: %v", err)
	}
	if err = Save(filepath.Join(shared, "client.json"), Config{Token: "secret"}); err == nil {
		t.Fatal("credential saved into Everyone-writable directory")
	}
	if err = CreatePrivateFile(filepath.Join(shared, "key"), []byte("secret")); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("credential created in Everyone-writable directory: %v", err)
	}
	assertEmptyDir(t, shared)
}

func TestWindowsPinnedDirectoryCannotBeRenamed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pinned")
	pin, err := pinPrivateDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(dir, dir+"-moved"); err == nil {
		pin.close()
		t.Fatal("pinned directory was renamed while held")
	}
	// Files inside the pinned directory can still be created and renamed.
	file, err := createPinnedFile(pin, "a")
	if err != nil {
		pin.close()
		t.Fatal(err)
	}
	if err = file.writeAndSync([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Fatalf("rename inside pinned directory blocked: %v", err)
	}
	if err = verifyLocation(file.handle, pin, "b"); err != nil {
		t.Fatalf("renamed handle not located in pinned directory: %v", err)
	}
	if err = verifyLocation(file.handle, pin, "a"); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("stale name accepted: %v", err)
	}
	file.committed = true
	file.finish()
	pin.close()
	if err = os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatalf("released directory still pinned: %v", err)
	}
}

func TestWindowsPinnedAncestorsCannotBeRenamed(t *testing.T) {
	root := t.TempDir()
	top := filepath.Join(root, "top")
	middle := filepath.Join(top, "middle")
	leaf := filepath.Join(middle, "leaf")
	pin, err := pinPrivateDir(leaf, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pin.chain) < 3 || pin.chain[len(pin.chain)-1] != pin.handle {
		pin.close()
		t.Fatalf("directory chain not pinned: %d handles", len(pin.chain))
	}
	for _, dir := range []string{top, middle, leaf} {
		if err = os.Rename(dir, dir+"-moved"); err == nil {
			pin.close()
			t.Fatalf("pinned directory %s was renamed while the chain was held", dir)
		}
	}
	// Children of the pinned leaf can still be created and renamed.
	file, err := createPinnedFile(pin, "child")
	if err != nil {
		pin.close()
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(leaf, "child"), filepath.Join(leaf, "renamed")); err != nil {
		t.Fatalf("rename inside pinned chain blocked: %v", err)
	}
	if err = verifyLocation(file.handle, pin, "renamed"); err != nil {
		t.Fatal(err)
	}
	file.committed = true
	if err = file.finish(); err != nil {
		t.Fatal(err)
	}
	if err = pin.close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(top, top+"-moved"); err != nil {
		t.Fatalf("released chain still pins its ancestors: %v", err)
	}
}

func TestWindowsRejectsDriveRelativeAndDotPaths(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{`C:client.json`, filepath.Join(dir, "a") + `\..\client.json`, dir + `\.\client.json`} {
		if err := Save(path, Config{Token: "secret"}); err == nil {
			t.Errorf("Save accepted %q", path)
		}
		if err := WritePrivateFile(path, []byte("secret")); err == nil {
			t.Errorf("WritePrivateFile accepted %q", path)
		}
		if _, err := ReadPrivateFile(path, 0); err == nil {
			t.Errorf("ReadPrivateFile accepted %q", path)
		}
	}
	assertEmptyDir(t, dir)
}

func TestWindowsLocationRejectsFileOutsidePinnedDirectory(t *testing.T) {
	root := t.TempDir()
	pinA, err := pinPrivateDir(filepath.Join(root, "a"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer pinA.close()
	pinB, err := pinPrivateDir(filepath.Join(root, "b"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer pinB.close()
	file, err := createPinnedFile(pinB, "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer file.finish()
	if err = verifyLocation(file.handle, pinA, "secret"); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("file in another directory accepted as pinned: %v", err)
	}
	if !sameFileID(pinA.info, pinA.info) || sameFileID(pinA.info, pinB.info) {
		t.Fatal("file identity comparison is wrong")
	}
	if _, err = createPinnedFile(pinA, `..\b\escape`); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatalf("path traversal accepted as a pinned file name: %v", err)
	}
}

func TestWindowsSettingsAllowSharedDirectoryButKeepPrivateFile(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	shared := t.TempDir()
	setDACL(t, shared, "D:(A;OICI;FA;;;"+user+")(A;OICI;FR;;;WD)")
	path := filepath.Join(shared, ".mcp.json")
	if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadSettingsFile(path); err != nil {
		t.Fatal(err)
	}
	if err = WriteSettingsFile(path, []byte(`{"mcpServers":{}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err = LstatPrivateFile(path); err != nil {
		t.Fatal(err)
	}
	if err = EnsurePrivateDir(shared); !errors.Is(err, ErrNotPrivateFile) {
		t.Fatal("changed directory policy", err)
	}
	if err = Save(filepath.Join(shared, "client.json"), Config{}); err == nil {
		t.Fatal("credentials accepted shared directory")
	}
}
func TestWindowsSettingsRejectJunctions(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "junction")
	makeJunction(t, link, target)
	for _, p := range []string{link, filepath.Join(link, "nested", ".mcp.json")} {
		if _, err := ReadSettingsFile(p); err == nil {
			t.Fatal("read via junction")
		}
		if err := WriteSettingsFile(p, []byte("{}")); err == nil {
			t.Fatal("wrote via junction")
		}
	}
	assertEmptyDir(t, target)
}
