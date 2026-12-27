package firecracker

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Set TMPDIR to a protected directory on a verity-capable test volume.
// Only the two throwaway files created below are sealed.
func TestVerityImageBinding(t *testing.T) {
	dir := t.TempDir()
	if SecurePath(dir) != nil {
		t.Skip("requires a root-owned test volume")
	}
	tool, err := exec.LookPath("fsverity")
	if err != nil {
		t.Skip("requires fsverity")
	}
	h := Helper{Config: HostConfig{StateDir: dir, ImageDir: dir}}
	path := filepath.Join(dir, "base")
	for _, contents := range []string{"first", "other"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command(tool, "enable", path).Run(); err != nil {
			if contents == "first" {
				t.Skip("test volume does not support fs-verity")
			}
			t.Fatal(err)
		}
		if contents == "other" && h.approvedImage(path, ImageDigest([]byte("first"))) == nil {
			t.Fatal("replaced image inherited a verification")
		}
		hash := ImageDigest([]byte(contents))
		if err := h.approvedImage(path, hash); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		seal := verityDigest(f)
		f.Close()
		binding := filepath.Join(dir, "verified-images", seal)
		if b, err := os.ReadFile(binding); err != nil || string(b) != hash {
			t.Fatal("missing verified binding", err)
		}
		if err := h.approvedImage(path, ImageDigest([]byte("wrong"))); err == nil {
			t.Fatal("accepted a mismatched recipe for a cached image")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}
