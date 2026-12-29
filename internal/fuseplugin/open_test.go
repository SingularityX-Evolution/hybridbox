package fuseplugin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStorageBinaryChecks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "plugin")
	if err := os.WriteFile(path, make([]byte, 64), 0755); err != nil {
		t.Fatal(err)
	}
	file, err := OpenBinary(path, false)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	if os.Geteuid() != 0 {
		if f, err := OpenBinary(path, true); err == nil {
			f.Close()
			t.Fatal("guest accepted a non-root binary")
		}
	}
	link := filepath.Join(root, "alias")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, installed := range []bool{false, true} {
		if f, err := OpenBinary(link, installed); err == nil {
			f.Close()
			t.Fatal("followed a plugin link")
		}
	}
	if err = os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenBinary(path, false); err == nil {
		f.Close()
		t.Fatal("accepted a writable binary")
	}
}
