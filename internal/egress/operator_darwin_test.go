//go:build darwin

package egress

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDarwinOperatorPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "publisher")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proof")
	putOperator(t, path, 1)
	var value int
	if readLocalFile(path, &value) != nil || value != 1 {
		t.Fatal("regular proof refused")
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if readLocalFile(filepath.Join(alias, "proof"), &value) == nil {
		t.Fatal("symlink ancestor accepted")
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if readLocalFile(path, &value) == nil {
		t.Fatal("writable parent accepted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := openLocalFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	putOperator(t, path, 2)
	if sameLocalFile(path, before, f) {
		t.Fatal("replacement after open accepted")
	}
	next, err := openLocalFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if sameLocalFile(path, before, next) {
		t.Fatal("replacement before open accepted")
	}
	if err := os.Link(path, filepath.Join(dir, "extra")); err != nil {
		t.Fatal(err)
	}
	if readLocalFile(path, &value) == nil {
		t.Fatal("hard link accepted")
	}
}
