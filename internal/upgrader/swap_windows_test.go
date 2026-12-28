package upgrader

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"golang.org/x/sys/windows"
)

func TestWindowsPinnedStore(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "parent")
	dir := filepath.Join(parent, "store")
	if s, e := Open(dir); e == nil {
		s.Close()
		t.Fatal("provisioned missing root")
	}
	if _, e := os.Stat(parent); !os.IsNotExist(e) {
		t.Fatal("opened missing parent with side effects")
	}
	must(t, client.EnsurePrivateDir(dir))
	s, e := Open(dir)
	must(t, e)
	defer s.Close()
	for _, path := range []string{dir, parent} {
		if e = os.Rename(path, path+"-moved"); e == nil {
			t.Fatal("rename bypassed pinned handle")
		}
	}
	must(t, s.atomic("item", []byte("test")))
	f, e := s.file("item", os.O_RDONLY)
	must(t, e)
	other := privateStore(t)
	if other.verifyFile(windows.Handle(f.Fd()), "item") == nil {
		t.Fatal("wrong parent accepted")
	}
	must(t, f.Close())
	link := filepath.Join(dir, "second")
	must(t, os.Link(filepath.Join(dir, "item"), link))
	if _, e = s.read("item"); !errors.Is(e, errUnsafe) {
		t.Fatal("hard link read", e)
	}
	if e = s.remove("item"); !errors.Is(e, errUnsafe) {
		t.Fatal("hard link removed", e)
	}
	must(t, os.Remove(link))
	must(t, s.remove("item"))
	if _, e = os.Stat(filepath.Join(dir, "item")); !os.IsNotExist(e) {
		t.Fatal("not deleted")
	}
}

func TestWindowsRejectsPublicHandles(t *testing.T) {
	s := privateStore(t)
	must(t, s.atomic("item", []byte("test")))
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + s.user + ")(A;;FR;;;WD)")
	must(t, e)
	acl, _, e := sd.DACL()
	must(t, e)
	share := func(path string) {
		must(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
	}
	path := filepath.Join(s.dir, "item")
	share(path)
	if _, e = s.read("item"); !errors.Is(e, errUnsafe) {
		t.Fatalf("public file read: %v", e)
	}
	if e = s.remove("item"); !errors.Is(e, errUnsafe) {
		t.Fatalf("public file removed: %v", e)
	}
	if _, e = os.Stat(path); e != nil {
		t.Fatal(e)
	}
	share(s.dir)
	if other, err := Open(s.dir); err == nil {
		other.Close()
		t.Fatal("public leaf accepted")
	}
}
