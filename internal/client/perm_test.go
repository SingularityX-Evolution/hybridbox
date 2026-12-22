package client

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
)

func TestPrivateFileRejectsEmptyMissingAndDirectory(t *testing.T) {
	if _, err := LstatPrivateFile(""); err == nil {
		t.Fatal("empty private file path accepted")
	}
	if _, err := ReadPrivateFile("", 0); err == nil {
		t.Fatal("empty private file path read")
	}
	if err := EnsurePrivateDir(""); err == nil {
		t.Fatal("empty private directory accepted")
	}
	if err := WritePrivateFile("", nil); err == nil {
		t.Fatal("empty private write path accepted")
	}
	if err := CreatePrivateFile("", nil); err == nil {
		t.Fatal("empty private create path accepted")
	}
	dir := t.TempDir()
	if _, err := LstatPrivateFile(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing private file not reported as absent: %v", err)
	}
	if _, err := ReadPrivateFile(filepath.Join(dir, "missing"), 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing private file read not reported as absent: %v", err)
	}
	if _, err := LstatPrivateFile(dir); err == nil {
		t.Fatal("directory accepted as private file")
	}
	if _, err := ReadPrivateFile(dir, 0); err == nil {
		t.Fatal("directory read as private file")
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("directory loaded as client configuration")
	}
}

func TestPrivateFileRejectsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := Save(target, Config{Token: "secret"}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	testutil.Symlink(t, target, link)
	if _, err := LstatPrivateFile(link); err == nil {
		t.Fatal("symlink accepted as private file")
	}
	if _, err := ReadPrivateFile(link, 0); err == nil {
		t.Fatal("symlink read as private file")
	}
}

func TestPrivateWriteReadCreateRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private", "nested")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("existing private directory rejected: %v", err)
	}
	path := filepath.Join(dir, "secret")
	if err := WritePrivateFile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateFile(path, []byte("second")); err != nil {
		t.Fatalf("atomic replace failed: %v", err)
	}
	got, err := ReadPrivateFile(path, 64)
	if err != nil || string(got) != "second" {
		t.Fatalf("private read = %q, %v", got, err)
	}
	if _, err = ReadPrivateFile(path, 3); !errors.Is(err, ErrPrivateFileTooLarge) {
		t.Fatalf("oversize private file not rejected: %v", err)
	}
	created := filepath.Join(dir, "created")
	if err = CreatePrivateFile(created, []byte("key")); err != nil {
		t.Fatal(err)
	}
	if err = CreatePrivateFile(created, []byte("other")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("exclusive create overwrote existing file: %v", err)
	}
	if got, err = ReadPrivateFile(created, 0); err != nil || string(got) != "key" {
		t.Fatalf("created private file = %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}
