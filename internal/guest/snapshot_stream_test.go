package guest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceStreamRoundTripExceeds8MiB(t *testing.T) {
	src := t.TempDir()
	// Write a 9 MiB file to verify streaming bypasses the 8 MiB ServeHelper JSON cap.
	big := make([]byte, 9<<20)
	for i := range big {
		big[i] = byte(i*31 + 7)
	}
	if err := os.MkdirAll(filepath.Join(src, "pkg", "ro"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "large.bin"), big, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "ro", "note.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../ro/note.txt", filepath.Join(src, "pkg", "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "pkg", "ro"), 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "pkg", "ro"), 0755) })

	var stream bytes.Buffer
	if err := ExportWorkspaceDir(context.Background(), src, &stream); err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	// Pre-populate stale file that must be replaced atomically on import.
	if err := os.WriteFile(filepath.Join(dst, "stale.txt"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	// Truncated stream must fail closed and leave original workspace untouched.
	truncated := stream.Bytes()[:len(stream.Bytes())-16]
	if err := ImportWorkspaceDir(context.Background(), dst, bytes.NewReader(truncated), false); err == nil {
		t.Fatal("truncated stream accepted")
	}
	if _, err := os.Stat(filepath.Join(dst, "stale.txt")); err != nil {
		t.Fatalf("truncated import mutated existing workspace: %v", err)
	}

	// Valid stream replaces workspace cleanly.
	if err := ImportWorkspaceDir(context.Background(), dst, bytes.NewReader(stream.Bytes()), false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "pkg", "ro"), 0755) })

	if _, err := os.Stat(filepath.Join(dst, "stale.txt")); !os.IsNotExist(err) {
		t.Fatal("stale file not cleared on import")
	}
	gotBig, err := os.ReadFile(filepath.Join(dst, "pkg", "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(gotBig) != sha256.Sum256(big) {
		t.Fatal("large file checksum mismatch after stream round-trip")
	}
	target, err := os.Readlink(filepath.Join(dst, "pkg", "link.txt"))
	if err != nil || target != "../ro/note.txt" {
		t.Fatalf("symlink mismatch: target=%q err=%v", target, err)
	}
}
