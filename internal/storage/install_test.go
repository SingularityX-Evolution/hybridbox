package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestJuiceFSInstallRejectsUnverifiedLocalSourceBeforeSSH(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "juicefs.tar.gz")
	if err := os.WriteFile(path, []byte("untrusted"), 0600); err != nil {
		t.Fatal(err)
	}
	// An empty endpoint would fail SSH. Validation must reject the archive first.
	err := EnsureJuiceFS(context.Background(), protocol.GuestEndpoint{}, path, "arm64")
	if err == nil || !strings.Contains(err.Error(), "pinned release") {
		t.Fatalf("archive did not fail before SSH: %v", err)
	}
	link := filepath.Join(dir, "link.tar.gz")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{dir, link, filepath.Join(dir, "missing")} {
		if err := EnsureJuiceFS(context.Background(), protocol.GuestEndpoint{}, invalid, "arm64"); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("unsafe staged source accepted: %q %v", invalid, err)
		}
	}
}
