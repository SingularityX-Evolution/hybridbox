//go:build !windows

package client

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPOSIXConfigurationModeIsOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := Save(p, Config{URL: "https://localhost:8443", Token: "test-secret", CAFile: "ca.pem"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("configuration not saved with mode 0600")
	}
	for _, mode := range []os.FileMode{0644, 0640, 0604, 0660} {
		if err = os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err = Load(p); err == nil {
			t.Fatalf("configuration with mode %o accepted", mode)
		}
		if _, err = LstatPrivateFile(p); err == nil {
			t.Fatalf("private file check accepted mode %o", mode)
		}
	}
	if err = os.Chmod(p, 0400); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(p); err != nil {
		t.Fatalf("owner read-only configuration rejected: %v", err)
	}
}

func TestPOSIXDeviceKeyModeIsOwnerOnly(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	dir := t.TempDir()
	key := filepath.Join(dir, "device.key")
	if err := os.WriteFile(key, []byte("not-a-key"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{URL: server.URL, CAFile: caFile(t, server), CertFile: filepath.Join(dir, "device.crt"), KeyFile: key})
	if err == nil || !strings.Contains(err.Error(), "device key must be a private regular file") {
		t.Fatalf("world-readable device key not rejected: %v", err)
	}
}
