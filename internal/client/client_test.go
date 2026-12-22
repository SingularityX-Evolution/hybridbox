package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
)

func caFile(t *testing.T, s *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestConfigPrivacyAndRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dir", "config.json")
	cfg := Config{URL: "https://localhost:8443", Token: "test-secret", CAFile: "ca.pem"}
	if e := Save(p, cfg); e != nil {
		t.Fatal(e)
	}
	if _, e := LstatPrivateFile(p); e != nil {
		t.Fatal("configuration not private")
	}
	v, e := Load(p)
	if e != nil || v.Token != cfg.Token {
		t.Fatal("configuration not restored")
	}
	// Platform-specific privacy rejection (POSIX mode bits vs Windows file
	// attributes) is covered by perm_unix_test.go and perm_windows_test.go.
}
func TestPinnedTLSHeadersErrorsAndRedirect(t *testing.T) {
	secret := "never-log-this-token"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("missing bearer")
		}
		if r.Header.Get("X-HBX-Project") != "personal" {
			t.Error("missing project selection")
		}
		switch r.URL.Path {
		case "/v1/test":
			if r.Header.Get("Idempotency-Key") != "stable-key" {
				t.Error("missing request identity")
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
		case "/v1/fail":
			w.WriteHeader(403)
			w.Write([]byte(`{"code":"forbidden","message":"not allowed"}`))
		case "/v1/redirect":
			http.Redirect(w, r, "https://example.invalid/token-sink", 302)
		}
	}))
	defer server.Close()
	cfg := Config{URL: server.URL, CAFile: caFile(t, server), Token: secret, Project: "personal"}
	c, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	var v map[string]bool
	if e = c.Do(context.Background(), "POST", "/v1/test", map[string]string{"key": "value"}, &v, "stable-key"); e != nil || !v["ok"] {
		t.Fatalf("request %v", e)
	}
	for _, path := range []string{"/v1/fail", "/v1/redirect"} {
		e = c.Do(context.Background(), "GET", path, nil, nil, "")
		if e == nil || strings.Contains(e.Error(), secret) {
			t.Fatalf("unsafe or missing API error %v", e)
		}
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unrelated test root"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if e != nil {
		t.Fatal(e)
	}
	wrongCA := filepath.Join(t.TempDir(), "wrong-ca.pem")
	if e = os.WriteFile(wrongCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	wrong, e := New(Config{URL: server.URL, CAFile: wrongCA, Token: secret})
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Close()
	if e = wrong.Do(context.Background(), "GET", "/v1/test", nil, nil, ""); e == nil {
		t.Fatal("unrelated pinned root accepted")
	}
	bad := Config{URL: "http://127.0.0.1:8443", CAFile: cfg.CAFile}
	if _, e = New(bad); e == nil {
		t.Fatal("plaintext control accepted")
	}
}
func TestInvalidCAAndSymlinkConfig(t *testing.T) {
	t.Run("invalid_ca", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "bad.pem")
		if e := os.WriteFile(p, []byte("not-a-certificate"), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := New(Config{URL: "https://localhost", CAFile: p}); e == nil {
			t.Fatal("invalid CA accepted")
		}
	})
	t.Run("symlink_config", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.json")
		if e := Save(target, Config{}); e != nil {
			t.Fatal(e)
		}
		link := filepath.Join(dir, "config.json")
		testutil.Symlink(t, target, link)
		if _, e := Load(link); e == nil {
			t.Fatal("symlink config loaded")
		}
		if e := Save(link, Config{Token: "secret"}); e == nil {
			t.Fatal("symlink config overwritten")
		}
	})
}
