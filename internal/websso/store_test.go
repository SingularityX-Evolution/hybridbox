//go:build !windows

package websso

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

func storeConfig(t *testing.T, f *fixture) Config {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.s.cfg
	cfg.SessionTTLSeconds = 604800
	cfg.SessionStorePath = filepath.Join(base, "sessions", "browser.bin")
	cfg.SessionStoreKeyFile = filepath.Join(base, "gateway.key")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.SessionStoreKeyFile, key, 0600); err != nil {
		t.Fatal(err)
	}
	f.issueRefresh = true
	return cfg
}

func TestEncryptedStoreRestartRotateLogout(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	if second, err := newServer(t.Context(), cfg, f.issuer.Client()); err == nil {
		second.Close()
		t.Fatal("concurrent snapshot writer allowed")
	}
	var calls atomic.Int32
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		expected := "fixture-initial-alice"
		if calls.Add(1) > 1 {
			expected = "fixture-rotated"
		}
		if r.PostForm.Get("refresh_token") != expected {
			t.Error("stale refresh after restart")
			w.WriteHeader(400)
			return
		}
		f.refreshed(w, "alice", "fixture-rotated", nil)
	}
	c, csrf := f.login("alice")
	v := f.s.sessions[c.Value]
	if w := f.request("GET", "/api/state", c, nil); w.Code != 200 {
		t.Fatal("bridge failure")
	}
	bridge, token := v.bridgeID, v.token
	checkFile := func() {
		t.Helper()
		for path, mode := range map[string]os.FileMode{cfg.SessionStorePath: 0600, filepath.Dir(cfg.SessionStorePath): 0700} {
			st, err := os.Lstat(path)
			if err != nil || st.Mode().Perm() != mode {
				t.Fatal("insecure snapshot permissions")
			}
		}
		raw, err := os.ReadFile(cfg.SessionStorePath)
		if err != nil || len(raw) == 0 || len(raw) > maxStoreBytes {
			t.Fatal("snapshot unavailable")
		}
		for _, private := range []string{v.token, v.refreshToken, c.Value, csrf, "alice", "test-project"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("snapshot contains plaintext")
			}
		}
	}
	checkFile()
	f.forceRotation(c, -time.Second)
	f.s.mu.Lock()
	err := f.s.saveSessions()
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.restart(cfg)
	v = f.s.sessions[c.Value]
	if v == nil || v.csrf != csrf || v.bridgeID == bridge || v.token != token {
		t.Fatal("restored wrong session or reused bridge")
	}
	if w := f.request("GET", "/api/state", c, nil); w.Code != 200 || calls.Load() != 1 || token == v.token {
		t.Fatal("expired ID did not refresh on restore", w.Code)
	}
	checkFile()
	f.restart(cfg)
	v = f.s.sessions[c.Value]
	if v == nil || v.refreshToken != "fixture-rotated" {
		t.Fatal("rotation not durable")
	}
	f.forceRotation(c, time.Minute)
	if f.request("GET", "/api/session", c, nil).Code != 200 || calls.Load() != 2 {
		t.Fatal("replacement grant lost")
	}
	logout := onboardingRequest(f.s, "POST", "/auth/logout", "", c, csrf)
	if gone := findCookie(logout, sessionCookie); logout.Code != 200 || gone == nil || gone.MaxAge != -1 || f.s.sessions[c.Value] != nil {
		t.Fatal("logout did not revoke cookie")
	}
	f.restart(cfg)
	if len(f.s.sessions) != 0 || f.request("GET", "/api/session", c, nil).Code != 401 {
		t.Fatal("logout resurrected")
	}
}

func TestStoreRestoresProjectAndDropsExpired(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	c, _ := f.login("alice")
	other, _ := f.login("bob")
	v := f.s.sessions[c.Value]
	f.s.mu.Lock()
	f.s.sessions[other.Value].expires = time.Now().Add(-time.Second)
	f.s.mu.Unlock()
	if err := f.s.bindSession(v, nil, sessionView{Identity: Identity{Subject: "alice", Project: "team", Role: "operator"}}); err != nil {
		t.Fatal(err)
	}
	f.restart(cfg)
	if len(f.s.sessions) != 1 || f.s.sessions[c.Value] == nil || f.s.sessions[c.Value].identity.Project != "team" {
		t.Fatal("wrong session set or workspace after restore")
	}
	sealed, err := os.ReadFile(cfg.SessionStorePath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.s.store.aead.Open(nil, nil, sealed, f.s.store.aad)
	var rows []storedSession
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].Identity.Project != "team" {
		t.Fatal("expired session was not purged from disk")
	}
	// Restored state is never a substitute for live authorization.
	f.mu.Lock()
	f.revoked["alice"] = true
	f.mu.Unlock()
	if w := f.request("GET", "/api/session", c, nil); w.Code != 401 {
		t.Fatal("membership revocation ignored")
	}
	f.restart(cfg)
	if len(f.s.sessions) != 0 {
		t.Fatal("revoked subject restored")
	}
}

func TestStoreRejectsCorruptionAndUnsafePaths(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	f.login("alice")
	f.s.Close()
	reject := func(cfg Config) {
		t.Helper()
		if s, err := newServer(t.Context(), cfg, f.issuer.Client()); err == nil {
			s.Close()
			t.Fatal("unsafe store accepted")
		}
	}
	bad := cfg
	bad.SessionStoreKeyFile = ""
	reject(bad)
	bad = cfg
	bad.PublicOrigin = "https://other.example"
	reject(bad)
	for _, file := range []string{cfg.SessionStorePath, cfg.SessionStoreKeyFile, filepath.Dir(cfg.SessionStorePath)} {
		real := file + ".real"
		if err := os.Rename(file, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, file); err != nil {
			t.Fatal(err)
		}
		reject(cfg)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(real, file); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, st.Mode().Perm()|0044); err != nil {
			t.Fatal(err)
		}
		reject(cfg)
		if err := os.Chmod(file, st.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(cfg.SessionStorePath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(cfg.SessionStorePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	reject(cfg)
	if got, err := os.ReadFile(cfg.SessionStorePath); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("corrupted evidence overwritten")
	}
	if err := os.Truncate(cfg.SessionStorePath, maxStoreBytes+1); err != nil {
		t.Fatal(err)
	}
	reject(cfg)
	if err := os.WriteFile(cfg.SessionStoreKeyFile, []byte(strings.Repeat("x", 31)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.SessionStorePath); err != nil {
		t.Fatal(err)
	}
	reject(cfg)
}

func TestRefreshLogoutRaceAndPermanentFailureStayRevoked(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	started, release := make(chan struct{}), make(chan struct{})
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		if r.PostForm.Get("refresh_token") == "fixture-initial-alice" {
			close(started)
			<-release
			f.refreshed(w, "alice", "fixture-rotated", nil)
			return
		}
		respond(w, 400, map[string]string{"error": "invalid_grant"})
	}
	c, csrf := f.login("alice")
	other, _ := f.login("bob")
	f.forceRotation(c, time.Minute)
	done := make(chan int, 1)
	go func() { done <- f.request("GET", "/api/session", c, nil).Code }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("no rotation")
	}
	status := onboardingRequest(f.s, "POST", "/auth/logout", "", c, csrf).Code
	close(release)
	if status != 200 || <-done != 401 {
		t.Fatal("rotation revived logged out browser")
	}
	f.forceRotation(other, time.Minute)
	if f.request("GET", "/api/session", other, nil).Code != 401 {
		t.Fatal("permanent denial ignored")
	}
	f.restart(cfg)
	if len(f.s.sessions) != 0 {
		t.Fatal("revoked sessions restored")
	}
}

func TestJWKSOutageAfterRotationDoesNotReplayGrant(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	var calls atomic.Int32
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		f.refreshed(w, "alice", "fixture-rotated", nil)
	}
	c, _ := f.login("alice")
	v := f.s.sessions[c.Value]
	old := v.token
	f.forceRotation(c, -time.Minute)
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer unavailable.Close()
	f.s.verifier = oidc.NewVerifier(cfg.Issuer, oidc.NewRemoteKeySet(t.Context(), unavailable.URL), &oidc.Config{ClientID: cfg.ClientID})
	if w := f.request("GET", "/api/session", c, nil); w.Code != 503 || v.token != old || v.pendingID == "" || v.refreshToken != "fixture-rotated" {
		t.Fatal("JWKS outage lost rotation or installed unverified credentials", w.Code)
	}
	f.restart(cfg)
	v = f.s.sessions[c.Value]
	if v == nil || v.pendingID == "" {
		t.Fatal("lost pending verification on restart")
	}
	if w := f.request("GET", "/api/session", c, nil); w.Code != 200 || v.token == old || v.pendingID != "" || calls.Load() != 1 {
		t.Fatal("did not verify pending exchange exactly once", w.Code, calls.Load())
	}
}
