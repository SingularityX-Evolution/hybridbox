//go:build !windows

package websso

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/sys/unix"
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
	keyDir := filepath.Dir(cfg.SessionStoreKeyFile)
	for _, mode := range []os.FileMode{0720, 0702, os.ModeSticky | 0777} {
		if err := os.Chmod(keyDir, mode); err != nil {
			t.Fatal(err)
		}
		reject(cfg)
	}
	if err := os.Chmod(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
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
	t.Run("still valid", func(t *testing.T) { testPendingRestart(t, false) })
	t.Run("expired", func(t *testing.T) { testPendingRestart(t, true) })
}

func testPendingRestart(t *testing.T, expire bool) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	var calls atomic.Int32
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			if r.PostForm.Get("refresh_token") != "fixture-rotated" {
				t.Error("replayed consumed grant")
				w.WriteHeader(400)
				return
			}
			f.refreshed(w, "alice", "fixture-next", map[string]any{"exp": time.Now().Add(3 * time.Hour).Unix()})
			return
		}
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
	wantCalls, wantGrant := int32(1), "fixture-rotated"
	if expire {
		later := time.Now().Add(2 * time.Hour)
		f.s.mu.Lock()
		f.s.now = func() time.Time { return later }
		f.s.mu.Unlock()
		_, err := f.s.verifier.Verify(t.Context(), v.pendingID)
		var expired *oidc.TokenExpiredError
		if !errors.As(err, &expired) {
			t.Fatal("OIDC verifier did not use gateway clock")
		}
		wantCalls, wantGrant = 2, "fixture-next"
	}
	if w := f.request("GET", "/api/session", c, nil); w.Code != 200 || v.token == old || v.pendingID != "" || calls.Load() != wantCalls || v.refreshToken != wantGrant {
		t.Fatal("did not verify pending exchange exactly once", w.Code, calls.Load())
	}
}

func TestStoreOwnerAndAncestorPolicy(t *testing.T) {
	uid := uint32(os.Geteuid())
	if !trustedOwner(&unix.Stat_t{}) || !trustedOwner(&unix.Stat_t{Uid: uid}) || trustedOwner(&unix.Stat_t{Uid: uid + 1}) {
		t.Fatal("unexpected trusted file owners")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "private", "snapshot")
	if err := os.Chmod(base, 0777); err != nil {
		t.Fatal(err)
	}
	if d, err := storeDir(path, true); err == nil {
		d.Close()
		t.Fatal("accepted writable ancestor without sticky bit")
	}
	if err := os.Chmod(base, os.ModeSticky|0777); err != nil {
		t.Fatal(err)
	}
	d, err := storeDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
}

func TestStoreCleansOrphansOnlyWithExclusiveLock(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	dir := filepath.Dir(cfg.SessionStorePath)
	cfg.SessionStorePath = filepath.Join(dir, ".session-"+random())
	f.restart(cfg)
	c, _ := f.login("alice")
	stale := filepath.Join(dir, ".session-"+random())
	unrelated := filepath.Join(dir, ".session-backup")
	link := filepath.Join(dir, ".session-"+random())
	for _, path := range []string{stale, unrelated} {
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(unrelated, link); err != nil {
		t.Fatal(err)
	}
	if other, err := newServer(t.Context(), cfg, f.issuer.Client()); err == nil {
		other.Close()
		t.Fatal("second writer allowed")
	}
	if _, err := os.Lstat(stale); err != nil {
		t.Fatal("cleanup before exclusive lock")
	}
	f.restart(cfg)
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatal("stale temporary file survived restart")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("symlink removed")
	}
	if data, err := os.ReadFile(unrelated); err != nil || string(data) != "fixture" || f.s.sessions[c.Value] == nil {
		t.Fatal("cleanup damaged other files or snapshot")
	}
}

func TestSubjectLimitAcrossRestarts(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	bob, _ := f.login("bob")
	var alice []*http.Cookie
	for range maxSessionsPerSubject {
		c, _ := f.login("alice")
		alice = append(alice, c)
	}
	// Activity matters even when idle expiration is disabled.
	if w := f.request("GET", "/api/session", alice[0], nil); w.Code != 200 {
		t.Fatal("cannot touch oldest session")
	}
	f.restart(cfg)
	evicted := f.s.sessions[alice[1].Value].bridgeID
	newest, _ := f.login("alice")
	f.mu.Lock()
	closed := f.closed[len(f.closed)-1] == evicted
	f.mu.Unlock()
	if !closed || len(f.s.sessions) != maxSessionsPerSubject+1 || f.s.sessions[alice[1].Value] != nil {
		t.Fatal("did not retire least recently active bridge")
	}
	// Simulate a pre-limit snapshot. Restoration must prevent an already
	// full account from monopolizing the store before its next login.
	f.s.mu.Lock()
	legacy := &session{id: random(), csrf: random(), token: "fixture", identity: Identity{Subject: "alice", Project: "test-project"},
		created: time.Now().Add(-time.Minute), lastActive: time.Now().Add(-time.Minute),
		expires: time.Now().Add(time.Hour), absoluteExpires: time.Now().Add(time.Hour), idExpires: time.Now().Add(time.Hour)}
	f.s.sessions[legacy.id] = legacy
	f.s.mu.Unlock()
	f.restart(cfg)
	if len(f.s.sessions) != maxSessionsPerSubject+1 || f.s.sessions[legacy.id] != nil || f.s.sessions[alice[1].Value] != nil {
		t.Fatal("restored over-limit or evicted session")
	}
	for _, c := range []*http.Cookie{bob, alice[0], newest} {
		if w := f.request("GET", "/api/session", c, nil); w.Code != 200 {
			t.Fatal("wrong browser evicted", w.Code)
		}
	}
}

func TestFailedReplacementPreservesBrowser(t *testing.T) {
	f := setup(t)
	cfg := storeConfig(t, f)
	f.restart(cfg)
	c, _ := f.login("alice")
	if err := os.Chmod(cfg.SessionStorePath, 0644); err != nil {
		t.Fatal(err)
	}
	expectLoginError(t, f.relogin(c, "alice"), "unavailable", "/console/")
	if err := os.Chmod(cfg.SessionStorePath, 0600); err != nil {
		t.Fatal(err)
	}
	if len(f.s.sessions) != 1 || f.request("GET", "/api/state", c, nil).Code != 200 {
		t.Fatal("failed replacement destroyed the original browser")
	}
}
