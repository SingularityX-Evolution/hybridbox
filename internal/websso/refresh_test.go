package websso

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func (f *fixture) restart(cfg Config) {
	f.t.Helper()
	f.s.Close()
	s, err := newServer(context.Background(), cfg, f.issuer.Client())
	if err != nil {
		f.t.Fatal(err)
	}
	f.s = s
	f.t.Cleanup(s.Close)
}

func (f *fixture) forceRotation(c *http.Cookie, remaining time.Duration) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	v := f.s.sessions[c.Value]
	v.idExpires = f.s.now().Add(remaining)
	v.retryAfter = time.Time{}
}

func (f *fixture) refreshed(w http.ResponseWriter, sub, refresh string, extra map[string]any) {
	claims := map[string]any{"sub": sub, "iss": f.issuer.URL, "aud": "client", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "jti": random()}
	for k, v := range extra {
		claims[k] = v
	}
	b, _ := json.Marshal(claims)
	signed, _ := f.signer.Sign(b)
	token, _ := signed.CompactSerialize()
	f.mu.Lock()
	f.tokens[token] = sub
	f.mu.Unlock()
	result := map[string]any{"access_token": "unused", "id_token": token, "token_type": "Bearer"}
	if refresh != "" {
		result["refresh_token"] = refresh
	}
	respond(w, 200, result)
}

func TestLongSessionConfigAndFallback(t *testing.T) {
	f := setup(t)
	cfg := f.s.cfg
	if cfg.SessionTTLSeconds != 3600 {
		t.Fatal("incompatible default lifetime")
	}
	for _, limits := range [][2]int{{59, 0}, {2592001, 0}, {604800, -1}, {604800, 59}, {604800, 604801}} {
		cfg.SessionTTLSeconds, cfg.SessionIdleTTLSeconds = limits[0], limits[1]
		if s, err := newServer(t.Context(), cfg, f.issuer.Client()); err == nil {
			s.Close()
			t.Fatal("accepted invalid lifetime", limits)
		}
	}
	cfg.SessionTTLSeconds, cfg.SessionIdleTTLSeconds = 2592000, 0
	f.restart(cfg)
	q, _ := f.begin()
	if !slices.Contains(strings.Fields(q.Get("scope")), "offline_access") {
		t.Fatal("missing offline_access")
	}
	c, _ := f.login("alice")
	if c.MaxAge > 3600 || c.MaxAge <= 0 {
		t.Fatal("missing grant must cap the session at ID expiry")
	}
	cfg.SessionTTLSeconds = 604800
	cfg.DisableOfflineAccess = true
	f.issueRefresh = true
	f.restart(cfg)
	q, _ = f.begin()
	if strings.Contains(q.Get("scope"), "offline_access") {
		t.Fatal("scope opt-out ignored")
	}
	c, _ = f.login("bob")
	if c.MaxAge > 3600 || f.s.sessions[c.Value].refreshToken != "" {
		t.Fatal("unexpected grant used")
	}
}

func TestSlidingIdleAndAbsoluteExpiry(t *testing.T) {
	f := setup(t)
	cfg := f.s.cfg
	cfg.SessionTTLSeconds, cfg.SessionIdleTTLSeconds = 150, 90
	f.restart(cfg)
	f.issueRefresh = true
	now := time.Now()
	var elapsed atomic.Int64
	f.s.mu.Lock()
	f.s.now = func() time.Time { return now.Add(time.Duration(elapsed.Load()) * time.Second) }
	f.s.mu.Unlock()
	c, _ := f.login("alice")
	idle, _ := f.login("bob")
	if c.MaxAge != 90 {
		t.Fatal("initial browser lifetime", c.MaxAge)
	}
	for _, tc := range [][2]int{{45, 90}, {100, 50}} {
		elapsed.Store(int64(tc[0]))
		w := f.request("GET", "/api/session", c, nil)
		got := findCookie(w, sessionCookie)
		var payload struct {
			Expires time.Time `json:"expires_at"`
		}
		if json.Unmarshal(w.Body.Bytes(), &payload) != nil || got == nil || got.Value != c.Value || got.MaxAge != tc[1] || !payload.Expires.Equal(f.s.now().Add(time.Duration(tc[1])*time.Second)) {
			t.Fatal("idle/absolute deadlines diverged", tc)
		}
	}
	if f.request("GET", "/api/session", idle, nil).Code != 401 {
		t.Fatal("idle cookie accepted")
	}
	elapsed.Store(150)
	if f.request("GET", "/api/session", c, nil).Code != 401 {
		t.Fatal("absolute deadline extended")
	}
}

func TestSingleFlightRefreshRotationAndBridge(t *testing.T) {
	f := setup(t)
	cfg := f.s.cfg
	cfg.SessionTTLSeconds = 604800
	f.restart(cfg)
	logs := captureCallbackLog(t, f)
	f.issueRefresh = true
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		want := "fixture-initial-alice"
		if n == 1 {
			close(started)
			<-release
		} else {
			want = "fixture-rotated"
		}
		if r.Method != "POST" || r.PostForm.Get("refresh_token") != want || r.PostForm.Get("grant_type") != "refresh_token" {
			t.Error("wrong rotation grant")
			w.WriteHeader(400)
			return
		}
		if n == 1 {
			f.refreshed(w, "alice", "fixture-rotated", nil)
		} else {
			f.refreshed(w, "alice", "", nil)
		}
	}
	c, csrf := f.login("alice")
	other, _ := f.login("bob")
	if c.MaxAge < 604798 || c.MaxAge > 604800 {
		t.Fatal("wrong seven-day cookie lifetime", c.MaxAge)
	}
	v := f.s.sessions[c.Value]
	before, oldBridge := v.token, v.bridgeID
	stream := f.s.streamToken(v)
	if f.request("GET", "/api/state", c, nil).Code != 200 {
		t.Fatal("initial bridge failed")
	}
	// Public page loads and authenticated API calls can finish in either
	// order. Check every request at the bridge, not just the last one.
	var stateHeaders []http.Header
	var pages int
	f.mu.Lock()
	f.observeBridge = func(r *http.Request) {
		switch r.URL.Path {
		case "/api/state":
			stateHeaders = append(stateHeaders, r.Header.Clone())
		case "/console/":
			pages++
			if r.Header.Get("Authorization") != "" || r.Header.Get("X-Sbx-Session") != "" {
				t.Error("page proxy received credentials")
			}
		}
	}
	f.mu.Unlock()
	f.forceRotation(c, 4*time.Minute)
	const count = 24
	results := make(chan *httptest.ResponseRecorder, count)
	for i := range count {
		go func() {
			path := []string{"/api/session", "/api/state", "/console/"}[i%3]
			results <- f.request("GET", path, c, nil)
		}()
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no refresh")
	}
	if f.request("GET", "/api/session", other, nil).Code != 200 {
		t.Fatal("unrelated session blocked")
	}
	unblock.Do(func() { close(release) })
	for range count {
		w := <-results
		if w.Code != 200 {
			t.Fatal("parallel request failed", w.Code)
		}
		for _, private := range []string{before, "fixture-initial-alice", "fixture-rotated", f.s.token(v)} {
			if strings.Contains(w.Body.String()+w.Header().Get("Set-Cookie")+logs.String(), private) {
				t.Fatal("credential disclosed")
			}
		}
	}
	if calls.Load() != 1 || v.token == before || v.refreshToken != "fixture-rotated" || v.csrf != csrf || oldBridge == v.bridgeID {
		t.Fatal("rotation failed", calls.Load())
	}
	if latest, err := stream(t.Context()); err != nil || latest != v.token || latest == before {
		t.Fatal("long-lived stream retained stale credential")
	}
	f.s.retiring.Wait()
	f.mu.Lock()
	f.observeBridge = nil
	closed := slices.Contains(f.closed, oldBridge)
	f.mu.Unlock()
	if !closed || len(stateHeaders) != count/3 || pages != count/3 {
		t.Fatal("missing bridge calls or retirement", len(stateHeaders), pages, closed)
	}
	for _, header := range stateHeaders {
		if header.Get("X-Sbx-Session") != v.bridgeID || header.Get("Authorization") != "Bearer "+v.token {
			t.Fatal("bridge still pinned to retired generation")
		}
	}
	f.forceRotation(c, -time.Minute)
	if f.request("GET", "/api/session", c, nil).Code != 200 || calls.Load() != 2 || v.refreshToken != "fixture-rotated" {
		t.Fatal("expired ID or omitted replacement mishandled")
	}
}

func TestRefreshRejectsInvalidIdentityAndGrant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		claims map[string]any
	}{
		{"invalid_grant", 400, nil}, {"unauthorized", 401, nil}, {"sub", 0, map[string]any{"sub": "bob"}},
		{"issuer", 0, map[string]any{"iss": "https://other.example"}}, {"audience", 0, map[string]any{"aud": "other"}},
		{"expiry", 0, map[string]any{"exp": 1}}, {"signature", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			f.issueRefresh = true
			var calls atomic.Int32
			f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch {
				case tc.code != 0:
					respond(w, tc.code, map[string]string{"error": tc.name, "error_description": "provider-private"})
				case tc.name == "signature":
					respond(w, 200, map[string]string{"access_token": "unused", "id_token": "invalid.signature.value"})
				default:
					f.refreshed(w, "alice", "fixture-rotated", tc.claims)
				}
			}
			c, _ := f.login("alice")
			f.forceRotation(c, time.Minute)
			w := f.request("GET", "/api/session", c, nil)
			gone := findCookie(w, sessionCookie)
			if w.Code != 401 || gone == nil || gone.MaxAge >= 0 || f.s.sessions[c.Value] != nil || strings.Contains(w.Body.String(), "provider-private") || calls.Load() != 1 {
				t.Fatal("failed to revoke on permanent rejection", w.Code, calls.Load())
			}
		})
	}
}

func TestRefreshTransientFailure(t *testing.T) {
	f := setup(t)
	f.issueRefresh = true
	var attempts atomic.Int32
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(503)
			return
		}
		f.refreshed(w, "alice", "fixture-rotated", nil)
	}
	c, _ := f.login("alice")
	v := f.s.sessions[c.Value]
	old := v.token
	for _, tc := range []struct {
		remaining time.Duration
		status    int
	}{{time.Minute, 200}, {-time.Minute, 503}, {-time.Minute, 200}} {
		f.forceRotation(c, tc.remaining)
		w := f.request("GET", "/api/session", c, nil)
		if w.Code != tc.status || findCookie(w, sessionCookie) != nil || f.s.sessions[c.Value] != v {
			t.Fatal("transient response destroyed login", w.Code)
		}
		if attempts.Load() < 3 && (old != v.token || v.refreshToken != "fixture-initial-alice") {
			t.Fatal("transient response changed credentials")
		}
	}
	if attempts.Load() != 3 || v.token == old {
		t.Fatal("refresh did not recover")
	}
}

func TestRefreshOutageWithBearerNearExpiry(t *testing.T) {
	f := setup(t)
	f.issueRefresh = true
	var attempts atomic.Int32
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		f.refreshed(w, "alice", "fixture-rotated", nil)
	}
	c, _ := f.login("alice")
	v := f.s.sessions[c.Value]
	f.forceRotation(c, 10*time.Second)
	f.mu.Lock()
	before := f.controlCalls
	f.mu.Unlock()
	// The first request fails at the issuer, the next is inside backoff.
	for _, path := range []string{"/api/state", "/api/session"} {
		w := f.request("GET", path, c, nil)
		if w.Code != 503 || findCookie(w, sessionCookie) != nil || f.s.sessions[c.Value] != v {
			t.Fatal("outage revoked a renewable browser", w.Code)
		}
	}
	f.mu.Lock()
	forwarded := f.controlCalls != before || f.forwarded != nil
	f.mu.Unlock()
	if attempts.Load() != 1 || forwarded {
		t.Fatal("retried too soon or forwarded a borderline bearer")
	}
	f.forceRotation(c, -time.Second)
	if w := f.request("GET", "/api/state", c, nil); w.Code != 200 || attempts.Load() != 2 {
		t.Fatal("login did not recover", w.Code)
	}
}

func TestBearerExpiresInFlight(t *testing.T) {
	for _, target := range []string{"control", "bridge", "delayed success", "fresh denial"} {
		t.Run(target, func(t *testing.T) {
			f := setup(t)
			f.issueRefresh = true
			c, _ := f.login("alice")
			v := f.s.sessions[c.Value]
			control := f.s.controlClient.Transport
			deny := terminalRoundTripper(func(r *http.Request) (*http.Response, error) {
				if target == "delayed success" {
					f.forceRotation(c, 5*time.Second)
					return control.RoundTrip(r)
				}
				if target != "fresh denial" {
					f.forceRotation(c, -time.Second)
				}
				return &http.Response{Request: r, StatusCode: 401, Body: http.NoBody, Header: make(http.Header)}, nil
			})
			if target == "bridge" {
				f.s.proxy.Transport = deny
			} else {
				f.s.controlClient.Transport = deny
			}
			w := f.request("GET", "/api/state", c, nil)
			if target == "fresh denial" {
				if w.Code != 401 || f.s.sessions[c.Value] != nil {
					t.Fatal("valid bearer rejection must revoke", w.Code)
				}
				return
			}
			if w.Code != 503 || findCookie(w, sessionCookie) != nil || f.s.sessions[c.Value] != v {
				t.Fatal("in-flight expiry destroyed login", w.Code)
			}
		})
	}
}

func TestExpiredPendingMustPassSignatureIssuerAndAudience(t *testing.T) {
	f := setup(t)
	f.issueRefresh = true
	f.refreshHandler = func(w http.ResponseWriter, r *http.Request) {
		t.Error("attempted exchange after failed verification")
		w.WriteHeader(400)
	}
	for _, key := range []string{"iss", "aud", "signature"} {
		t.Run(key, func(t *testing.T) {
			c, _ := f.login("alice")
			rec := httptest.NewRecorder()
			f.refreshed(rec, "alice", "unused", map[string]any{"exp": 1, key: "wrong"})
			var result map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
				t.Fatal("bad fixture")
			}
			raw := result["id_token"]
			if key == "signature" {
				raw = raw[:strings.LastIndexByte(raw, '.')+1] + "YmFk"
			}
			f.s.mu.Lock()
			f.s.sessions[c.Value].pendingID = raw
			f.s.mu.Unlock()
			if w := f.request("GET", "/api/session", c, nil); w.Code != 401 || f.s.sessions[c.Value] != nil {
				t.Fatal("invalid pending candidate was not revoked", w.Code)
			}
		})
	}
}

func (f *fixture) relogin(c *http.Cookie, sub string) *httptest.ResponseRecorder {
	f.t.Helper()
	q, transaction := f.begin()
	r := httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/auth/callback?state="+q.Get("state")+"&code="+sub, nil)
	r.AddCookie(transaction)
	r.AddCookie(c)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	return w
}

func TestReloginAtGlobalCapacity(t *testing.T) {
	f := setup(t)
	f.issueRefresh = true
	c, _ := f.login("alice")
	f.s.mu.Lock()
	for len(f.s.sessions) < maxSessions {
		id := random()
		f.s.sessions[id] = &session{id: id, identity: Identity{Subject: id}, expires: time.Now().Add(time.Hour)}
	}
	f.s.mu.Unlock()
	defer func() {
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		for id, s := range f.s.sessions {
			if s.identity.Subject == id {
				delete(f.s.sessions, id)
			}
		}
	}()
	// Another subject cannot use Alice's cookie to displace her session.
	expectLoginError(t, f.relogin(c, "bob"), "unavailable", "/console/")
	if f.s.sessions[c.Value] == nil {
		t.Fatal("cross-subject replacement")
	}
	next := findCookie(f.relogin(c, "alice"), sessionCookie)
	if next == nil || next.Value == c.Value || f.s.sessions[c.Value] != nil || f.s.sessions[next.Value] == nil || len(f.s.sessions) != maxSessions {
		t.Fatal("same-browser replacement did not reuse its slot")
	}
}
