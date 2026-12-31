package websso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type fixture struct {
	t                   *testing.T
	s                   *Server
	issuer              *httptest.Server
	signer              jose.Signer
	mu                  sync.Mutex
	claims              map[string]any
	nonce, challenge    string
	issueRefresh        bool
	refreshHandler      http.HandlerFunc
	tokens              map[string]string
	revoked             map[string]bool
	closed              []string
	forwarded           http.Header
	observeBridge       func(*http.Request)
	controlStatus       int
	controlCalls        int
	controlRole         string
	sandboxAccessStatus int
	sandboxUseDenied    bool
	accessCalls         int
}

func setup(t *testing.T, avatarOrigins ...string) *fixture {
	t.Helper()
	f := &fixture{t: t, tokens: map[string]string{}, revoked: map[string]bool{}}
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	f.signer, e = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	if e != nil {
		t.Fatal(e)
	}
	f.issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			respond(w, 200, map[string]any{"issuer": f.issuer.URL, "authorization_endpoint": f.issuer.URL + "/authorize", "token_endpoint": f.issuer.URL + "/token", "jwks_uri": f.issuer.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/jwks":
			respond(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") == "refresh_token" {
				f.mu.Lock()
				handler := f.refreshHandler
				f.mu.Unlock()
				if handler == nil {
					w.WriteHeader(400)
					return
				}
				handler(w, r)
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
				respond(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			claims := map[string]any{"iss": f.issuer.URL, "aud": "client", "sub": r.Form.Get("code"), "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": f.nonce}
			for k, v := range f.claims {
				claims[k] = v
			}
			b, _ := json.Marshal(claims)
			signed, _ := f.signer.Sign(b)
			token, _ := signed.CompactSerialize()
			f.tokens[token] = r.Form.Get("code")
			result := map[string]any{"access_token": "unused", "token_type": "Bearer", "id_token": token}
			if f.issueRefresh {
				result["refresh_token"] = "fixture-initial-" + r.Form.Get("code")
			}
			respond(w, 200, result)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.issuer.Close)
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && strings.HasSuffix(r.URL.Path, "/access") {
			f.accessCalls++
		} else {
			f.controlCalls++
		}
		if f.controlStatus != 0 {
			w.WriteHeader(f.controlStatus)
			return
		}
		sub := f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if sub == "" || f.revoked[sub] {
			w.WriteHeader(403)
			return
		}
		role := f.controlRole
		if role == "" {
			role = "operator"
		}
		if strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && strings.HasSuffix(r.URL.Path, "/access") {
			if f.sandboxAccessStatus != 0 {
				w.WriteHeader(f.sandboxAccessStatus)
				return
			}
			respond(w, 200, map[string]bool{"view": true, "use": !f.sandboxUseDenied && role != "viewer", "manage": !f.sandboxUseDenied && role != "viewer", "share": role == "owner", "delete": role == "owner"})
			return
		}
		respond(w, 200, Identity{Subject: sub, Role: role, Project: "test-project"})
	}))
	t.Cleanup(control.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw}), 0600)
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path == "/internal/session/close" {
			f.closed = append(f.closed, r.Header.Get("X-Sbx-Session"))
			w.WriteHeader(204)
			return
		}
		f.forwarded = r.Header.Clone()
		if f.observeBridge != nil {
			f.observeBridge(r)
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		respond(w, 200, map[string]bool{"ok": true})
	}))
	t.Cleanup(bridge.Close)
	cfg := Config{PublicOrigin: "https://sandbox.example:9443", Issuer: f.issuer.URL, ClientID: "client", ClientSecret: "secret", Upstream: bridge.URL, BridgeKey: strings.Repeat("k", 32), ControlURL: control.URL, ControlCAFile: ca}
	cfg.AllowedAvatarOrigins = avatarOrigins
	f.s, e = newServer(context.Background(), cfg, f.issuer.Client())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(f.s.Close)
	return f
}
func (f *fixture) request(method, path string, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, f.s.cfg.PublicOrigin+path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	return w
}
func onboardingRequest(s *Server, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, s.cfg.PublicOrigin+path, strings.NewReader(body))
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if csrf != "" {
		r.Header.Set("Origin", s.cfg.PublicOrigin)
		r.Header.Set("X-CSRF-Token", csrf)
	}
	r.Header.Set("Authorization", "Bearer attacker")
	r.Header.Set("X-Sbx-Bridge-Key", "untrusted")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func findCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}
func (f *fixture) begin() (url.Values, *http.Cookie) {
	return f.beginAt("/auth/login")
}
func (f *fixture) beginAt(path string) (url.Values, *http.Cookie) {
	w := f.request("GET", path, nil, nil)
	if w.Code != 302 {
		f.t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	u, _ := url.Parse(w.Header().Get("Location"))
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		f.t.Fatal("missing PKCE/nonce")
	}
	f.mu.Lock()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	f.mu.Unlock()
	return q, findCookie(w, transactionCookie)
}

func expectLoginError(t *testing.T, w *httptest.ResponseRecorder, reason, next string) {
	t.Helper()
	u, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || err != nil || u.Path != "/login" || u.Query().Get("error") != reason || u.Query().Get("next") != next {
		t.Fatalf("expected %s login error returning to %q: status=%d location=%q", reason, next, w.Code, w.Header().Get("Location"))
	}
	if c := findCookie(w, sessionCookie); c != nil && c.Value != "" {
		t.Fatal("failed login created session")
	}
}
func (f *fixture) login(sub string) (*http.Cookie, string) {
	q, c := f.begin()
	w := f.request("GET", "/auth/callback?state="+q.Get("state")+"&code="+sub, c, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/console/" {
		f.t.Fatalf("callback: %d %s", w.Code, w.Body.String())
	}
	session := findCookie(w, sessionCookie)
	if session == nil || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		f.t.Fatal("session cookie security")
	}
	w = f.request("GET", "/api/session", session, nil)
	var got struct {
		CSRF string   `json:"csrf"`
		User Identity `json:"user"`
	}
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.User.Subject != sub || got.CSRF == "" {
		f.t.Fatalf("identity: %s", w.Body.String())
	}
	return session, got.CSRF
}
func TestLoginTwoUsersAndProxyIsolation(t *testing.T) {
	f := setup(t)
	alice, ac := f.login("alice")
	bob, bc := f.login("bob")
	if alice.Value == bob.Value || ac == bc {
		t.Fatal("sessions not isolated")
	}
	for _, pair := range []struct {
		c         *http.Cookie
		csrf, sub string
	}{{alice, ac, "alice"}, {bob, bc, "bob"}} {
		w := f.request("POST", "/api/sandboxes", pair.c, map[string]string{"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": pair.csrf, "Authorization": "Bearer attacker", "X-Sbx-Bridge-Key": "attacker", "X-Sbx-Session": "attacker", "X-Sbx-CSRF": "attacker", "X-Forwarded-User": "attacker"})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		f.mu.Lock()
		h := f.forwarded.Clone()
		sub := f.tokens[strings.TrimPrefix(h.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		if sub != pair.sub || h.Get("X-Sbx-Session") != pair.c.Value || h.Get("X-Sbx-CSRF") != pair.csrf || h.Get("X-Sbx-Bridge-Key") != f.s.cfg.BridgeKey || h.Get("X-Forwarded-User") != "" || h.Get("Cookie") != "" {
			t.Fatal("untrusted proxy headers")
		}
	}
}
func TestCallbackBindingAndReplay(t *testing.T) {
	f := setup(t)
	q, c := f.begin()
	path := "/auth/callback?state=" + q.Get("state") + "&code=alice"
	expectLoginError(t, f.request("GET", path, nil, nil), "expired", "/console/")
	expectLoginError(t, f.request("GET", path, &http.Cookie{Name: transactionCookie, Value: "wrong"}, nil), "expired", "/console/")
	expectLoginError(t, f.request("GET", "/auth/callback?state=wrong&code=alice", c, nil), "expired", "/console/")
	if w := f.request("GET", path, c, nil); w.Code != 303 || w.Header().Get("Location") != "/console/" {
		t.Fatal(w.Code, w.Body.String())
	}
	expectLoginError(t, f.request("GET", path, c, nil), "expired", "/console/")
	q, c = f.begin()
	f.s.mu.Lock()
	tx := f.s.transactions[q.Get("state")]
	tx.expires = time.Now().Add(-time.Second)
	f.s.transactions[q.Get("state")] = tx
	f.s.mu.Unlock()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=bob", c, nil), "expired", "/console/")
}
func TestRejectInvalidIDTokens(t *testing.T) {
	f := setup(t)
	for name, claims := range map[string]map[string]any{"nonce": {"nonce": "wrong"}, "issuer": {"iss": "https://wrong.example"}, "audience": {"aud": "wrong"}, "expiry": {"exp": time.Now().Add(-time.Hour).Unix()}, "subject": {"sub": ""}} {
		t.Run(name, func(t *testing.T) {
			f.mu.Lock()
			f.claims = claims
			f.mu.Unlock()
			q, c := f.begin()
			w := f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", c, nil)
			expectLoginError(t, w, "failed", "/console/")
			if findCookie(w, sessionCookie) != nil {
				t.Fatal("invalid token created session")
			}
		})
	}
}
func TestCSRFLogoutAndRevocation(t *testing.T) {
	f := setup(t)
	alice, csrf := f.login("alice")
	for _, headers := range []map[string]string{nil, {"Origin": f.s.cfg.PublicOrigin}, {"X-CSRF-Token": csrf}, {"Origin": "https://evil.example", "X-CSRF-Token": csrf}, {"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": "wrong"}} {
		if w := f.request("POST", "/api/sandboxes", alice, headers); w.Code != 403 {
			t.Fatal("CSRF", w.Code)
		}
	}
	w := f.request("POST", "/auth/logout", alice, map[string]string{"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf})
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = f.request("GET", "/api/state", alice, nil); w.Code != 401 {
		t.Fatal("logged out session accepted")
	}
	f.mu.Lock()
	if len(f.closed) != 1 || f.closed[0] != alice.Value {
		t.Fatal("backend resources not closed")
	}
	f.mu.Unlock()
	bob, _ := f.login("bob")
	f.mu.Lock()
	f.revoked["bob"] = true
	f.mu.Unlock()
	if w = f.request("GET", "/api/state", bob, nil); w.Code != 401 {
		t.Fatal("revoked session accepted")
	}
	f.mu.Lock()
	if len(f.closed) != 2 {
		t.Fatal("revocation did not close backend")
	}
	f.mu.Unlock()
}
func TestAnonymousHostAndExpiry(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/api/state", "/api/session"} {
		if w := f.request("GET", path, nil, nil); w.Code != 401 {
			t.Fatal(path, w.Code)
		}
	}
	if w := f.request("GET", "/auth/config", nil, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := f.request("GET", "/internal/session/close", nil, nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	r := httptest.NewRequest("GET", "https://evil.example/", nil)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("host accepted")
	}
	c, _ := f.login("alice")
	f.s.mu.Lock()
	f.s.sessions[c.Value].expires = time.Now().Add(-time.Second)
	f.s.mu.Unlock()
	if w = f.request("GET", "/api/state", c, nil); w.Code != 401 {
		t.Fatal("expired session accepted")
	}
}
func TestConfigPrivateAndValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if e := os.WriteFile(p, []byte(`{"client_id":"test"}`), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadConfig(p); e == nil {
		t.Fatal("public secrets config accepted")
	}
	_ = os.Chmod(p, 0600)
	if c, e := ReadConfig(p); e != nil || c.ClientID != "test" {
		t.Fatal(c, e)
	}
	for _, raw := range []string{`{"unknown":1}`, `{} {}`} {
		_ = os.WriteFile(p, []byte(raw), 0600)
		if _, e := ReadConfig(p); e == nil {
			t.Fatal("invalid config accepted")
		}
	}
	for _, raw := range []string{"http://example.com", "https://user@example.com", "https://example.com/path", "https://example.com?x=1"} {
		if _, e := originURL(raw, "https"); e == nil {
			t.Fatal(fmt.Sprintf("accepted %s", raw))
		}
	}
}

func TestPKCEFailureAndBadSignature(t *testing.T) {
	f := setup(t)
	q, c := f.begin()
	f.mu.Lock()
	f.challenge = "wrong"
	f.mu.Unlock()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", c, nil), "failed", "/console/")
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	if e != nil {
		t.Fatal(e)
	}
	f.mu.Lock()
	f.signer = signer
	f.mu.Unlock()
	q, c = f.begin()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", c, nil), "failed", "/console/")
}

func TestTokenExpiryBoundsSessionAndPendingLoginCapacity(t *testing.T) {
	f := setup(t)
	f.mu.Lock()
	f.claims = map[string]any{"exp": time.Now().Add(90 * time.Second).Unix()}
	f.mu.Unlock()
	c, _ := f.login("alice")
	if c.MaxAge > 90 || c.MaxAge < 1 {
		t.Fatal("session outlives ID token", c.MaxAge)
	}
	for i := 0; i < maxTransactions; i++ {
		w := f.request("GET", "/auth/login", nil, nil)
		if w.Code != 302 {
			t.Fatal("premature transaction limit", i, w.Code)
		}
	}
	expectLoginError(t, f.request("GET", "/auth/login", nil, nil), "unavailable", "/console/")
}

func TestCrossSitePortalNavigationIsNarrowlyAllowed(t *testing.T) {
	f := setup(t)
	navigation := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	for path, status := range map[string]int{"/": 200, "/index.html": 200, "/login": 200, "/login/": 200, "/console/": 303, "/console?view=nodes": 303, "/auth/login": 302} {
		if w := f.request("GET", path, nil, navigation); w.Code != status {
			t.Fatalf("portal navigation %s: %d", path, w.Code)
		}
	}
	for _, test := range []struct{ method, path, mode, dest string }{
		{"GET", "/api/state", "navigate", "document"},
		{"GET", "/api/session", "navigate", "document"},
		{"GET", "/auth/config", "navigate", "document"},
		{"GET", "/app.js", "navigate", "document"},
		{"GET", "/", "navigate", "iframe"},
		{"GET", "/auth/login", "no-cors", "image"},
		{"GET", "/index.html", "cors", "empty"},
		{"POST", "/", "navigate", "document"},
		{"POST", "/auth/login", "navigate", "document"},
		{"POST", "/auth/logout", "navigate", "document"},
	} {
		headers := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": test.mode, "Sec-Fetch-Dest": test.dest}
		if w := f.request(test.method, test.path, nil, headers); w.Code != 403 {
			t.Fatalf("cross-site %s %s %s/%s: %d", test.method, test.path, test.mode, test.dest, w.Code)
		}
	}
	// The callback exception still requires the cookie-bound OIDC transaction.
	expectLoginError(t, f.request("GET", "/auth/callback?code=fake&state=fake", nil, navigation), "expired", "/console/")
}

func TestPublicProductAssetsAreAllowlisted(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/", "/login", "/login/", "/login?next=%2Fconsole%2F", "/login/styles.css", "/login/app.js", "/brand.css", "/console/app.js", "/console/prefs.js", "/console/theme.css", "/console/i18n.js", "/console/work.js", "/console/favicon.svg", "/console/vendor/xterm/xterm.js", "/favicon.svg"} {
		if w := f.request("GET", path, nil, nil); w.Code != 200 {
			t.Fatalf("public asset %s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/login/config.json", "/login/index.html", "/login/../config.json", "/console/config.json", "/console/vendor/secret", "/vendor/../../private", "/lab.json"} {
		if w := f.request("GET", path, nil, nil); w.Code != 404 {
			t.Fatalf("unknown asset %s: %d", path, w.Code)
		}
	}
	if w := f.request("GET", "/api/state", nil, nil); w.Code != 401 {
		t.Fatal("API became public", w.Code)
	}
}

// A landing file that is missing from the list breaks the page only in
// production, so compare the list with the directory in both directions.
func TestLandingAssetsMatchDist(t *testing.T) {
	unserved := map[string]bool{"index.html": true, "install.sh": true, "install.ps1": true}
	entries, err := os.ReadDir(filepath.Join("..", "..", "sites", "landing", "dist"))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if name == ".DS_Store" {
			continue
		}
		if entry.IsDir() {
			t.Errorf("sites/landing/dist/%s: the gateway serves flat files only", name)
			continue
		}
		found[name] = true
		if !unserved[name] && !landingAssets["/"+name] {
			t.Errorf("sites/landing/dist/%s is missing from landingAssets", name)
		}
	}
	for name := range unserved {
		if !found[name] {
			t.Errorf("sites/landing/dist/%s is missing", name)
		}
		if name != "index.html" && publicAsset("/"+name) {
			t.Errorf("%s must stay out of the gateway", name)
		}
	}
	f := setup(t)
	for path := range landingAssets {
		if !found[strings.TrimPrefix(path, "/")] {
			t.Errorf("landingAssets has %s, which is not in sites/landing/dist", path)
		}
		for _, method := range []string{"GET", "HEAD"} {
			if w := f.request(method, path, nil, nil); w.Code != http.StatusOK {
				t.Errorf("anonymous %s %s: %d", method, path, w.Code)
			}
		}
		for _, bad := range []string{path + "/", path + "/secret", "/." + path, "/.." + path, "/%2e%2e" + path, "/dist" + path, "/console/.." + path, path + ".map"} {
			if w := f.request("GET", bad, nil, nil); w.Code == http.StatusOK {
				t.Errorf("GET %s was served", bad)
			}
		}
	}
	for _, path := range []string{"/install.sh", "/install.ps1", "/preview.html", "/README.md", "/hybridbox-site.zip", "/.gitignore"} {
		if w := f.request("GET", path, nil, nil); w.Code != http.StatusNotFound {
			t.Errorf("unlisted file %s: %d", path, w.Code)
		}
	}
}

// A file that a page links but the gateway does not list is a 404 in production.
func TestEveryAssetLinkedByShippedPagesIsPublic(t *testing.T) {
	linked := regexp.MustCompile(`<(?:script|link)\b[^>]*\b(?:src|href)="(/[^"]+)"`)
	for _, page := range []string{"console", "login"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "sites", page, "index.html"))
		if err != nil {
			t.Fatal(err)
		}
		assets := linked.FindAllStringSubmatch(string(raw), -1)
		if len(assets) < 3 {
			t.Fatalf("%s: found only %d linked assets", page, len(assets))
		}
		for _, asset := range assets {
			if !publicAsset(asset[1]) {
				t.Errorf("%s links %s, which the gateway does not serve", page, asset[1])
			}
		}
	}
}

func TestConsoleDocumentsRequireVerifiedSession(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/console", "/console/", "/console/index.html", "/console/?instance=sbx-demo&tab=files", "/console?view=nodes"} {
		for _, method := range []string{"GET", "HEAD"} {
			w := f.request(method, path, nil, nil)
			u, err := url.Parse(w.Header().Get("Location"))
			if w.Code != http.StatusSeeOther || err != nil || u.Path != "/login" || u.Query().Get("next") != path || u.Query().Get("error") != "" {
				t.Fatalf("anonymous %s %s: %d %q", method, path, w.Code, w.Header().Get("Location"))
			}
		}
	}
	alice, _ := f.login("alice")
	for _, path := range []string{"/", "/console", "/console/", "/console/index.html?instance=sbx-demo&tab=files"} {
		if w := f.request("GET", path, alice, nil); w.Code != http.StatusOK {
			t.Fatalf("verified session %s: %d", path, w.Code)
		}
	}
	f.mu.Lock()
	f.revoked["alice"] = true
	f.mu.Unlock()
	expectLoginError(t, f.request("GET", "/console/?tab=files", alice, nil), "denied", "/console/?tab=files")
	if w := f.request("GET", "/api/session", alice, nil); w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatal("revoked API request must remain JSON", w.Code)
	}
}

func TestSafeConsoleReturnDestinations(t *testing.T) {
	for _, next := range []string{"/console", "/console/", "/console/index.html", "/console/?instance=sbx-demo&tab=files", "/console?view=nodes&q=hello%20world", "/console/?q=%E4%BD%A0%E5%A5%BD"} {
		if got := safeNext(next); got != next {
			t.Errorf("safe destination changed: %q -> %q", next, got)
		}
	}
	for _, next := range []string{
		"", "https://evil.example/console/", "//evil.example/console/", "\\\\evil.example\\console", "/\\evil.example", "console/", "/login", "/api/state", "/console/app.js",
		"/console/../login", "/console/%2e%2e/login", "/console/%252e%252e/login", "/%63onsole/", "/console%2f", "/console//", "/console/#", "/console/#files", "/console/?q=\r\nLocation:evil",
		"/console/?q=%0d%0a", "/console/?q=%250d%250a", "/console/?q=%5c", "/console/?q=%255c", "/console/?q=%C2%85", "/console/?q=%zz", "/console/?bad;query", "/console/?" + strings.Repeat("q", 2048),
	} {
		if got := safeNext(next); got != "/console/" {
			t.Errorf("unsafe destination accepted: %q -> %q", next, got)
		}
	}
}

func TestOIDCReturnDestinationIsBoundToTransaction(t *testing.T) {
	f := setup(t)
	for _, test := range []struct{ query, want string }{
		{url.Values{"next": {"/console/?instance=sbx-demo&tab=files"}}.Encode(), "/console/?instance=sbx-demo&tab=files"},
		{url.Values{"next": {"/console/index.html?view=nodes"}}.Encode(), "/console/index.html?view=nodes"},
		{url.Values{"next": {"//evil.example"}}.Encode(), "/console/"},
		{url.Values{"next": {"/console/%2e%2e/login"}}.Encode(), "/console/"},
		{url.Values{"next": {"/console/?q=%255c"}}.Encode(), "/console/"},
		{"next=%2Fconsole%3Fview%3Dnodes&next=%2Fconsole%3Ftab%3Dfiles", "/console/"},
	} {
		q, c := f.beginAt("/auth/login?" + test.query)
		f.s.mu.Lock()
		tx := f.s.transactions[q.Get("state")]
		f.s.mu.Unlock()
		if tx.next != test.want {
			t.Fatalf("transaction stored unsafe destination: %q", tx.next)
		}
		w := f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice&next=https%3A%2F%2Fevil.example", c, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != test.want || findCookie(w, sessionCookie) == nil {
			t.Fatalf("callback destination: %d %q", w.Code, w.Header().Get("Location"))
		}
	}
}

func TestLoginPageUsesVerifiedIdentityAndSafeReturn(t *testing.T) {
	f := setup(t)
	alice, _ := f.login("alice")
	for _, test := range []struct{ query, want string }{
		{"", "/console/"},
		{"?" + url.Values{"next": {"/console/?instance=sbx-demo&tab=files"}}.Encode(), "/console/?instance=sbx-demo&tab=files"},
		{"?next=https%3A%2F%2Fevil.example", "/console/"},
	} {
		w := f.request("GET", "/login"+test.query, alice, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != test.want {
			t.Fatalf("login return: %d %q", w.Code, w.Header().Get("Location"))
		}
	}
	f.mu.Lock()
	f.controlStatus = http.StatusServiceUnavailable
	f.mu.Unlock()
	w := f.request("GET", "/login?next=%2Fconsole%3Fview%3Dnodes", alice, nil)
	expectLoginError(t, w, "unavailable", "/console?view=nodes")
	if retry := f.request("GET", w.Header().Get("Location"), alice, nil); retry.Code != http.StatusOK {
		t.Fatal("identity outage caused a login redirect loop", retry.Code)
	}
	expectLoginError(t, f.request("GET", "/console?view=nodes", alice, nil), "unavailable", "/console?view=nodes")
	if api := f.request("GET", "/api/session", alice, nil); api.Code != http.StatusServiceUnavailable || api.Header().Get("Location") != "" {
		t.Fatal("API identity outage must remain JSON", api.Code)
	}
	f.mu.Lock()
	f.controlStatus = 0
	f.revoked["alice"] = true
	f.mu.Unlock()
	expectLoginError(t, f.request("GET", "/login/", alice, nil), "denied", "/console/")
}

func TestBrowserAuthFailuresRetainOnlyTrustedDestination(t *testing.T) {
	f := setup(t)
	next := "/console/?instance=sbx-demo&tab=files"
	begin := func() (url.Values, *http.Cookie) {
		return f.beginAt("/auth/login?" + url.Values{"next": {next}}.Encode())
	}
	q, c := begin()
	f.s.mu.Lock()
	tx := f.s.transactions[q.Get("state")]
	tx.expires = time.Now().Add(-time.Second)
	f.s.transactions[q.Get("state")] = tx
	f.s.mu.Unlock()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", c, nil), "expired", next)
	q, c = begin()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&error=access_denied&error_description=private", c, nil), "denied", next)
	q, c = begin()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice&code=bob", c, nil), "failed", next)
	q, c = begin()
	f.mu.Lock()
	f.revoked["alice"] = true
	f.mu.Unlock()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", c, nil), "denied", next)
	q, c = begin()
	f.mu.Lock()
	f.controlStatus = http.StatusServiceUnavailable
	f.mu.Unlock()
	expectLoginError(t, f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=bob", c, nil), "unavailable", next)
	expectLoginError(t, f.request("GET", "/auth/callback?state=unknown&next=https%3A%2F%2Fevil.example", nil, nil), "expired", "/console/")
}

func TestExpiredPageSessionReturnsToLoginWithoutAffectingPublicLanding(t *testing.T) {
	f := setup(t)
	alice, _ := f.login("alice")
	f.s.mu.Lock()
	f.s.sessions[alice.Value].expires = time.Now().Add(-time.Second)
	f.s.mu.Unlock()
	if w := f.request("GET", "/", alice, nil); w.Code != http.StatusOK {
		t.Fatal("public landing requires login", w.Code)
	}
	w := f.request("GET", "/console?view=nodes", alice, nil)
	expectLoginError(t, w, "expired", "/console?view=nodes")
	if c := findCookie(w, sessionCookie); c == nil || c.MaxAge != -1 {
		t.Fatal("expired browser cookie not cleared")
	}
	if retry := f.request("GET", w.Header().Get("Location"), nil, nil); retry.Code != http.StatusOK {
		t.Fatal("expired login page unavailable", retry.Code)
	}
}

func TestVerifiedProfileSeparateFromLiveAuthority(t *testing.T) {
	f := setup(t, "https://images.example.test")
	f.claims = map[string]any{"name": " \n李" + strings.Repeat("华", 200), "preferred_username": "ali\x00ce", "email": "a\r@example.test", "picture": "https://images.example.test/avatar?a=1", "project": "other", "role": "owner", "subject": "mallory"}
	cookie, _ := f.login("alice")
	f.mu.Lock()
	f.controlRole = "viewer"
	f.mu.Unlock()
	w := f.request("GET", "/api/session", cookie, nil)
	var got struct{ User Identity }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := Identity{Subject: "alice", Role: "viewer", Project: "test-project", Name: "李" + strings.Repeat("华", 127), PreferredUsername: "alice", Email: "a@example.test", Picture: "https://images.example.test/avatar?a=1"}
	if got.User != want {
		t.Errorf("session user = %+v", got.User)
	}
	for _, picture := range []any{"javascript:alert(1)", "http://example.test", "https://", "https://:443", "https://a@b/", "https://images.example.test/\\x", "https://images.example.test/\n", "https://images.example.test/" + strings.Repeat("p", 503), 123} {
		f.mu.Lock()
		f.claims = map[string]any{"picture": picture, "name": "Bob"}
		f.mu.Unlock()
		bob, _ := f.login("bob")
		w = f.request("GET", "/api/session", bob, nil)
		if strings.Contains(w.Body.String(), "picture") || !strings.Contains(w.Body.String(), "\"name\":\"Bob\"") {
			t.Fatalf("unexpected display data: %s", w.Body.String())
		}
	}
	for _, path := range []string{"/auth/config", "/api/auth/config"} {
		f.s.cfg.AuthProviderName = ""
		if w := f.request("GET", path, nil, nil); w.Code != 200 || strings.Contains(w.Body.String(), "provider_name") {
			t.Fatal(w.Body.String())
		}
		f.s.cfg.AuthProviderName = "Example"
		if w := f.request("GET", path, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "\"provider_name\":\"Example\"") {
			t.Fatal(w.Body.String())
		}
	}
}

func TestAvatarOriginsAndConsoleCSP(t *testing.T) {
	const external = "https://images.example.test"
	const picture = external + "/avatar.jpg"
	const base = "default-src 'self'; img-src 'self' data:; connect-src 'self' wss://sandbox.example:9443; frame-ancestors 'none'"
	for _, tc := range []struct {
		name                    string
		origins                 []string
		wantPicture, wantPolicy string
	}{
		{"default", nil, "", base},
		{"configured", []string{external, "https://IMAGES.example.test:443", "https://cdn.example.test:8443"}, picture,
			"default-src 'self'; img-src 'self' data: https://images.example.test https://cdn.example.test:8443; connect-src 'self' wss://sandbox.example:9443; frame-ancestors 'none'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, tc.origins...)
			f.claims = map[string]any{"picture": picture}
			cookie, _ := f.login("alice")
			w := f.request("GET", "/api/session", cookie, nil)
			var got struct{ User Identity }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.User.Picture != tc.wantPicture {
				t.Fatalf("unexpected session: %s", w.Body.String())
			}
			for path, want := range map[string]string{"/console/": tc.wantPolicy, "/": base} {
				w = f.request("GET", path, cookie, nil)
				if policy := w.Header().Get("Content-Security-Policy"); w.Code != 200 || policy != want {
					t.Fatalf("%s: code %d, CSP %q", path, w.Code, policy)
				}
			}
			same := f.s.cfg.PublicOrigin + "/avatar"
			if f.s.profilePicture(same) != same {
				t.Fatal("same-origin avatar rejected")
			}
			for _, raw := range []string{external + ".other.test/pic", external + ":444/pic", "https://cdn.example.test/pic", "https://sandbox.example/pic"} {
				if f.s.profilePicture(raw) != "" {
					t.Fatalf("accepted unlisted origin in %q", raw)
				}
			}
		})
	}
}

func TestRejectInvalidAvatarOrigins(t *testing.T) {
	f := setup(t)
	for _, raw := range []string{"", "http://a", "https://*.example.test", "https://a/", "https://a/path", "https://a?", "https://a?q", "https://a#", "https://a#frag", "https://user@a", "https://a:", "https://a:0", "https://a:65536", "https://a;b", "https://a,b", "https://a 'unsafe-inline'"} {
		cfg := f.s.cfg
		cfg.AllowedAvatarOrigins = []string{raw}
		if s, err := newServer(context.Background(), cfg, f.issuer.Client()); err == nil {
			s.Close()
			t.Errorf("accepted avatar origin %q", raw)
		}
	}
}

func TestVolumesProxyRoutes(t *testing.T) {
	f := setup(t)
	cookie, csrf := f.login("alice")
	var gotMethod, gotPath string
	f.observeBridge = func(r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
	}

	for _, tc := range []struct {
		method, path, body string
	}{
		{"GET", "/api/volumes", ""},
		{"POST", "/api/volumes", `{"name":"work","size_gib":8}`},
		{"DELETE", "/api/volumes/vol-abc123", ""},
		{"POST", "/api/volumes/vol-abc123/recover-fence", `{"writer_epoch":2,"confirm":true}`},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			gotMethod, gotPath = "", ""
			r := httptest.NewRequest(tc.method, f.s.cfg.PublicOrigin+tc.path, strings.NewReader(tc.body))
			r.AddCookie(cookie)
			r.Header.Set("Origin", f.s.cfg.PublicOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("X-HBX-Project", "test-project")
			if tc.method != "GET" {
				r.Header.Set("X-CSRF-Token", csrf)
			}
			if tc.body != "" {
				r.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, r)
			if w.Code != 200 || gotMethod != tc.method || gotPath != tc.path {
				t.Fatalf("unexpected proxy result: code=%d got=%s %s body=%s", w.Code, gotMethod, gotPath, w.Body.String())
			}
			if f.forwarded.Get("Origin") != f.s.cfg.PublicOrigin || f.forwarded.Get("X-HBX-Project") != "test-project" || f.forwarded.Get("X-CSRF-Token") != csrf || f.forwarded.Get("X-Sbx-CSRF") != csrf {
				t.Fatalf("missing forwarded security headers: %+v", f.forwarded)
			}
		})
	}

	// Missing CSRF on mutation must be rejected before reaching upstream.
	gotMethod, gotPath = "", ""
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/volumes"},
		{"DELETE", "/api/volumes/vol-abc123"},
		{"POST", "/api/volumes/vol-abc123/recover-fence"},
	} {
		r := httptest.NewRequest(tc.method, f.s.cfg.PublicOrigin+tc.path, strings.NewReader(`{}`))
		r.AddCookie(cookie)
		r.Header.Set("Origin", f.s.cfg.PublicOrigin)
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
		if w.Code != 403 || gotMethod != "" {
			t.Fatalf("%s %s without CSRF: code=%d reached=%s", tc.method, tc.path, w.Code, gotMethod)
		}
	}

	// Mismatched project header must return 409 before reaching upstream.
	r := httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/volumes", nil)
	r.AddCookie(cookie)
	r.Header.Set("X-HBX-Project", "other-project")
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 409 || gotMethod != "" {
		t.Fatalf("project mismatch: code=%d reached=%s", w.Code, gotMethod)
	}

	// Request body exceeding 64 KiB (known length) must be rejected with 413 before reaching upstream.
	oversized := `{"name":"` + strings.Repeat("a", 65<<10) + `"}`
	r = httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/api/volumes", strings.NewReader(oversized))
	r.AddCookie(cookie)
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 413 || gotMethod != "" {
		t.Fatalf("oversized body: code=%d reached=%s", w.Code, gotMethod)
	}

	// Unknown-length (chunked) body > 64 KiB must also return 413 before reaching upstream.
	gotMethod, gotPath = "", ""
	chunkedOver := `{"name":"` + strings.Repeat("b", (64<<10)-10) + `"}`
	if len(chunkedOver) <= 64<<10 {
		t.Fatalf("expected payload > 64 KiB, got %d", len(chunkedOver))
	}
	r = httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/api/volumes", io.NopCloser(strings.NewReader(chunkedOver)))
	r.ContentLength = -1
	r.AddCookie(cookie)
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 413 || gotMethod != "" {
		t.Fatalf("unknown-length oversized body: code=%d reached=%s", w.Code, gotMethod)
	}

	// Unknown-length body of exactly 64 KiB must succeed and reach upstream with exact ContentLength.
	gotMethod, gotPath = "", ""
	var gotUpstreamLen int64
	f.observeBridge = func(req *http.Request) {
		gotMethod, gotPath = req.Method, req.URL.Path
		b, _ := io.ReadAll(req.Body)
		gotUpstreamLen = int64(len(b))
	}
	exactPrefix := `{"name":"`
	exactSuffix := `"}`
	exact64K := exactPrefix + strings.Repeat("c", (64<<10)-len(exactPrefix)-len(exactSuffix)) + exactSuffix
	if len(exact64K) != 64<<10 {
		t.Fatalf("expected exact 64 KiB payload, got %d", len(exact64K))
	}
	r = httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/api/volumes", io.NopCloser(strings.NewReader(exact64K)))
	r.ContentLength = -1
	r.AddCookie(cookie)
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || gotMethod != "POST" || gotPath != "/api/volumes" || gotUpstreamLen != 64<<10 {
		t.Fatalf("exact 64 KiB unknown-length body: code=%d got=%s %s len=%d body=%s", w.Code, gotMethod, gotPath, gotUpstreamLen, w.Body.String())
	}

	// GET /api/volumes with > 64 KiB body (known or unknown length) must return 413 before reaching upstream.
	gotMethod, gotPath = "", ""
	r = httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/volumes", strings.NewReader(oversized))
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 413 || gotMethod != "" {
		t.Fatalf("GET oversized known-length body: code=%d reached=%s", w.Code, gotMethod)
	}
	r = httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/volumes", io.NopCloser(strings.NewReader(chunkedOver)))
	r.ContentLength = -1
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 413 || gotMethod != "" {
		t.Fatalf("GET oversized unknown-length body: code=%d reached=%s", w.Code, gotMethod)
	}

	// GET /api/volumes with non-empty small body must be rejected with 400 before reaching upstream.
	r = httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/volumes", strings.NewReader(`{}`))
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 400 || gotMethod != "" {
		t.Fatalf("GET non-empty body: code=%d reached=%s", w.Code, gotMethod)
	}

	// Normal bodyless GET /api/volumes still succeeds.
	r = httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/volumes", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || gotMethod != "GET" || gotPath != "/api/volumes" {
		t.Fatalf("bodyless GET /api/volumes: code=%d got=%s %s", w.Code, gotMethod, gotPath)
	}

	// POST /api/operations/reconcile enforces the same 64 KiB cap (known and unknown length) and forwards valid bodies.
	gotMethod, gotPath, gotUpstreamLen = "", "", 0
	r = httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/api/operations/reconcile", strings.NewReader(`{"request_id":"req-reconcile1"}`))
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || gotMethod != "POST" || gotPath != "/api/operations/reconcile" {
		t.Fatalf("POST /api/operations/reconcile: code=%d got=%s %s body=%s", w.Code, gotMethod, gotPath, w.Body.String())
	}
	gotMethod, gotPath = "", ""
	r = httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/api/operations/reconcile", strings.NewReader(oversized))
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 413 || gotMethod != "" {
		t.Fatalf("POST /api/operations/reconcile oversized known-length: code=%d reached=%s", w.Code, gotMethod)
	}
	r = httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/api/operations/reconcile", io.NopCloser(strings.NewReader(chunkedOver)))
	r.ContentLength = -1
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 413 || gotMethod != "" {
		t.Fatalf("POST /api/operations/reconcile oversized unknown-length: code=%d reached=%s", w.Code, gotMethod)
	}
	r = httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/operations/reconcile", strings.NewReader(`{}`))
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 400 || gotMethod != "" {
		t.Fatalf("GET /api/operations/reconcile non-empty body: code=%d reached=%s", w.Code, gotMethod)
	}
}
