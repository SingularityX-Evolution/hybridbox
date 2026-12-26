package websso

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coder/websocket"
	"github.com/go-jose/go-jose/v4"
)

type previewFixture struct {
	t                 *testing.T
	s                 *Server
	issuer            *httptest.Server
	signer            jose.Signer
	mu                sync.Mutex
	nonce, challenge  string
	tokens            map[string]string
	role              string
	project           string
	projects          []string
	sandboxUseDenied  bool
	sandboxObserved   string
	sandboxReadiness  string
	sandboxGeneration int64
	dialCount         atomic.Int32
	closeCount        atomic.Int32
	upstreamAddr      string
}

type fakePreviewTransport struct {
	addr       string
	onClose    func()
	closeOnce  sync.Once
	mu         sync.Mutex
	conns      []net.Conn
	closedFlag bool
}

func (t *fakePreviewTransport) Dial(ctx context.Context) (net.Conn, error) {
	t.mu.Lock()
	if t.closedFlag {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	t.mu.Unlock()
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.closedFlag {
		t.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	t.conns = append(t.conns, c)
	t.mu.Unlock()
	return c, nil
}

func (t *fakePreviewTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closedFlag = true
		conns := t.conns
		t.conns = nil
		t.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		if t.onClose != nil {
			t.onClose()
		}
	})
	return nil
}

func setupPreview(t *testing.T, previewBaseDomain string) *previewFixture {
	t.Helper()
	f := &previewFixture{
		t:                 t,
		tokens:            map[string]string{},
		role:              "operator",
		project:           "prj-alpha",
		projects:          []string{"prj-alpha", "prj-beta"},
		sandboxObserved:   "running",
		sandboxReadiness:  "ready",
		sandboxGeneration: 3,
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	f.issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			respond(w, 200, map[string]any{
				"issuer":                                f.issuer.URL,
				"authorization_endpoint":                f.issuer.URL + "/authorize",
				"token_endpoint":                        f.issuer.URL + "/token",
				"jwks_uri":                              f.issuer.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			respond(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			_ = r.ParseForm()
			f.mu.Lock()
			defer f.mu.Unlock()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
				respond(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			claims := map[string]any{
				"iss": f.issuer.URL, "aud": "client", "sub": r.Form.Get("code"),
				"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": f.nonce,
			}
			b, _ := json.Marshal(claims)
			signed, _ := f.signer.Sign(b)
			token, _ := signed.CompactSerialize()
			f.tokens[token] = r.Form.Get("code")
			respond(w, 200, map[string]any{"access_token": "unused", "token_type": "Bearer", "id_token": token})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.issuer.Close)

	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		sub := f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if sub == "" {
			w.WriteHeader(401)
			return
		}
		reqProject := r.Header.Get("X-HBX-Project")
		if reqProject == "" {
			reqProject = f.project
		}
		allowedProject := false
		for _, p := range f.projects {
			if p == reqProject {
				allowedProject = true
				break
			}
		}
		if !allowedProject {
			w.WriteHeader(403)
			return
		}
		role := f.role
		switch {
		case r.URL.Path == "/v1/identity":
			ws := make([]protocol.Workspace, 0, len(f.projects))
			for _, p := range f.projects {
				ws = append(ws, protocol.Workspace{ProjectID: p, OrgID: "org-one", Name: p, Slug: p, Role: role})
			}
			respond(w, 200, protocol.IdentityInfo{
				Subject:    sub,
				Role:       role,
				Project:    reqProject,
				OrgID:      "org-one",
				Workspaces: ws,
			})
		case strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && strings.HasSuffix(r.URL.Path, "/access"):
			use := !f.sandboxUseDenied && role != "viewer"
			respond(w, 200, protocol.SandboxAccess{View: true, Use: use, Manage: use})
		case r.URL.Path == "/v1/sandboxes":
			use := !f.sandboxUseDenied && role != "viewer"
			respond(w, 200, []protocol.Sandbox{{
				ID:         "sbx-one",
				Name:       "sbx-one",
				Project:    reqProject,
				Owner:      sub,
				Observed:   f.sandboxObserved,
				Readiness:  f.sandboxReadiness,
				Generation: f.sandboxGeneration,
				Access:     &protocol.SandboxAccess{View: true, Use: use, Manage: use},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(control.Close)

	ca := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw}), 0600)

	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/session/close" {
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		respond(w, 200, map[string]bool{"ok": true})
	}))
	t.Cleanup(bridge.Close)

	cfg := Config{
		PublicOrigin:      "https://app.hybridbox.singularity-x.ai",
		PreviewBaseDomain: previewBaseDomain,
		Issuer:            f.issuer.URL,
		ClientID:          "client",
		ClientSecret:      "secret",
		Upstream:          bridge.URL,
		BridgeKey:         strings.Repeat("k", 32),
		ControlURL:        control.URL,
		ControlCAFile:     ca,
	}
	f.s, err = newServer(context.Background(), cfg, f.issuer.Client())
	if err != nil {
		t.Fatal(err)
	}
	f.s.dialPreview = func(ctx context.Context, token string, ident Identity, sandboxID string, generation int64, port int, onClosed func()) (previewTransport, error) {
		f.dialCount.Add(1)
		f.mu.Lock()
		addr := f.upstreamAddr
		f.mu.Unlock()
		return &fakePreviewTransport{
			addr: addr,
			onClose: func() {
				f.closeCount.Add(1)
			},
		}, nil
	}
	t.Cleanup(f.s.Close)
	return f
}

func (f *previewFixture) mainReq(method, path, body string, c *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, f.s.cfg.PublicOrigin+path, rdr)
	if c != nil {
		r.AddCookie(c)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	return w
}

func (f *previewFixture) login(sub string) (*http.Cookie, string) {
	w := f.mainReq("GET", "/auth/login", "", nil, nil)
	if w.Code != 302 {
		f.t.Fatalf("login failed: %d", w.Code)
	}
	u, _ := url.Parse(w.Header().Get("Location"))
	q := u.Query()
	f.mu.Lock()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	f.mu.Unlock()
	txCookie := findCookie(w, transactionCookie)
	w = f.mainReq("GET", "/auth/callback?state="+q.Get("state")+"&code="+sub, "", txCookie, nil)
	if w.Code != 303 {
		f.t.Fatalf("callback failed: %d %s", w.Code, w.Body.String())
	}
	sess := findCookie(w, sessionCookie)
	w = f.mainReq("GET", "/api/session", "", sess, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if w.Code != 200 {
		f.t.Fatalf("session failed: %d %s", w.Code, w.Body.String())
	}
	var got struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	return sess, got.CSRF
}

func TestPreviewBaseDomainValidation(t *testing.T) {
	for _, valid := range []string{"", "preview.hybridbox.singularity-x.ai", "localhost", "localhost:4182"} {
		if err := validatePreviewBaseDomain(valid); err != nil {
			t.Fatalf("expected valid preview_base_domain %q, got %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"https://preview.example.com",
		"*.preview.example.com",
		"Preview.Example.com",
		"preview.example.com/path",
		"preview.example.com:8443",
		"localhost:0",
		"localhost:08080",
		"localhost:99999",
		"127.0.0.1",
		"singlelabel",
		"preview.example.123",
		"bad domain.com",
	} {
		if err := validatePreviewBaseDomain(invalid); err == nil {
			t.Fatalf("expected invalid preview_base_domain %q to fail", invalid)
		}
	}
}

func TestMainSiteSecFetchSiteAndConsoleCSP(t *testing.T) {
	f := setupPreview(t, "preview.hybridbox.singularity-x.ai")
	sess, csrf := f.login("alice")

	// Reject same-site (e.g. from *.preview.hybridbox.singularity-x.ai) and cross-site on /api/* and /auth/logout.
	for _, sfs := range []string{"same-site", "cross-site"} {
		if w := f.mainReq("GET", "/api/session", "", sess, map[string]string{"Sec-Fetch-Site": sfs}); w.Code != 403 {
			t.Fatalf("expected 403 for GET /api/session with Sec-Fetch-Site=%s, got %d", sfs, w.Code)
		}
		if w := f.mainReq("GET", "/api/state", "", sess, map[string]string{"Sec-Fetch-Site": sfs}); w.Code != 403 {
			t.Fatalf("expected 403 for GET /api/state with Sec-Fetch-Site=%s, got %d", sfs, w.Code)
		}
		if w := f.mainReq("POST", "/auth/logout", "{}", sess, map[string]string{
			"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf, "Sec-Fetch-Site": sfs,
		}); w.Code != 403 {
			t.Fatalf("expected 403 for POST /auth/logout with Sec-Fetch-Site=%s, got %d", sfs, w.Code)
		}
	}

	// Allow same-origin and expose preview fields in /api/session.
	w := f.mainReq("GET", "/api/session", "", sess, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if w.Code != 200 {
		t.Fatalf("expected 200 for same-origin /api/session, got %d", w.Code)
	}
	var sessionResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &sessionResp)
	if sessionResp["preview_enabled"] != true || sessionResp["preview_base_domain"] != "preview.hybridbox.singularity-x.ai" {
		t.Fatalf("unexpected /api/session preview fields: %+v", sessionResp)
	}

	// Console page CSP must include exact frame-src wildcard; login page must not.
	cw := f.mainReq("GET", "/console/", "", sess, nil)
	if cw.Code != 200 {
		t.Fatalf("console page: %d", cw.Code)
	}
	csp := cw.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src https://*.preview.hybridbox.singularity-x.ai;") {
		t.Fatalf("console CSP missing preview frame-src: %q", csp)
	}
	lw := f.mainReq("GET", "/login/", "", nil, nil)
	if strings.Contains(lw.Header().Get("Content-Security-Policy"), "frame-src") {
		t.Fatalf("login CSP must not relax frame-src: %q", lw.Header().Get("Content-Security-Policy"))
	}

	// Preview host must NEVER fall through to main-site /api/* or /console/*.
	for _, path := range []string{"/api/session", "/auth/login", "/console/", "/downloads/install.sh"} {
		r := httptest.NewRequest("GET", "https://3000-sbx-one.preview.hybridbox.singularity-x.ai"+path, nil)
		r.AddCookie(sess)
		rec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(rec, r)
		if rec.Code != 401 {
			t.Fatalf("preview host %s leaked to main site: status=%d body=%s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestPreviewNotConfigured(t *testing.T) {
	f := setupPreview(t, "")
	sess, csrf := f.login("alice")
	w := f.mainReq("GET", "/api/session", "", sess, nil)
	var sessionResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &sessionResp)
	if sessionResp["preview_enabled"] != false {
		t.Fatalf("expected preview_enabled=false, got %+v", sessionResp)
	}
	tw := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/"}`, sess, map[string]string{
		"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf, "Sec-Fetch-Site": "same-origin",
	})
	if tw.Code != 503 || !strings.Contains(tw.Body.String(), "preview_not_configured") {
		t.Fatalf("expected 503 preview_not_configured, got %d %s", tw.Code, tw.Body.String())
	}
}

func TestPreviewTicketValidationAndReplay(t *testing.T) {
	f := setupPreview(t, "preview.hybridbox.singularity-x.ai")
	sess, csrf := f.login("alice")
	postHeaders := map[string]string{
		"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf, "Sec-Fetch-Site": "same-origin",
	}

	// Reject reserved ports (22, 53, 3128) and Chrome CDP (9222).
	for _, port := range []int{22, 53, 3128, 9222} {
		w := f.mainReq("POST", fmt.Sprintf("/api/sandboxes/sbx-one/ports/%d/preview-ticket", port), `{"path":"/"}`, sess, postHeaders)
		if w.Code != 403 {
			t.Fatalf("expected 403 for blocked port %d, got %d %s", port, w.Code, w.Body.String())
		}
	}

	// Reject invalid paths (open redirect / backslash / control chars).
	for _, badPath := range []string{"//evil.com", `/\evil.com`, "https://evil.com/", "relative", "/a\\b", "/a\r\nb"} {
		body, _ := json.Marshal(map[string]string{"path": badPath})
		w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", string(body), sess, postHeaders)
		if w.Code != 400 {
			t.Fatalf("expected 400 for invalid path %q, got %d %s", badPath, w.Code, w.Body.String())
		}
	}

	// Reject viewer / access.Use denied.
	f.mu.Lock()
	f.role = "viewer"
	f.mu.Unlock()
	if w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/"}`, sess, postHeaders); w.Code != 403 {
		t.Fatalf("expected 403 for viewer role, got %d %s", w.Code, w.Body.String())
	}
	f.mu.Lock()
	f.role = "operator"
	f.sandboxUseDenied = true
	f.mu.Unlock()
	if w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/"}`, sess, postHeaders); w.Code != 403 {
		t.Fatalf("expected 403 for sandbox use denied, got %d %s", w.Code, w.Body.String())
	}
	f.mu.Lock()
	f.sandboxUseDenied = false
	f.sandboxObserved = "stopped"
	f.mu.Unlock()
	if w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/"}`, sess, postHeaders); w.Code != 409 {
		t.Fatalf("expected 409 for stopped sandbox, got %d %s", w.Code, w.Body.String())
	}
	f.mu.Lock()
	f.sandboxObserved = "running"
	f.mu.Unlock()

	// Issue valid ticket and verify host mismatch burns it.
	w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/app?x=1"}`, sess, postHeaders)
	if w.Code != 200 {
		t.Fatalf("expected 200 issuing ticket, got %d %s", w.Code, w.Body.String())
	}
	var ticketResp struct {
		URL    string `json:"url"`
		Origin string `json:"origin"`
		Port   int    `json:"port"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ticketResp)
	if ticketResp.Origin != "https://3000-sbx-one.preview.hybridbox.singularity-x.ai" || ticketResp.Port != 3000 {
		t.Fatalf("unexpected ticket response: %+v", ticketResp)
	}
	u, _ := url.Parse(ticketResp.URL)
	wrongHostReq := httptest.NewRequest("GET", "https://5173-sbx-one.preview.hybridbox.singularity-x.ai"+u.RequestURI(), nil)
	wrongRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(wrongRec, wrongHostReq)
	if wrongRec.Code != 403 {
		t.Fatalf("expected 403 for host mismatch, got %d", wrongRec.Code)
	}
	// Replay on correct host must also fail because ticket was burned.
	replayReq := httptest.NewRequest("GET", ticketResp.URL, nil)
	replayRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != 403 {
		t.Fatalf("expected 403 for replayed burned ticket, got %d", replayRec.Code)
	}

	// Issue a fresh ticket, exchange once -> 303 + Host-Only Partitioned cookie, second use -> 403.
	w = f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/dashboard"}`, sess, postHeaders)
	_ = json.Unmarshal(w.Body.Bytes(), &ticketResp)
	authReq := httptest.NewRequest("GET", ticketResp.URL, nil)
	authRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(authRec, authReq)
	if authRec.Code != 303 || authRec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("expected 303 to /dashboard, got %d %q", authRec.Code, authRec.Header().Get("Location"))
	}
	setCookieHeader := authRec.Header().Get("Set-Cookie")
	if !strings.Contains(setCookieHeader, "__Host-hbx-preview=") ||
		!strings.Contains(setCookieHeader, "SameSite=None") ||
		!strings.Contains(setCookieHeader, "Partitioned") ||
		!strings.Contains(setCookieHeader, "HttpOnly") ||
		!strings.Contains(setCookieHeader, "Secure") ||
		strings.Contains(strings.ToLower(setCookieHeader), "domain=") {
		t.Fatalf("unexpected preview Set-Cookie: %q", setCookieHeader)
	}
	replay2 := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(replay2, httptest.NewRequest("GET", ticketResp.URL, nil))
	if replay2.Code != 403 {
		t.Fatalf("expected 403 on ticket replay, got %d", replay2.Code)
	}
}

func TestPreviewProxySanitizationWSAndRevocation(t *testing.T) {
	f := setupPreview(t, "preview.hybridbox.singularity-x.ai")

	var upstreamCookieSeen atomic.Value
	var upstreamXFHSeen atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hmr" {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			for {
				typ, data, err := c.Read(r.Context())
				if err != nil {
					return
				}
				if err := c.Write(r.Context(), typ, append([]byte("echo:"), data...)); err != nil {
					return
				}
			}
		}
		upstreamCookieSeen.Store(r.Header.Get("Cookie"))
		upstreamXFHSeen.Store(r.Header.Get("X-Forwarded-Host"))
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://localhost:3000/after?ok=1")
			w.WriteHeader(302)
			return
		}
		w.Header().Add("Set-Cookie", "app_theme=dark; Domain=.singularity-x.ai; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "__Host-hbx-preview=hijacked; Path=/")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>sandbox app</h1>")
	}))
	t.Cleanup(upstream.Close)
	f.mu.Lock()
	f.upstreamAddr = strings.TrimPrefix(upstream.URL, "http://")
	f.mu.Unlock()

	gw := httptest.NewServer(f.s.Handler())
	t.Cleanup(gw.Close)

	sess, csrf := f.login("alice")
	postHeaders := map[string]string{
		"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf, "Sec-Fetch-Site": "same-origin",
	}

	issueAndAuth := func() *http.Cookie {
		w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/"}`, sess, postHeaders)
		if w.Code != 200 {
			t.Fatalf("ticket failed: %d %s", w.Code, w.Body.String())
		}
		var tr struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &tr)
		rec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", tr.URL, nil))
		if rec.Code != 303 {
			t.Fatalf("auth exchange failed: %d", rec.Code)
		}
		c := findCookie(rec, previewCookieHTTPS)
		if c == nil {
			t.Fatal("missing preview cookie")
		}
		return c
	}

	previewCookie := issueAndAuth()
	previewHost := "3000-sbx-one.preview.hybridbox.singularity-x.ai"

	// Unauthenticated top-level document navigation -> 303 back to console with deep link.
	unauthNav := httptest.NewRequest("GET", "https://"+previewHost+"/", nil)
	unauthNav.Header.Set("Sec-Fetch-Dest", "document")
	unauthNav.Header.Set("Sec-Fetch-Mode", "navigate")
	unauthRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(unauthRec, unauthNav)
	if unauthRec.Code != 303 || unauthRec.Header().Get("Location") != "https://app.hybridbox.singularity-x.ai/console/?instance=sbx-one&work=preview:3000" {
		t.Fatalf("expected 303 deep link redirect, got %d %q", unauthRec.Code, unauthRec.Header().Get("Location"))
	}

	// Authenticated HTTP request: check cookie stripping, Set-Cookie Domain stripping, X-Frame-Options removal, and pool reuse.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "https://"+previewHost+"/hello", nil)
		req.Header.Set("Cookie", previewCookie.Name+"="+previewCookie.Value+"; app_sid=keepme")
		rec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Body.String() != "<h1>sandbox app</h1>" {
			t.Fatalf("preview HTTP failed: %d %q", rec.Code, rec.Body.String())
		}
		if got := upstreamCookieSeen.Load().(string); got != "app_sid=keepme" {
			t.Fatalf("gateway cookie leaked or app cookie lost: %q", got)
		}
		if got := upstreamXFHSeen.Load().(string); got != previewHost {
			t.Fatalf("expected X-Forwarded-Host %q, got %q", previewHost, got)
		}
		if rec.Header().Get("X-Frame-Options") != "" {
			t.Fatalf("expected X-Frame-Options stripped, got %q", rec.Header().Get("X-Frame-Options"))
		}
		if rec.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
			t.Fatalf("missing X-Robots-Tag: %q", rec.Header().Get("X-Robots-Tag"))
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Cookie") {
			t.Fatalf("missing Vary: Cookie: %q", rec.Header().Get("Vary"))
		}
		setCookies := rec.Header().Values("Set-Cookie")
		if len(setCookies) != 1 || strings.Contains(strings.ToLower(setCookies[0]), "domain=") || !strings.Contains(setCookies[0], "app_theme=dark") {
			t.Fatalf("Set-Cookie sanitization failed: %v", setCookies)
		}
	}
	if f.dialCount.Load() != 1 {
		t.Fatalf("expected single pooled PortForwardSession across requests, got %d dials", f.dialCount.Load())
	}

	// Localhost Location rewrite.
	redirReq := httptest.NewRequest("GET", "https://"+previewHost+"/redirect", nil)
	redirReq.AddCookie(previewCookie)
	redirRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(redirRec, redirReq)
	if redirRec.Code != 302 || redirRec.Header().Get("Location") != "https://"+previewHost+"/after?ok=1" {
		t.Fatalf("Location rewrite failed: %d %q", redirRec.Code, redirRec.Header().Get("Location"))
	}

	// CSWSH: reject wrong Origin (cross-site and main-site).
	for _, badOrigin := range []string{"", "https://evil.example", f.s.cfg.PublicOrigin} {
		wsReq := httptest.NewRequest("GET", "https://"+previewHost+"/hmr", nil)
		wsReq.AddCookie(previewCookie)
		wsReq.Header.Set("Connection", "Upgrade")
		wsReq.Header.Set("Upgrade", "websocket")
		if badOrigin != "" {
			wsReq.Header.Set("Origin", badOrigin)
		}
		wsRec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(wsRec, wsReq)
		if wsRec.Code != 403 {
			t.Fatalf("expected 403 for CSWSH origin %q, got %d", badOrigin, wsRec.Code)
		}
	}

	// Valid WebSocket HMR over real TCP server with exact preview Origin.
	wsURL := "ws://" + strings.TrimPrefix(gw.URL, "http://") + "/hmr"
	dialWS := func(cookie *http.Cookie) (*websocket.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hdr := http.Header{
			"Origin": {"https://" + previewHost},
			"Cookie": {cookie.Name + "=" + cookie.Value},
		}
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			Host:       previewHost,
			HTTPHeader: hdr,
		})
		return c, err
	}
	wsConn, err := dialWS(previewCookie)
	if err != nil {
		t.Fatalf("preview WS dial failed: %v", err)
	}
	defer wsConn.CloseNow()
	if err := wsConn.Write(context.Background(), websocket.MessageText, []byte("hmr-ping")); err != nil {
		t.Fatalf("WS write failed: %v", err)
	}
	_, msg, err := wsConn.Read(context.Background())
	if err != nil || string(msg) != "echo:hmr-ping" {
		t.Fatalf("WS echo failed: err=%v msg=%q", err, string(msg))
	}

	// Workspace switch must immediately invalidate preview cookie, close pool, and disconnect active WS!
	sw := f.mainReq("POST", "/api/session/project", `{"project_id":"prj-beta"}`, sess, postHeaders)
	if sw.Code != 200 {
		t.Fatalf("workspace switch failed: %d %s", sw.Code, sw.Body.String())
	}
	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, wsErr := wsConn.Read(readCtx)
	readCancel()
	if wsErr == nil {
		t.Fatal("expected active preview WS to disconnect after workspace switch")
	}
	afterSwitch := httptest.NewRequest("GET", "https://"+previewHost+"/hello", nil)
	afterSwitch.AddCookie(previewCookie)
	afterSwitchRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(afterSwitchRec, afterSwitch)
	if afterSwitchRec.Code != 401 {
		t.Fatalf("expected 401 for preview cookie after workspace switch, got %d", afterSwitchRec.Code)
	}
	if f.closeCount.Load() < 1 {
		t.Fatal("expected preview PortForwardSession pool closed on workspace switch")
	}

	// Re-issue in prj-beta, connect WS, then logout -> must also disconnect & invalidate!
	previewCookie2 := issueAndAuth()
	wsConn2, err := dialWS(previewCookie2)
	if err != nil {
		t.Fatalf("second preview WS dial failed: %v", err)
	}
	defer wsConn2.CloseNow()

	lw := f.mainReq("POST", "/auth/logout", `{}`, sess, postHeaders)
	if lw.Code != 200 {
		t.Fatalf("logout failed: %d %s", lw.Code, lw.Body.String())
	}
	readCtx2, readCancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, wsErr2 := wsConn2.Read(readCtx2)
	readCancel2()
	if wsErr2 == nil {
		t.Fatal("expected active preview WS to disconnect after logout")
	}
	afterLogout := httptest.NewRequest("GET", "https://"+previewHost+"/hello", nil)
	afterLogout.AddCookie(previewCookie2)
	afterLogoutRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(afterLogoutRec, afterLogout)
	if afterLogoutRec.Code != 401 {
		t.Fatalf("expected 401 for preview cookie after logout, got %d", afterLogoutRec.Code)
	}
}

func TestOwnedPreviewTransportRenewalDenialNoDeadlockAndClosesWS(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var renewCalls atomic.Int32
	var issuedPeerKey atomic.Value
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/connections":
			var req protocol.ConnectionRequest
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				w.WriteHeader(400)
				return
			}
			issuedPeerKey.Store(req.SourcePeerKey)
			now := time.Now().UTC()
			grant := protocol.Grant{
				ID:               "grant-preview-r1",
				Actor:            "alice",
				Project:          "prj-alpha",
				SourcePeerKey:    req.SourcePeerKey,
				TargetNodeID:     "node-one",
				TargetSandboxID:  req.SandboxID,
				TargetGeneration: 3,
				Action:           "port-forward",
				TargetPort:       req.TargetPort,
				PolicyRevision:   1,
				IssuedAt:         now,
				ExpiresAt:        now.Add(180 * time.Millisecond),
			}
			signed, signErr := authz.Sign(priv, grant)
			if signErr != nil {
				w.WriteHeader(500)
				return
			}
			respond(w, http.StatusCreated, protocol.Connection{Address: "127.0.0.1:1", Grant: signed})
		case "/v1/connections/grant-preview-r1/renew":
			renewCalls.Add(1)
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(control.Close)

	s := &Server{
		cfg:             Config{ControlURL: control.URL, PreviewBaseDomain: "preview.hybridbox.singularity-x.ai"},
		controlClient:   control.Client(),
		now:             time.Now,
		sessions:        map[string]*session{},
		previewTickets:  map[string]previewTicket{},
		previewSessions: map[string]*previewSession{},
	}
	s.dialPreview = s.openPreviewTransport

	ident := Identity{Subject: "alice", Role: "operator", Project: "prj-alpha"}
	parent := &session{
		id:       "sess-p0",
		token:    "tok-p0",
		identity: ident,
		expires:  time.Now().Add(time.Hour),
	}
	s.sessions[parent.id] = parent

	pool, err := s.getPreviewPool(context.Background(), parent, parent.token, ident, "sbx-one", 3, 3000)
	if err != nil {
		t.Fatalf("getPreviewPool with real openPreviewTransport failed: %v", err)
	}
	owned, ok := pool.transport.(*ownedPreviewTransport)
	if !ok {
		t.Fatalf("expected *ownedPreviewTransport, got %T", pool.transport)
	}

	// Register an active tracked preview WebSocket pipe bound to this pool.
	wsServerSide, wsClientSide := net.Pipe()
	defer wsClientSide.Close()
	s.mu.Lock()
	parent.previewWS = map[string]*trackedPreviewWS{
		"ws-active": {key: pool.key, conns: []net.Conn{wsServerSide}},
	}
	s.mu.Unlock()

	wsClosedCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, readErr := wsClientSide.Read(buf)
		wsClosedCh <- readErr
	}()

	// Wait for Maintain renewal denial (403 -> ErrPortForwardAuthorizationDenied) to
	// retire the pool, close owned.done, close transport.Client, and disconnect WS
	// without self-deadlocking.
	select {
	case readErr := <-wsClosedCh:
		if readErr == nil {
			t.Fatal("expected active WS to close on renewal denial")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock or timeout waiting for active WS to close after renewal denial")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		_, stillInMap := parent.previewPools[pool.key]
		s.mu.Unlock()
		if !stillInMap {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pool was not removed from parent.previewPools after renewal denial")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if renewCalls.Load() < 1 {
		t.Fatal("expected at least one renewal request to control plane")
	}

	// Verify owned.done is closed and subsequent pool.close() returns immediately (no deadlock).
	closeDone := make(chan struct{})
	go func() {
		<-owned.done
		pool.close()
		_ = owned.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("ownedPreviewTransport.Close deadlocked after Maintain exit")
	}
	if issuedPeerKey.Load() == "" {
		t.Fatal("expected non-empty peer key issued to control plane")
	}
}

func TestSameSiteSubresourceDeniedButNavigationAndCallbackAllowed(t *testing.T) {
	f := setupPreview(t, "preview.hybridbox.singularity-x.ai")
	sess, _ := f.login("alice")

	// Same-site subresource fetches from *.preview subdomain to /auth/login or /console/ must be 403.
	for _, tc := range []struct {
		path, mode, dest string
	}{
		{"/auth/login", "no-cors", "empty"},
		{"/auth/login", "no-cors", "image"},
		{"/console/", "no-cors", "empty"},
		{"/console/", "cors", "empty"},
	} {
		w := f.mainReq("GET", tc.path, "", sess, map[string]string{
			"Sec-Fetch-Site": "same-site",
			"Sec-Fetch-Mode": tc.mode,
			"Sec-Fetch-Dest": tc.dest,
		})
		if w.Code != 403 {
			t.Fatalf("expected 403 for same-site subresource %+v, got %d", tc, w.Code)
		}
	}
	f.s.mu.Lock()
	txCount := len(f.s.transactions)
	f.s.mu.Unlock()
	if txCount != 0 {
		t.Fatalf("same-site subresource leaked %d login transactions", txCount)
	}

	// Top-level same-site navigations to /console/ and /auth/login must still succeed.
	navHeaders := map[string]string{
		"Sec-Fetch-Site": "same-site",
		"Sec-Fetch-Mode": "navigate",
		"Sec-Fetch-Dest": "document",
	}
	if w := f.mainReq("GET", "/console/", "", sess, navHeaders); w.Code != 200 {
		t.Fatalf("expected 200 for same-site top-level navigation to /console/, got %d", w.Code)
	}
	loginRec := f.mainReq("GET", "/auth/login", "", nil, navHeaders)
	if loginRec.Code != 302 {
		t.Fatalf("expected 302 for same-site top-level navigation to /auth/login, got %d", loginRec.Code)
	}
	u, _ := url.Parse(loginRec.Header().Get("Location"))
	q := u.Query()
	f.mu.Lock()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	f.mu.Unlock()
	txCookie := findCookie(loginRec, transactionCookie)

	// OIDC /auth/callback from a same-site IdP must remain allowed.
	cbRec := f.mainReq("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", "", txCookie, map[string]string{
		"Sec-Fetch-Site": "same-site",
		"Sec-Fetch-Mode": "navigate",
		"Sec-Fetch-Dest": "document",
	})
	if cbRec.Code != 303 {
		t.Fatalf("expected 303 for same-site /auth/callback, got %d %s", cbRec.Code, cbRec.Body.String())
	}
}

func TestValidPreviewPathFixedPointConvergence(t *testing.T) {
	for _, valid := range []string{
		"/",
		"/dashboard",
		"/app?a=1&b=hello%20world",
		"/items/42?tab=info",
	} {
		if !validPreviewPath(valid) {
			t.Fatalf("expected valid preview path %q", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"relative",
		"//evil.com",
		`/\evil.com`,
		"/%2fevil.com",
		"/%2f/evil.com",
		"/%2Fevil.com",
		"/app?a=%zz&b=%5c%0d%0a",
		"/%25255cevil.com",
		"/%25250d%25250a",
		"/%25252525252fa",
	} {
		if validPreviewPath(invalid) {
			t.Fatalf("expected invalid preview path %q to be rejected", invalid)
		}
	}
}

func TestPreviewPoolLRUEvictionAllowsNineSequentialPorts(t *testing.T) {
	f := setupPreview(t, "preview.hybridbox.singularity-x.ai")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(upstream.Close)
	f.mu.Lock()
	f.upstreamAddr = strings.TrimPrefix(upstream.URL, "http://")
	f.mu.Unlock()

	sess, csrf := f.login("alice")
	postHeaders := map[string]string{
		"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf, "Sec-Fetch-Site": "same-origin",
	}
	baseNow := time.Now()
	tick := 0
	f.s.now = func() time.Time {
		tick++
		return baseNow.Add(time.Duration(tick) * time.Millisecond)
	}

	// Sequentially preview 9 distinct ports without active WS: LRU idle pool must be evicted, never 429.
	for p := 3001; p <= 3009; p++ {
		w := f.mainReq("POST", fmt.Sprintf("/api/sandboxes/sbx-one/ports/%d/preview-ticket", p), `{"path":"/"}`, sess, postHeaders)
		if w.Code != 200 {
			t.Fatalf("port %d ticket failed: %d %s", p, w.Code, w.Body.String())
		}
		var tr struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &tr)
		authRec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(authRec, httptest.NewRequest("GET", tr.URL, nil))
		pc := findCookie(authRec, previewCookieHTTPS)
		if pc == nil {
			t.Fatalf("port %d missing preview cookie", p)
		}
		host := fmt.Sprintf("%d-sbx-one.preview.hybridbox.singularity-x.ai", p)
		req := httptest.NewRequest("GET", "https://"+host+"/", nil)
		req.AddCookie(pc)
		rec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("port %d preview failed (expected 200 with LRU eviction): %d %s", p, rec.Code, rec.Body.String())
		}
	}
	if f.closeCount.Load() < 1 {
		t.Fatalf("expected evicted LRU idle pool to be closed, closeCount=%d", f.closeCount.Load())
	}

	// When all 8 pools have active WS connections, a 9th port must return 429.
	f.s.mu.Lock()
	parent := f.s.sessions[sess.Value]
	parent.previewWS = make(map[string]*trackedPreviewWS)
	idx := 0
	for k := range parent.previewPools {
		idx++
		parent.previewWS[fmt.Sprintf("ws-%d", idx)] = &trackedPreviewWS{key: k}
	}
	f.s.mu.Unlock()

	w := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3010/preview-ticket", `{"path":"/"}`, sess, postHeaders)
	var tr struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &tr)
	authRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(authRec, httptest.NewRequest("GET", tr.URL, nil))
	pc := findCookie(authRec, previewCookieHTTPS)
	req := httptest.NewRequest("GET", "https://3010-sbx-one.preview.hybridbox.singularity-x.ai/", nil)
	req.AddCookie(pc)
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 429 {
		t.Fatalf("expected 429 when all 8 pools have active WS, got %d", rec.Code)
	}
}

func TestPreviewBoundaryHardening(t *testing.T) {
	// 1. PublicOrigin overlap check must ignore port & case.
	f := setupPreview(t, "preview.hybridbox.singularity-x.ai")
	ca := f.s.cfg.ControlCAFile
	for _, badPreview := range []string{"example.com", "app.example.com", "sub.app.example.com"} {
		cfg := Config{
			PublicOrigin:      "https://App.Example.com:8443",
			PreviewBaseDomain: badPreview,
			Issuer:            f.issuer.URL,
			ClientID:          "client",
			ClientSecret:      "secret",
			Upstream:          f.s.cfg.Upstream,
			BridgeKey:         f.s.cfg.BridgeKey,
			ControlURL:        f.s.cfg.ControlURL,
			ControlCAFile:     ca,
		}
		if _, err := newServer(context.Background(), cfg, f.issuer.Client()); err == nil {
			t.Fatalf("expected overlap rejection for PublicOrigin=%q PreviewBaseDomain=%q", cfg.PublicOrigin, badPreview)
		}
	}

	// 2. stripGatewayCookies must be case-insensitive and strip sbx_console too.
	hdr := http.Header{
		"Cookie": []string{"__HOST-HBX-PREVIEW=secret1; Hbx-Preview=secret2; __host-sbx-session=secret3; SBX_CONSOLE=secret4; app_sid=keep"},
	}
	if got := stripGatewayCookies(hdr); got != "app_sid=keep" {
		t.Fatalf("stripGatewayCookies leaked gateway cookie: %q", got)
	}

	// 3. servePreviewWS non-101 response must strip hop-by-hop + Content-Length, add Vary: Cookie, and rewrite localhost Location.
	non101Upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "keep-alive, X-Custom-Hop")
		w.Header().Set("X-Custom-Hop", "drop-me")
		w.Header().Set("Location", "http://localhost:3000/login?next=/hmr")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(w, "redirecting")
	}))
	t.Cleanup(non101Upstream.Close)
	f.mu.Lock()
	f.upstreamAddr = strings.TrimPrefix(non101Upstream.URL, "http://")
	f.mu.Unlock()

	sess, csrf := f.login("alice")
	postHeaders := map[string]string{
		"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": csrf, "Sec-Fetch-Site": "same-origin",
	}
	tw := f.mainReq("POST", "/api/sandboxes/sbx-one/ports/3000/preview-ticket", `{"path":"/"}`, sess, postHeaders)
	var tr struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(tw.Body.Bytes(), &tr)
	authRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(authRec, httptest.NewRequest("GET", tr.URL, nil))
	pc := findCookie(authRec, previewCookieHTTPS)

	previewHost := "3000-sbx-one.preview.hybridbox.singularity-x.ai"
	wsReq := httptest.NewRequest("GET", "https://"+previewHost+"/hmr", nil)
	wsReq.AddCookie(pc)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Origin", "https://"+previewHost)
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsRec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(wsRec, wsReq)

	if wsRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from non-101 WS upstream, got %d", wsRec.Code)
	}
	if wsRec.Header().Get("Location") != "https://"+previewHost+"/login?next=/hmr" {
		t.Fatalf("expected rewritten Location, got %q", wsRec.Header().Get("Location"))
	}
	if !strings.Contains(wsRec.Header().Get("Vary"), "Cookie") {
		t.Fatalf("expected Vary: Cookie on non-101 WS response, got %q", wsRec.Header().Get("Vary"))
	}
	for _, forbidden := range []string{"Connection", "Keep-Alive", "X-Custom-Hop", "Content-Length", "Transfer-Encoding"} {
		if wsRec.Header().Get(forbidden) != "" {
			t.Fatalf("expected hop-by-hop/length header %q stripped, got %q", forbidden, wsRec.Header().Get(forbidden))
		}
	}
}

func TestSSHAccessDoesNotOpenPreviewPort(t *testing.T) {
	if !isBlockedPreviewPort(22) {
		t.Fatal("management SSH must remain inaccessible through Web Preview")
	}
}
