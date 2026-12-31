// Package websso provides the HTTPS-origin-bound browser OIDC gateway.
package websso

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/oidcnet"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
)

const transactionCookie = "__Host-sbx-transaction"
const sessionCookie = "__Host-sbx-session"
const maxTransactions = 256
const maxSessions = 256
const maxSessionsPerSubject = 16

type Config struct {
	PublicDERPHost          string `json:"public_derp_host,omitempty"`
	AuthProviderName        string `json:"auth_provider_name,omitempty"`
	OnboardingBootstrapFile string `json:"onboarding_bootstrap_file,omitempty"`
	OnboardingReleaseDir    string `json:"onboarding_release_dir,omitempty"`
	IssuerConnectAddress    string `json:"issuer_connect_address"`
	Listen                  string `json:"listen"`
	PublicOrigin            string `json:"public_origin"`
	PublicSiteURL           string `json:"public_site_url,omitempty"` // HTTPS site root for app.*
	Issuer                  string `json:"issuer"`
	ClientID                string `json:"client_id"`
	ClientSecret            string `json:"client_secret"`
	Upstream                string `json:"upstream"`
	BridgeKey               string `json:"bridge_key"`
	ControlURL              string `json:"control_url"`
	ControlCAFile           string `json:"control_ca_file"`
	SessionTTLSeconds       int    `json:"session_ttl_seconds"`
	SessionIdleTTLSeconds   int    `json:"session_idle_ttl_seconds,omitempty"`
	SessionStorePath        string `json:"session_store_path,omitempty"`
	SessionStoreKeyFile     string `json:"session_store_key_file,omitempty"`
	DisableOfflineAccess    bool   `json:"disable_offline_access,omitempty"`

	// AllowedAvatarOrigins adds HTTPS origins to the console's same-origin avatar policy.
	AllowedAvatarOrigins []string `json:"allowed_avatar_origins,omitempty"`

	// PreviewBaseDomain enables isolated web preview origins at
	// <port>-<sandbox-id>.<preview_base_domain> (e.g. preview.hybridbox.singularity-x.ai).
	PreviewBaseDomain string `json:"preview_base_domain,omitempty"`
}

type Identity struct {
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Email             string `json:"email,omitempty"`
	Picture           string `json:"picture,omitempty"`

	Subject string `json:"subject"`
	Role    string `json:"role"`
	Project string `json:"project"`
	OrgID   string `json:"org_id"`
}
type transaction struct {
	invite                         *inviteLogin
	binding, verifier, nonce, next string
	expires                        time.Time
}
type session struct {
	active   sync.RWMutex
	id, csrf string
	refresh  singleflight.Group
	// Credentials, deadlines and workspace bindings are protected by Server.mu.
	token, refreshToken, pendingID, bridgeID                    string
	created, lastActive, absoluteExpires, idExpires, retryAfter time.Time
	identity                                                    Identity
	workspaces                                                  []protocol.Workspace
	canCreateTeam                                               bool
	profile                                                     displayProfile
	expires                                                     time.Time
	// One cancellation scope for all proxied requests on this binding.
	bridgeCtx    context.Context
	bridgeCancel context.CancelFunc
	// Protected by Server.mu. Cancelling a stream never waits for active HTTP requests.
	terminals map[string]context.CancelFunc
	// Protected by Server.mu. File reads are serialized per browser session;
	// cached peers never replace the live authorization of individual requests.
	files      map[string]*filePeer
	fileBusy   bool
	fileCancel context.CancelFunc
	// Protected by Server.mu. Isolated preview bindings, PortForwardSession pools,
	// and active preview WebSockets revoked atomically on logout or workspace switch.
	previewSessions map[string]*previewSession
	previewPools    map[previewPoolKey]*previewPool
	previewWS       map[string]*trackedPreviewWS
}
type Server struct {
	onboarding                              *onboardingFiles
	newNodeProbe                            func() nodeProbeClient
	nodeProbes                              int
	cfg                                     Config
	origin, upstream                        *url.URL
	oauth                                   oauth2.Config
	refreshOAuth                            oauth2.Config
	store                                   *sessionStore
	closing                                 bool
	refreshes, retiring                     sync.WaitGroup
	verifier                                *oidc.IDTokenVerifier
	oidcClient, controlClient, bridgeClient *http.Client
	proxy                                   *httputil.ReverseProxy
	mu                                      sync.Mutex
	transactions                            map[string]transaction
	sessions                                map[string]*session
	previewTickets                          map[string]previewTicket
	previewSessions                         map[string]*previewSession
	now                                     func() time.Time
	stop                                    chan struct{}
	done                                    chan struct{}
	closeOnce                               sync.Once
	dialTerminal                            terminalDialer
	terminalPolicy                          terminalPolicy
	callbackLog                             *log.Logger
	dialFiles                               fileDialer
	dialPreview                             previewDialer
}

func ReadConfig(path string) (Config, error) {
	var c Config
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return c, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return c, errors.New("config must be a private regular file (0600)")
	}
	dec := json.NewDecoder(io.LimitReader(f, 65537))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&c); e != nil {
		return c, errors.New("invalid gateway config")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return c, errors.New("invalid gateway config trailing content")
	}
	return c, nil
}
func originURL(raw, scheme string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != scheme || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid origin")
	}
	return u, nil
}
func loopback(host string) bool                           { ip := net.ParseIP(host); return ip != nil && ip.IsLoopback() }
func noRedirect(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

func New(ctx context.Context, c Config) (*Server, error) {
	return newServer(ctx, c, nil)
}

func newServer(ctx context.Context, c Config, oidcClient *http.Client) (*Server, error) {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:4182"
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil || !loopback(host) {
		return nil, errors.New("gateway listener must use loopback IP")
	}
	origin, e := originURL(c.PublicOrigin, "https")
	if e != nil {
		return nil, fmt.Errorf("public origin: %w", e)
	}
	if c.PublicSiteURL == "" {
		c.PublicSiteURL = "https://hybridbox.singularity-x.ai/"
	}
	if strings.HasPrefix(strings.ToLower(origin.Hostname()), "app.") {
		site, err := originURL(strings.TrimSuffix(c.PublicSiteURL, "/"), "https")
		if err != nil || site.Hostname() == "" || site.ForceQuery || strings.Contains(c.PublicSiteURL, "#") || strings.EqualFold(site.Hostname(), origin.Hostname()) {
			return nil, errors.New("public_site_url must be a separate HTTPS site root")
		}
		c.PublicSiteURL = site.String() + "/"
	}
	if e := validatePreviewBaseDomain(c.PreviewBaseDomain); e != nil {
		return nil, fmt.Errorf("preview base domain: %w", e)
	}
	if c.PreviewBaseDomain != "" {
		originHost := strings.ToLower(origin.Hostname())
		previewHostOnly := c.PreviewBaseDomain
		if h, _, err := net.SplitHostPort(previewHostOnly); err == nil {
			previewHostOnly = h
		}
		if previewHostOnly == originHost ||
			strings.HasSuffix(originHost, "."+previewHostOnly) ||
			strings.HasSuffix(previewHostOnly, "."+originHost) {
			return nil, errors.New("preview_base_domain must not overlap public_origin")
		}
	}
	// Only validated configuration may supply additional CSP source expressions.
	var avatars []string
	for _, raw := range c.AllowedAvatarOrigins {
		u, err := originURL(raw, "https")
		src := avatarOrigin(u)
		if err != nil || src == "" || raw != "https://"+u.Host {
			return nil, errors.New("invalid HTTPS avatar origin")
		}
		if src != avatarOrigin(origin) && !slices.Contains(avatars, src) {
			avatars = append(avatars, src)
		}
	}
	c.AllowedAvatarOrigins = avatars
	upstream, e := originURL(c.Upstream, "http")
	if e != nil || !loopback(upstream.Hostname()) {
		return nil, errors.New("bridge must use an HTTP loopback IP origin")
	}
	issuer, e := url.Parse(c.Issuer)
	if e != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, errors.New("issuer must use HTTPS")
	}
	control, e := originURL(c.ControlURL, "https")
	if e != nil {
		return nil, fmt.Errorf("control origin: %w", e)
	}
	_ = control
	if c.ClientID == "" || c.ClientSecret == "" || len(c.BridgeKey) < 32 || c.ControlCAFile == "" {
		return nil, errors.New("client identity, secret, bridge key and pinned control CA required")
	}
	if c.SessionTTLSeconds == 0 {
		c.SessionTTLSeconds = 3600
	}
	if c.SessionTTLSeconds < 60 || c.SessionTTLSeconds > 30*86400 {
		return nil, errors.New("session TTL must be 60..2592000 seconds")
	}
	if idle := c.SessionIdleTTLSeconds; idle != 0 && (idle < 60 || idle > c.SessionTTLSeconds) {
		return nil, errors.New("session idle TTL must be 60 seconds through the session TTL")
	}
	pem, e := os.ReadFile(c.ControlCAFile)
	if e != nil {
		return nil, errors.New("cannot read control CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid control CA")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	transport.Proxy = nil
	s := &Server{cfg: c, origin: origin, upstream: upstream, now: time.Now, transactions: map[string]transaction{}, sessions: map[string]*session{}, previewTickets: map[string]previewTicket{}, previewSessions: map[string]*previewSession{}, stop: make(chan struct{}), done: make(chan struct{}), oidcClient: &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect}, controlClient: &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: noRedirect}, bridgeClient: &http.Client{Timeout: 2 * time.Second, CheckRedirect: noRedirect}}
	if s.onboarding, e = loadOnboarding(c); e != nil {
		return nil, e
	}
	s.dialTerminal = s.openTerminal
	s.terminalPolicy = defaultTerminalPolicy()
	s.callbackLog = log.Default()
	s.dialFiles = s.openFiles
	s.dialPreview = s.openPreviewTransport
	if c.IssuerConnectAddress != "" {
		s.oidcClient, e = oidcnet.NewClient(c.Issuer, c.IssuerConnectAddress)
		if e != nil {
			return nil, e
		}
	}
	if oidcClient != nil {
		s.oidcClient = oidcClient
	}
	provider, e := oidc.NewProvider(oidc.ClientContext(ctx, s.oidcClient), c.Issuer)
	if e != nil {
		return nil, errors.New("OIDC discovery failed")
	}
	for _, endpoint := range []string{provider.Endpoint().AuthURL, provider.Endpoint().TokenURL} {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, errors.New("OIDC endpoints must use HTTPS")
		}
	}
	s.verifier = provider.Verifier(&oidc.Config{ClientID: c.ClientID, Now: func() time.Time { return s.now() }})
	s.oauth = oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: provider.Endpoint(), RedirectURL: c.PublicOrigin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
	if !c.DisableOfflineAccess {
		s.oauth.Scopes = append(s.oauth.Scopes, "offline_access")
	}
	// Never auto-probe a second authentication method with a one-use grant,
	// including the first request after a restart (empty OAuth style cache).
	var metadata struct {
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if e = provider.Claims(&metadata); e != nil {
		return nil, errors.New("invalid OIDC metadata")
	}
	s.refreshOAuth = oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: provider.Endpoint()}
	s.refreshOAuth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if slices.Contains(metadata.Methods, "client_secret_post") && !slices.Contains(metadata.Methods, "client_secret_basic") {
		s.refreshOAuth.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	if e = s.loadSessions(); e != nil {
		return nil, e
	}
	s.proxy = &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(s.upstream)
		p.Out.Host = s.upstream.Host
		// Do not forward caller headers across the authentication boundary.
		p.Out.Header = make(http.Header)
		for _, k := range []string{"Content-Type", "Accept", "Range", "If-None-Match", "If-Modified-Since"} {
			if v := p.In.Header.Get(k); v != "" {
				p.Out.Header.Set(k, v)
			}
		}
		p.Out.Header.Set("Origin", s.cfg.PublicOrigin)
		p.Out.Header.Set("X-Sbx-Bridge-Key", s.cfg.BridgeKey)
		if binding, ok := p.In.Context().Value(sessionContextKey{}).(bridgeBinding); ok {
			v := binding.session
			p.Out.Header.Set("Authorization", "Bearer "+binding.token)
			p.Out.Header.Set("X-HBX-Project", binding.project)
			p.Out.Header.Set("X-Sbx-Session", binding.bridgeID)
			p.Out.Header.Set("X-CSRF-Token", v.csrf)
			p.Out.Header.Set("X-Sbx-CSRF", v.csrf)
		}
	}, ModifyResponse: func(r *http.Response) error {
		if r.StatusCode == http.StatusUnauthorized && r.Request != nil {
			binding, ok := r.Request.Context().Value(sessionContextKey{}).(bridgeBinding)
			if ok && s.staleBearer(binding.session, binding.token) {
				// An expired bridge generation cannot invalidate the browser.
				return errRefreshUnavailable
			}
		}
		// Safari does not consistently expand HTTPS 'self' to its WSS origin.
		if policy := r.Header.Get("Content-Security-Policy"); policy != "" {
			policy = strings.Replace(policy, "connect-src 'self';", "connect-src 'self' wss://"+s.origin.Host+";", 1)
			if len(avatars) > 0 && r.Request != nil && consolePage(r.Request.URL.Path) {
				policy = strings.Replace(policy, "img-src 'self' data:;", "img-src 'self' data: "+strings.Join(avatars, " ")+";", 1)
			}
			if s.cfg.PreviewBaseDomain != "" && r.Request != nil && consolePage(r.Request.URL.Path) {
				policy = strings.TrimRight(strings.TrimSpace(policy), ";") + "; frame-src " + s.previewOriginWildcard() + ";"
			}
			r.Header.Set("Content-Security-Policy", policy)
		}
		r.Header.Del("X-Robots-Tag") // The gateway sets the page policy before authentication.
		r.Header.Del("Set-Cookie")
		r.Header.Del("Access-Control-Allow-Origin")
		r.Header.Del("Access-Control-Allow-Credentials")
		if r.StatusCode >= 300 && r.StatusCode < 400 {
			return errors.New("unexpected bridge redirect")
		}
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
		if errors.Is(e, errRefreshUnavailable) {
			fail(w, 503, "identity verification unavailable")
			return
		}
		fail(w, 502, "bridge unavailable")
	}, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: 90 * time.Second}}
	go s.janitor()
	return s, nil
}

type sessionContextKey struct{}
type bridgeBinding struct {
	session                  *session
	project, token, bridgeID string
}

func (s *Server) ListenAddress() string { return s.cfg.Listen }
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.stop)
		s.mu.Lock()
		s.closing = true
		s.mu.Unlock()
		// Finish any single-use grant before detaching the persisted sessions.
		s.refreshes.Wait()
		s.mu.Lock()
		// Checkpoint LRU timestamps without rewriting the snapshot on every poll.
		_ = s.saveSessions()
		old := s.sessions
		for _, v := range old {
			v.cancelBridge()
		}
		s.sessions = map[string]*session{}
		s.previewTickets = map[string]previewTicket{}
		s.previewSessions = map[string]*previewSession{}
		s.mu.Unlock()
		for _, v := range old {
			s.cancelTerminals(v)
			s.cancelFiles(v)
			s.cancelPreviews(v)
		}
		// Cancel every stream before waiting for the janitor or a slow, unrelated
		// proxied HTTP request to release its active lock.
		<-s.done
		for _, v := range old {
			v.active.Lock()
			s.closeBackend(v.bridgeID)
			v.active.Unlock()
		}
		s.retiring.Wait()
		if s.store != nil {
			s.store.close()
		}
	})
}
func random() string {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("secure randomness unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func equal(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]any{"error": map[string]string{"code": http.StatusText(status), "message": message}})
}
func cookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func publicPage(path string) bool {
	return path == "/" || path == "/index.html" || loginPage(path)
}

func loginPage(path string) bool { return path == "/login" || path == "/login/" }
func consolePage(path string) bool {
	return path == "/console" || path == "/console/" || path == "/console/index.html"
}

// Only the console documents are return destinations. Keep the original query
// (including its escaping) so instance and tab deep links survive OIDC intact.
func safeNext(raw string) string {
	const fallback = "/console/"
	if len(raw) == 0 || len(raw) > 2048 || strings.HasPrefix(raw, "//") || strings.Contains(raw, "#") {
		return fallback
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || !consolePage(u.Path) || u.EscapedPath() != u.Path {
		return fallback
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return fallback
	}
	decoded := raw
	for i := 0; i < 5; i++ {
		if strings.Contains(decoded, "\\") || strings.IndexFunc(decoded, unicode.IsControl) >= 0 {
			return fallback
		}
		next, err := url.PathUnescape(decoded)
		if err != nil || next == decoded {
			return raw
		}
		decoded = next
	}
	return fallback
}

func requestedNext(r *http.Request) string {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["next"]) != 1 {
		return "/console/"
	}
	return safeNext(q.Get("next"))
}

func redirectLogin(w http.ResponseWriter, r *http.Request, next, reason string) {
	query := url.Values{"next": {safeNext(next)}}
	switch reason {
	case "expired", "failed", "denied", "unavailable":
		query.Set("error", reason)
	}
	http.Redirect(w, r, "/login?"+query.Encode(), http.StatusSeeOther)
}

// landingAssets names the files of sites/landing/dist that anyone may load, one
// exact path each. scripts/console.py keeps the same list. Tests on both sides
// compare it with the directory. The installers stay out on purpose.
var landingAssets = map[string]bool{
	"/app.js":                           true,
	"/architecture.js":                  true,
	"/arrow.svg":                        true,
	"/brand.css":                        true,
	"/explain.js":                       true,
	"/favicon.svg":                      true,
	"/fonts-license.txt":                true,
	"/gl.js":                            true,
	"/language.js":                      true,
	"/mark.svg":                         true,
	"/mono.woff2":                       true,
	"/network.js":                       true,
	"/pool.js":                          true,
	"/sandbox.js":                       true,
	"/sc-400.woff2":                     true,
	"/sc-700.woff2":                     true,
	"/scene.js":                         true,
	"/shaders.js":                       true,
	"/shapes.js":                        true,
	"/snapshots.js":                     true,
	"/still-architecture-closed.webp":   true,
	"/still-architecture-open.webp":     true,
	"/still-network-off.webp":           true,
	"/still-network-on.webp":            true,
	"/still-pool-taken.webp":            true,
	"/still-pool-waiting.webp":          true,
	"/still-sandbox-linux-copied.webp":  true,
	"/still-sandbox-linux-created.webp": true,
	"/still-sandbox-linux-deleted.webp": true,
	"/still-sandbox-linux-none.webp":    true,
	"/still-sandbox-linux-project.webp": true,
	"/still-sandbox-linux-stopped.webp": true,
	"/still-sandbox-mac-copied.webp":    true,
	"/still-sandbox-mac-created.webp":   true,
	"/still-sandbox-mac-deleted.webp":   true,
	"/still-sandbox-mac-none.webp":      true,
	"/still-sandbox-mac-project.webp":   true,
	"/still-sandbox-mac-stopped.webp":   true,
	"/still-snapshots-tall-0.webp":      true,
	"/still-snapshots-tall-1.webp":      true,
	"/still-snapshots-tall-2.webp":      true,
	"/still-snapshots-tall-3.webp":      true,
	"/still-snapshots-tall-4.webp":      true,
	"/still-snapshots-wide-0.webp":      true,
	"/still-snapshots-wide-1.webp":      true,
	"/still-snapshots-wide-2.webp":      true,
	"/still-snapshots-wide-3.webp":      true,
	"/still-snapshots-wide-4.webp":      true,
	"/styles.css":                       true,
	"/teams.js":                         true,
	"/text.woff2":                       true,
	"/use.js":                           true,
	"/wide.woff2":                       true,
	"/words.js":                         true,
}

func publicAsset(path string) bool {
	if publicPage(path) || landingAssets[path] {
		return true
	}
	switch path {
	case "/login/styles.css", "/login/app.js",
		"/console/app.js", "/console/styles.css", "/console/prefs.js", "/console/theme.css",
		"/console/i18n.js", "/console/work.js", "/console/favicon.svg", "/console/vendor/xterm/xterm.js",
		"/console/vendor/xterm/xterm.css", "/console/vendor/xterm/addon-fit.js":
		return true
	}
	return false
}
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if r.Host != s.origin.Host {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if port, sandboxID, ok := parsePreviewHost(r.Host, s.cfg.PreviewBaseDomain); ok {
			s.servePreview(w, r, port, sandboxID)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		fail(w, 403, "host mismatch")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	if loginPage(r.URL.Path) || consolePage(r.URL.Path) {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	}
	if o := r.Header.Get("Origin"); o != "" && o != s.cfg.PublicOrigin {
		fail(w, 403, "origin mismatch")
		return
	}
	// Preview subdomains are same-site to the main console origin; reject any
	// non-same-origin browser fetch to /api/* or /auth/logout.
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/auth/logout" {
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
			fail(w, 403, "cross-origin API request denied")
			return
		}
	}
	// Company portals may link to the console. Only top-level document GETs
	// enter anonymously across sites; API calls and embedded resources remain blocked.
	// Preview subdomains are same-site to the main console origin, so block
	// same-site subresource requests (e.g. no-cors /auth/login or /console/) too.
	publicNavigation := r.Method == http.MethodGet &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" &&
		(publicPage(r.URL.Path) || consolePage(r.URL.Path) || r.URL.Path == "/auth/login")
	if sfs := r.Header.Get("Sec-Fetch-Site"); (sfs == "cross-site" || sfs == "same-site") && r.URL.Path != "/auth/callback" && !publicNavigation {
		fail(w, 403, "cross-site request denied")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if s.publicOnboarding(w, r) {
		return
	}
	switch r.URL.Path {
	case "/auth/config", "/api/auth/config":
		if r.Method == "GET" {
			cfg := map[string]string{"mode": "sso", "login_url": "/auth/login"}
			if s.cfg.AuthProviderName != "" {
				cfg["provider_name"] = s.cfg.AuthProviderName
			}
			respond(w, 200, cfg)
			return
		}
	case "/auth/login":
		if r.Method == "GET" {
			s.login(w, r)
			return
		}
	case "/auth/invite":
		if r.Method == http.MethodPost {
			s.confirmInvite(w, r)
			return
		}
	case "/auth/callback":
		if r.Method == "GET" {
			s.callback(w, r)
			return
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api/sandboxes/") && strings.HasSuffix(r.URL.Path, "/terminal-stream") {
		s.terminalStream(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/auth/logout" {
		v := s.getSession(r)
		if v == nil {
			if r.Method == http.MethodPost && r.URL.Path == "/auth/logout" && r.Header.Get("Origin") == s.cfg.PublicOrigin {
				cookie(w, sessionCookie, "", -1)
			}
			fail(w, 401, "SSO login required")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if r.Header.Get("Origin") != s.cfg.PublicOrigin || !equal(r.Header.Get("X-CSRF-Token"), v.csrf) {
				fail(w, 403, "CSRF validation failed")
				return
			}
		}
		if r.URL.Path == "/auth/logout" {
			if r.Method != "POST" {
				fail(w, 405, "POST required")
				return
			}
			err := s.remove(v.id)
			cookie(w, sessionCookie, "", -1)
			if err != nil {
				fail(w, 503, "session storage unavailable")
				return
			}
			respond(w, 200, map[string]bool{"ok": true})
			return
		}
		identityStarted := time.Now()
		view, fallback, err := s.refreshSession(r.Context(), v)
		identityTime := time.Since(identityStarted)
		if err != nil {
			s.sessionError(w, v, err)
			return
		}
		s.slideSession(w, v)
		identity := view.Identity
		if !checkProjectHeader(w, r, identity.Project) {
			return
		}
		if r.URL.Path == "/api/session" {
			if r.Method != "GET" {
				fail(w, 405, "GET required")
				return
			}
			respond(w, 200, s.sessionPayload(v, view))
			return
		}
		if fallback && r.URL.Path != "/api/session/project" {
			fail(w, 403, "project no longer available, refresh session")
			return
		}
		if s.workspaceAPI(w, r, v, identity) {
			return
		}
		v.active.RLock()
		defer v.active.RUnlock()
		s.mu.Lock()
		current := s.sessions[v.id] == v && v.identity == identity
		// The control lookup may have consumed the remaining safety margin.
		nearExpiry := v.refreshToken != "" && v.idExpires.Sub(s.now()) <= idTokenMargin
		bridgeCtx := v.bridgeCtx
		binding := bridgeBinding{v, identity.Project, v.token, v.bridgeID}
		s.mu.Unlock()
		if !current {
			fail(w, 403, "session binding changed")
			return
		}
		if nearExpiry {
			fail(w, 503, "identity verification unavailable")
			return
		}
		if s.privateOnboarding(w, r, v, identity) {
			return
		}
		if s.sharing(w, r, v, identity.Project) {
			return
		}
		if s.previewTicketRoute(w, r, v, identity) {
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/sandboxes/") && strings.HasSuffix(r.URL.Path, "/files") {
			s.files(w, r, v, identity, identityTime)
			return
		}
		if r.URL.Path == "/api/volumes" || strings.HasPrefix(r.URL.Path, "/api/volumes/") || r.URL.Path == "/api/operations/reconcile" {
			if r.ContentLength > 64<<10 {
				fail(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			var raw []byte
			if r.Body != nil {
				var err error
				raw, err = io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
				if err != nil {
					fail(w, http.StatusBadRequest, "invalid request body")
					return
				}
			}
			if len(raw) > 64<<10 {
				fail(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if len(raw) > 0 || r.ContentLength > 0 {
					fail(w, http.StatusBadRequest, "unexpected request body")
					return
				}
				r.Body = http.NoBody
				r.ContentLength = 0
				r.TransferEncoding = nil
			} else {
				r.Body = io.NopCloser(bytes.NewReader(raw))
				r.ContentLength = int64(len(raw))
				r.TransferEncoding = nil
				r.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(raw)), nil
				}
			}
		}
		// Stop on either a workspace change or a browser disconnect.
		ctx, cancel := context.WithCancel(bridgeCtx)
		defer cancel()
		stop := context.AfterFunc(r.Context(), cancel)
		defer stop()
		s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(ctx, sessionContextKey{}, binding)))
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		fail(w, 405, "method not allowed")
		return
	}
	// Keep single-origin installations serving the landing page locally.
	if strings.HasPrefix(strings.ToLower(s.origin.Hostname()), "app.") {
		switch r.URL.Path {
		case "/", "/index.html":
			http.Redirect(w, r, s.cfg.PublicSiteURL, http.StatusMovedPermanently)
			return
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, "User-agent: *\nDisallow: /\n")
			}
			return
		}
	}
	if consolePage(r.URL.Path) || loginPage(r.URL.Path) {
		next := requestedNext(r)
		if consolePage(r.URL.Path) {
			next = safeNext(r.URL.RequestURI())
		}
		valid, reason := s.pageSession(w, r)
		if consolePage(r.URL.Path) && !valid {
			redirectLogin(w, r, next, reason)
			return
		}
		if loginPage(r.URL.Path) && valid {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		if loginPage(r.URL.Path) && reason != "" && r.URL.Query().Get("error") != reason {
			redirectLogin(w, r, next, reason)
			return
		}
		s.proxy.ServeHTTP(w, r)
		return
	}
	if !publicAsset(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	s.proxy.ServeHTTP(w, r)
}

// HTML navigation gets the same live membership check as API access. A valid
// cookie alone must not let a revoked member enter the application shell.
func (s *Server) pageSession(w http.ResponseWriter, r *http.Request) (bool, string) {
	v := s.getSession(r)
	if v == nil {
		if _, err := r.Cookie(sessionCookie); err == nil {
			cookie(w, sessionCookie, "", -1)
			return false, "expired"
		}
		return false, ""
	}
	_, _, err := s.refreshSession(r.Context(), v)
	if err != nil {
		if !errors.Is(err, errDenied) {
			return false, "unavailable"
		}
		s.remove(v.id)
		cookie(w, sessionCookie, "", -1)
		return false, "denied"
	}
	s.slideSession(w, v)
	return true, ""
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	state, binding, verifier, nonce := random(), random(), oauth2.GenerateVerifier(), random()
	s.mu.Lock()
	for k, v := range s.transactions {
		if !s.now().Before(v.expires) {
			delete(s.transactions, k)
		}
	}
	if len(s.transactions) >= maxTransactions {
		s.mu.Unlock()
		redirectLogin(w, r, requestedNext(r), "unavailable")
		return
	}
	s.transactions[state] = transaction{binding: binding, verifier: verifier, nonce: nonce, next: requestedNext(r), expires: s.now().Add(5 * time.Minute)}
	s.mu.Unlock()
	cookie(w, transactionCookie, binding, 300)
	http.Redirect(w, r, s.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)), http.StatusFound)
}

// Keep optional display data out of the live authority comparisons used by
// terminals and file peers. A malformed optional claim has no effect on login.
type displayProfile struct{ name, username, email, picture string }

func (s *Server) verifiedProfile(id *oidc.IDToken) displayProfile {
	var claims map[string]any
	if id.Claims(&claims) != nil {
		return displayProfile{}
	}
	text := func(key string) string {
		value, _ := claims[key].(string)
		cleaned := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, value)
		runes := []rune(strings.TrimSpace(cleaned))
		return string(runes[:min(128, len(runes))])
	}
	picture, _ := claims["picture"].(string)
	return displayProfile{text("name"), text("preferred_username"), text("email"), s.profilePicture(picture)}
}

var avatarHostLabel = regexp.MustCompile("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

// Use the same canonical HTTPS origin for matching claims and emitting CSP.
func avatarOrigin(u *url.URL) string {
	if u == nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	host := u.Hostname()
	if host == "" || len(host) > 253 || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	if strings.HasPrefix(u.Host, "[") {
		if !strings.Contains(host, ":") || net.ParseIP(host) == nil {
			return ""
		}
		host = "[" + host + "]"
	} else {
		for label := range strings.SplitSeq(host, ".") {
			if !avatarHostLabel.MatchString(label) {
				return ""
			}
		}
	}
	origin := "https://" + strings.ToLower(host)
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		if n != 443 {
			origin += ":" + strconv.FormatUint(n, 10)
		}
	}
	return origin
}

func (s *Server) profilePicture(raw string) string {
	if !strings.HasPrefix(raw, "https://") || utf8.RuneCountInString(raw) > 512 || strings.Contains(raw, "\\") ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	src := avatarOrigin(u)
	if src == "" || (src != avatarOrigin(s.origin) && !slices.Contains(s.cfg.AllowedAvatarOrigins, src)) {
		return ""
	}
	return raw
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	binding, e := r.Cookie(transactionCookie)
	s.mu.Lock()
	tx, ok := s.transactions[state]
	if ok && tx.invite == nil && e == nil && equal(tx.binding, binding.Value) {
		delete(s.transactions, state)
	} else {
		ok = false
	}
	s.mu.Unlock()
	cookie(w, transactionCookie, "", -1)
	if !ok {
		s.logCallback("transaction", "missing_or_mismatched")
		redirectLogin(w, r, "", "expired")
		return
	}
	if !s.now().Before(tx.expires) {
		s.logCallback("transaction", "expired")
		redirectLogin(w, r, tx.next, "expired")
		return
	}
	if q.Get("error") == "access_denied" && len(q["state"]) == 1 {
		s.logCallback("authorization", "provider_denied")
		redirectLogin(w, r, tx.next, "denied")
		return
	}
	if q.Get("code") == "" || q.Get("error") != "" || len(q["state"]) != 1 || len(q["code"]) != 1 {
		s.logCallback("request", "invalid_parameters")
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	token, e := s.oauth.Exchange(oidc.ClientContext(r.Context(), s.oidcClient), q.Get("code"), oauth2.VerifierOption(tx.verifier))
	if e != nil {
		s.logCallback("exchange", callbackErrorClass(e, "invalid_response"))
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		s.logCallback("id_token", "missing")
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	if len(raw) > maxTokenBytes {
		s.logCallback("id_token", "oversized")
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	id, e := s.verifier.Verify(oidc.ClientContext(r.Context(), s.oidcClient), raw)
	if e != nil {
		s.logCallback("verify", callbackErrorClass(e, "invalid_token"))
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	if id.Subject == "" {
		s.logCallback("claims", "subject_missing")
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	if !equal(id.Nonce, tx.nonce) {
		s.logCallback("claims", "nonce_mismatch")
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	if !s.now().Before(id.Expiry) {
		s.logCallback("claims", "expired")
		redirectLogin(w, r, tx.next, "failed")
		return
	}
	// An unscoped identity lookup may provision a personal organization.
	// Complete an invitation first, only with the user's explicit consent.
	refresh := token.RefreshToken
	if s.cfg.DisableOfflineAccess || len(refresh) > maxTokenBytes {
		refresh = ""
	}
	if s.promptInvite(w, tx.next, raw, refresh, id) {
		return
	}
	s.finishLogin(w, r, tx.next, raw, refresh, id, "")
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, next, raw, refresh string, id *oidc.IDToken, project string) {
	identity, e := s.lookupIdentity(r.Context(), raw, project)
	if e != nil && !errors.Is(e, errDenied) {
		s.logCallback("identity", callbackErrorClass(e, "unavailable"))
		redirectLogin(w, r, next, "unavailable")
		return
	}
	if e != nil || identity.Subject != id.Subject {
		class := "subject_mismatch"
		if e != nil {
			class = "denied"
		}
		s.logCallback("identity", class)
		redirectLogin(w, r, next, "denied")
		return
	}
	now := s.now()
	absolute := now.Add(time.Duration(s.cfg.SessionTTLSeconds) * time.Second)
	if refresh == "" && id.Expiry.Before(absolute) {
		absolute = id.Expiry
	}
	v := &session{
		id: random(), csrf: random(), token: raw, refreshToken: refresh, idExpires: id.Expiry,
		identity: identity.Identity, workspaces: identity.Workspaces, canCreateTeam: identity.CanCreateTeam,
		profile: s.verifiedProfile(id), created: now, lastActive: now, absoluteExpires: absolute,
		expires: s.deadline(now, absolute),
	}
	v.bridgeID = v.id
	if refresh != "" || s.store != nil {
		v.bridgeID = random()
	}
	var previous string
	if old, err := r.Cookie(sessionCookie); err == nil {
		previous = old.Value
	}
	if failure := s.admitSession(v, previous); failure != "" {
		s.logCallback("session", failure)
		redirectLogin(w, r, next, "unavailable")
		return
	}
	s.sessionCookie(w, v.id, s.expiry(v))
	s.logCallback("complete", "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// Only fixed stage/class names enter the private service log. OAuth errors may
// embed authorization codes, credentials, response bodies or provider URLs.
// Never log the error itself or request/claim values at this boundary.
func (s *Server) logCallback(stage, class string) {
	s.callbackLog.Printf("sso_callback stage=%s class=%s", stage, class)
}

func callbackErrorClass(err error, fallback string) string {
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return "timeout"
	}
	var retrieval *oauth2.RetrieveError
	if errors.As(err, &retrieval) {
		if retrieval.Response != nil {
			if retrieval.Response.StatusCode >= 500 && retrieval.Response.StatusCode < 600 {
				return "provider_5xx"
			}
			if retrieval.Response.StatusCode >= 400 && retrieval.Response.StatusCode < 500 {
				// These RFC 6749 names are emitted as fixed literals, never the
				// provider's arbitrary error code or description.
				switch retrieval.ErrorCode {
				case "invalid_client":
					return "provider_4xx_invalid_client"
				case "invalid_grant":
					return "provider_4xx_invalid_grant"
				case "unauthorized_client":
					return "provider_4xx_unauthorized_client"
				}
				return "provider_4xx"
			}
		}
		return "provider_response"
	}
	if network != nil {
		return "network"
	}
	var expired *oidc.TokenExpiredError
	if errors.As(err, &expired) {
		return "expired"
	}
	return fallback
}

var errDenied = errors.New("identity denied")

// Stream callers only need the comparable authority fields.
func (s *Server) identity(ctx context.Context, token string, requested ...string) (Identity, error) {
	project := ""
	if len(requested) > 0 {
		project = requested[0]
	}
	view, err := s.lookupIdentity(ctx, token, project)
	return view.Identity, err
}

func (s *Server) lookupIdentity(ctx context.Context, token, project string) (sessionView, error) {
	var view sessionView
	req, err := http.NewRequestWithContext(ctx, "GET", s.cfg.ControlURL+"/v1/identity", nil)
	if err != nil {
		return view, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if project != "" {
		req.Header.Set("X-HBX-Project", project)
	}
	res, err := s.controlClient.Do(req)
	if err != nil {
		return view, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 401:
		return view, errControlUnauthorized
	case 403:
		return view, errProjectDenied
	case 200:
	default:
		return view, errors.New("identity unavailable")
	}
	var info protocol.IdentityInfo
	if err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&info); err != nil {
		return view, err
	}
	view.Identity = Identity{Subject: info.Subject, Role: info.Role, Project: info.Project, OrgID: info.OrgID}
	if info.Subject == "" || !protocol.ValidID(info.Project) || (info.OrgID != "" && !protocol.ValidID(info.OrgID)) || (info.Role != "owner" && info.Role != "operator" && info.Role != "viewer") {
		return view, errDenied
	}
	if len(info.Projects) > 0 {
		if _, err = ResolveTenant(TenantContext{Identity: Identity{Subject: info.Subject}}, info, info.Project); err != nil {
			return view, err
		}
	}
	if project != "" && project != info.Project {
		return view, errProjectDenied
	}
	view.Workspaces, view.CanCreateTeam = info.Workspaces, info.CanCreateTeam
	if view.Workspaces == nil {
		view.Workspaces = []protocol.Workspace{}
	}
	return view, nil
}
func (s *Server) getSession(r *http.Request) *session {
	c, e := r.Cookie(sessionCookie)
	if e != nil {
		return nil
	}
	s.mu.Lock()
	v := s.sessions[c.Value]
	expired := v != nil && !s.now().Before(v.expires)
	s.mu.Unlock()
	if expired {
		s.remove(v.id)
		return nil
	}
	return v
}
func (s *Server) remove(id string) error {
	var err error
	s.mu.Lock()
	v, ok := s.sessions[id]
	delete(s.sessions, id)
	if ok {
		v.cancelBridge()
		err = s.commitBinding()
	}
	s.mu.Unlock()
	if ok {
		s.retireSession(v)
	}
	return err
}

// The caller has detached v and cancelled its bridge under Server.mu.
func (s *Server) retireSession(v *session) {
	s.cancelTerminals(v)
	s.cancelFiles(v)
	s.cancelPreviews(v)
	v.active.Lock()
	defer v.active.Unlock()
	s.closeBackend(v.bridgeID)
}

func (s *Server) closeBackend(id string) {
	req, e := http.NewRequest("POST", s.cfg.Upstream+"/internal/session/close", nil)
	if e != nil {
		return
	}
	req.Header.Set("X-Sbx-Bridge-Key", s.cfg.BridgeKey)
	req.Header.Set("X-Sbx-Session", id)
	req.Header.Set("Origin", s.cfg.PublicOrigin)
	res, e := s.bridgeClient.Do(req)
	if e == nil {
		res.Body.Close()
	}
}
func (s *Server) janitor() {
	defer close(s.done)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			var expired []string
			s.mu.Lock()
			for k, v := range s.transactions {
				if !s.now().Before(v.expires) {
					delete(s.transactions, k)
				}
			}
			for k, v := range s.sessions {
				if !s.now().Before(v.expires) {
					expired = append(expired, k)
				}
			}
			s.mu.Unlock()
			for _, id := range expired {
				s.remove(id)
			}
			s.sweepPreviews()
		}
	}
}
