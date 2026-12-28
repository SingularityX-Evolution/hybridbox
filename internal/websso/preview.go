package websso

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const (
	previewCookieHTTPS = "__Host-hbx-preview"
	previewCookieLocal = "hbx-preview"

	previewTicketTTL            = 30 * time.Second
	previewCookieMaxAge         = 900
	maxPreviewTickets           = 512
	maxPreviewTicketsPerSession = 16
	maxPreviewSessionsPerParent = 32
	maxPreviewPoolsPerSession   = 8
	maxPreviewWSPerSession      = 8
	previewPoolIdleTimeout      = 10 * time.Minute
	previewRevalidateInterval   = 15 * time.Second
	previewWriteIdleTimeout     = 60 * time.Second
	previewDialTimeout          = 10 * time.Second
	previewCDPPort              = 9222
)

var (
	previewDomainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	previewDigitsOnly  = regexp.MustCompile(`^[0-9]+$`)
	previewTicketRe    = regexp.MustCompile(`^ptk_[0-9a-f]{64}$`)
)

// isBlockedPreviewPort rejects reserved guest ports (22, 53, 3128) and Chrome CDP (9222).
func isBlockedPreviewPort(port int) bool {
	return port < 1 || port > 65535 || protocol.IsReservedGuestPort(port) || port == previewCDPPort
}

// validatePreviewBaseDomain checks that preview_base_domain is either empty,
// "localhost" / "localhost:<port>", or a lowercase DNS domain without scheme,
// path, wildcard, port, whitespace, or control characters.
func validatePreviewBaseDomain(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > 200 || strings.ToLower(raw) != raw {
		return errors.New("preview_base_domain must be lowercase and <= 200 characters")
	}
	if strings.ContainsAny(raw, "/*?#@\\ \t\r\n") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return errors.New("preview_base_domain contains invalid characters")
	}
	if raw == "localhost" {
		return nil
	}
	if strings.HasPrefix(raw, "localhost:") {
		portStr := strings.TrimPrefix(raw, "localhost:")
		if _, ok := parseStrictPort(portStr); !ok {
			return errors.New("preview_base_domain localhost port is invalid")
		}
		return nil
	}
	if strings.Contains(raw, ":") {
		return errors.New("preview_base_domain port is only allowed on localhost")
	}
	if net.ParseIP(raw) != nil {
		return errors.New("preview_base_domain must be a DNS domain, not an IP")
	}
	labels := strings.Split(raw, ".")
	if len(labels) < 2 {
		return errors.New("preview_base_domain must be a valid DNS domain")
	}
	for _, label := range labels {
		if !previewDomainLabel.MatchString(label) {
			return errors.New("preview_base_domain contains invalid DNS label")
		}
	}
	if previewDigitsOnly.MatchString(labels[len(labels)-1]) {
		return errors.New("preview_base_domain TLD must not be all numeric")
	}
	return nil
}

func parseStrictPort(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 || raw[0] == '0' || !previewDigitsOnly.MatchString(raw) {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// parsePreviewHost strictly matches "<port>-<sandbox-id>.<preview_base_domain>".
func parsePreviewHost(host, baseDomain string) (int, string, bool) {
	if baseDomain == "" || host == "" {
		return 0, "", false
	}
	suffix := "." + baseDomain
	if !strings.HasSuffix(host, suffix) {
		return 0, "", false
	}
	label := strings.TrimSuffix(host, suffix)
	if label == "" || strings.Contains(label, ".") {
		return 0, "", false
	}
	portStr, sandboxID, ok := strings.Cut(label, "-")
	if !ok {
		return 0, "", false
	}
	port, ok := parseStrictPort(portStr)
	if !ok || isBlockedPreviewPort(port) || !protocol.ValidID(sandboxID) {
		return 0, "", false
	}
	return port, sandboxID, true
}

func (s *Server) previewUsesHTTPS() bool {
	return s.cfg.PreviewBaseDomain != "" && s.cfg.PreviewBaseDomain != "localhost" && !strings.HasPrefix(s.cfg.PreviewBaseDomain, "localhost:")
}

func (s *Server) previewScheme() string {
	if s.previewUsesHTTPS() {
		return "https"
	}
	return "http"
}

func (s *Server) previewCookieName() string {
	if s.previewUsesHTTPS() {
		return previewCookieHTTPS
	}
	return previewCookieLocal
}

func (s *Server) previewOriginWildcard() string {
	if s.cfg.PreviewBaseDomain == "" {
		return ""
	}
	return s.previewScheme() + "://*." + s.cfg.PreviewBaseDomain
}

func validPreviewPath(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return false
	}
	if strings.Contains(raw, "\\") || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || strings.HasPrefix(u.Path, "//") {
		return false
	}
	decoded := raw
	for i := 0; i < 5; i++ {
		if strings.HasPrefix(decoded, "//") || strings.HasPrefix(decoded, "/\\") ||
			strings.Contains(decoded, "\\") || strings.IndexFunc(decoded, unicode.IsControl) >= 0 {
			return false
		}
		next, err := url.PathUnescape(decoded)
		if err != nil {
			return false
		}
		if next == decoded {
			return true
		}
		decoded = next
	}
	return false
}

func randomPreviewTicket() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("secure randomness unavailable")
	}
	return "ptk_" + hex.EncodeToString(b[:])
}

type previewTicket struct {
	sessionID   string
	projectID   string
	userSubject string
	sandboxID   string
	generation  int64
	port        int
	targetHost  string
	path        string
	expires     time.Time
}

type previewSession struct {
	id          string
	parentID    string
	projectID   string
	userSubject string
	sandboxID   string
	generation  int64
	port        int
	host        string
	expires     time.Time

	verifyMu     sync.Mutex
	lastVerified time.Time
}

type previewPoolKey struct {
	sandboxID  string
	generation int64
	port       int
}

type previewTransport interface {
	Dial(ctx context.Context) (net.Conn, error)
	Close() error
}

type previewDialer func(ctx context.Context, current streamToken, identity Identity, sandboxID string, generation int64, port int, onClosed func()) (previewTransport, error)

type previewPool struct {
	key       previewPoolKey
	ready     chan struct{}
	err       error
	transport previewTransport
	httpTr    *http.Transport
	lastUsed  time.Time
	closeOnce sync.Once
}

func (p *previewPool) close() {
	p.closeOnce.Do(func() {
		if p.httpTr != nil {
			p.httpTr.CloseIdleConnections()
		}
		if p.transport != nil {
			_ = p.transport.Close()
		}
	})
}

type ownedPreviewTransport struct {
	session *transport.PortForwardSession
	client  *transport.Client
	cancel  context.CancelFunc
	done    chan struct{}
	once    sync.Once
}

func (t *ownedPreviewTransport) Dial(ctx context.Context) (net.Conn, error) {
	return t.session.Dial(ctx)
}

func (t *ownedPreviewTransport) Close() error {
	t.once.Do(func() {
		t.cancel()
		_ = t.session.Close()
		<-t.done
		drainClientTCP(t.client)
		_ = t.client.Close()
	})
	return nil
}

// previewTicketRoute handles POST /api/sandboxes/<id>/ports/<port>/preview-ticket on the main origin.
func (s *Server) previewTicketRoute(w http.ResponseWriter, r *http.Request, v *session, identity Identity) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/sandboxes/") || !strings.HasSuffix(r.URL.Path, "/preview-ticket") {
		return false
	}
	if r.Method != http.MethodPost {
		fail(w, 405, "POST required")
		return true
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path {
		fail(w, 400, "invalid preview ticket request")
		return true
	}
	if s.cfg.PreviewBaseDomain == "" {
		respond(w, 503, map[string]any{"error": map[string]string{"code": "preview_not_configured", "message": "preview gateway not configured"}})
		return true
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/sandboxes/")
	trimmed = strings.TrimSuffix(trimmed, "/preview-ticket")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 3 || parts[1] != "ports" || !protocol.ValidID(parts[0]) {
		fail(w, 400, "invalid sandbox or port path")
		return true
	}
	sandboxID := parts[0]
	port, ok := parseStrictPort(parts[2])
	if !ok {
		fail(w, 400, "invalid port")
		return true
	}
	if isBlockedPreviewPort(port) {
		respond(w, 403, map[string]any{"error": map[string]string{"code": "port_forbidden", "message": "port is reserved and cannot be previewed"}})
		return true
	}

	reqPath := "/"
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(rawBody) > 4096 {
		fail(w, 400, "invalid preview ticket body")
		return true
	}
	if len(bytes.TrimSpace(rawBody)) > 0 {
		var body struct {
			Path string `json:"path"`
		}
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF {
			fail(w, 400, "invalid preview ticket body")
			return true
		}
		if body.Path != "" {
			if !validPreviewPath(body.Path) {
				fail(w, 400, "invalid preview path")
				return true
			}
			reqPath = body.Path
		}
	}

	// Enforce live access.Use authorization and running+ready sandbox state.
	checkCtx, stopCheck := context.WithTimeout(r.Context(), s.terminalPolicy.checkTimeout)
	defer stopCheck()
	if accessErr := s.checkSandboxUse(checkCtx, s.token(v), identity.Project, sandboxID); accessErr != nil {
		if errors.Is(accessErr, errDenied) {
			fail(w, 403, "sandbox use permission required")
		} else {
			fail(w, 503, "sandbox policy unavailable")
		}
		return true
	}
	sb, found, sbErr := s.lookupSandbox(checkCtx, s.token(v), identity.Project, sandboxID)
	if sbErr != nil {
		if errors.Is(sbErr, errDenied) {
			fail(w, 403, "sandbox access denied")
		} else {
			fail(w, 503, "sandbox state unavailable")
		}
		return true
	}
	if !found || sb.AccessRevoked || (sb.Access != nil && !sb.Access.Use) {
		fail(w, 403, "sandbox use permission required")
		return true
	}
	if protocol.IsBlockedGuestPort(port, sb.NetworkPolicy) {
		respond(w, 403, map[string]any{"error": map[string]string{"code": "port_forbidden", "message": "port is blocked by sandbox network policy"}})
		return true
	}
	if !strings.EqualFold(sb.Observed, "running") || !strings.EqualFold(sb.Readiness, "ready") || sb.Generation < 1 {
		respond(w, 409, map[string]any{"error": map[string]string{"code": "sandbox_not_ready", "message": "sandbox must be running and ready"}})
		return true
	}

	targetHost := fmt.Sprintf("%d-%s.%s", port, sandboxID, s.cfg.PreviewBaseDomain)
	token := randomPreviewTicket()

	s.mu.Lock()
	now := s.now()
	if s.sessions[v.id] != v || v.identity != identity || !now.Before(v.expires) {
		s.mu.Unlock()
		fail(w, 403, "session binding changed")
		return true
	}
	sessionCount := 0
	for k, tk := range s.previewTickets {
		if !now.Before(tk.expires) {
			delete(s.previewTickets, k)
			continue
		}
		if tk.sessionID == v.id {
			sessionCount++
		}
	}
	if len(s.previewTickets) >= maxPreviewTickets || sessionCount >= maxPreviewTicketsPerSession {
		s.mu.Unlock()
		fail(w, 429, "too many pending preview tickets")
		return true
	}
	expires := now.Add(previewTicketTTL)
	if v.expires.Before(expires) {
		expires = v.expires
	}
	s.previewTickets[token] = previewTicket{
		sessionID:   v.id,
		projectID:   identity.Project,
		userSubject: identity.Subject,
		sandboxID:   sandboxID,
		generation:  sb.Generation,
		port:        port,
		targetHost:  targetHost,
		path:        reqPath,
		expires:     expires,
	}
	s.mu.Unlock()

	origin := s.previewScheme() + "://" + targetHost
	respond(w, 200, map[string]any{
		"url":        origin + "/_hbx_auth?ticket=" + token,
		"origin":     origin,
		"port":       port,
		"expires_at": expires.UTC().Format(time.RFC3339),
	})
	return true
}

func (s *Server) lookupSandbox(ctx context.Context, token, project, id string) (protocol.Sandbox, bool, error) {
	var zero protocol.Sandbox
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.ControlURL+"/v1/sandboxes", nil)
	if err != nil {
		return zero, false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", project)
	res, err := s.controlClient.Do(req)
	if err != nil {
		return zero, false, err
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return zero, false, errDenied
	}
	if res.StatusCode != http.StatusOK {
		return zero, false, errors.New("sandbox inventory unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return zero, false, errors.New("sandbox inventory invalid")
	}
	var boxes []protocol.Sandbox
	if json.Unmarshal(raw, &boxes) != nil {
		return zero, false, errors.New("sandbox inventory invalid")
	}
	for _, box := range boxes {
		if box.ID == id {
			return box, true, nil
		}
	}
	return zero, false, nil
}

func (s *Server) setPreviewCookie(w http.ResponseWriter, value string, maxAge int) {
	if s.previewUsesHTTPS() {
		http.SetCookie(w, &http.Cookie{
			Name:        previewCookieHTTPS,
			Value:       value,
			Path:        "/",
			Secure:      true,
			HttpOnly:    true,
			SameSite:    http.SameSiteNoneMode,
			Partitioned: true,
			MaxAge:      maxAge,
		})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     previewCookieLocal,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

func (s *Server) servePreview(w http.ResponseWriter, r *http.Request, port int, sandboxID string) {
	if r.URL.Path == "/_hbx_auth" {
		s.servePreviewAuth(w, r, port, sandboxID)
		return
	}

	ps, parent, ident := s.lookupPreviewSession(r, port, sandboxID)
	if ps == nil || parent == nil {
		s.handlePreviewUnauthenticated(w, r, port, sandboxID)
		return
	}

	token, err := s.sessionToken(r.Context(), parent)
	if err != nil {
		if errors.Is(err, errDenied) {
			s.handlePreviewUnauthenticated(w, r, port, sandboxID)
		} else {
			fail(w, 503, "preview authorization unavailable")
		}
		return
	}
	if err := s.revalidatePreviewSession(r.Context(), ps, parent, token, ident); err != nil {
		s.invalidatePreviewSession(ps)
		s.handlePreviewUnauthenticated(w, r, port, sandboxID)
		return
	}

	pool, err := s.getPreviewPool(r.Context(), parent, ident, ps.sandboxID, ps.generation, ps.port)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if errors.Is(err, errPreviewPoolLimit) {
			fail(w, 429, "preview session limit reached")
		} else {
			fail(w, 502, "preview backend unavailable")
		}
		return
	}

	if isWebSocketUpgrade(r) {
		s.servePreviewWS(w, r, parent, pool, ps.port)
		return
	}
	s.servePreviewHTTP(w, r, pool, ps.port)
}

func (s *Server) servePreviewAuth(w http.ResponseWriter, r *http.Request, port int, sandboxID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		fail(w, 405, "GET required")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["ticket"]) != 1 || !previewTicketRe.MatchString(q.Get("ticket")) {
		fail(w, 400, "invalid preview ticket")
		return
	}
	rawTicket := q.Get("ticket")

	s.mu.Lock()
	tk, ok := s.previewTickets[rawTicket]
	if ok {
		delete(s.previewTickets, rawTicket)
	}
	now := s.now()
	var parent *session
	if ok {
		parent = s.sessions[tk.sessionID]
	}
	valid := ok &&
		now.Before(tk.expires) &&
		tk.targetHost == r.Host &&
		tk.port == port &&
		tk.sandboxID == sandboxID &&
		parent != nil &&
		now.Before(parent.expires) &&
		parent.identity.Project == tk.projectID &&
		parent.identity.Subject == tk.userSubject
	if !valid {
		s.mu.Unlock()
		fail(w, 403, "invalid or expired preview ticket")
		return
	}
	// Clean expired preview sessions for this parent and enforce cap.
	if parent.previewSessions == nil {
		parent.previewSessions = make(map[string]*previewSession)
	}
	for k, existing := range parent.previewSessions {
		if !now.Before(existing.expires) {
			delete(parent.previewSessions, k)
			delete(s.previewSessions, k)
		}
	}
	if len(parent.previewSessions) >= maxPreviewSessionsPerParent {
		var oldestKey string
		var oldestExp time.Time
		for k, existing := range parent.previewSessions {
			if oldestKey == "" || existing.expires.Before(oldestExp) {
				oldestKey = k
				oldestExp = existing.expires
			}
		}
		if oldestKey != "" {
			delete(parent.previewSessions, oldestKey)
			delete(s.previewSessions, oldestKey)
		}
	}

	cookieVal := random()
	exp := now.Add(previewCookieMaxAge * time.Second)
	if parent.expires.Before(exp) {
		exp = parent.expires
	}
	ps := &previewSession{
		id:           cookieVal,
		parentID:     parent.id,
		projectID:    tk.projectID,
		userSubject:  tk.userSubject,
		sandboxID:    tk.sandboxID,
		generation:   tk.generation,
		port:         tk.port,
		host:         r.Host,
		expires:      exp,
		lastVerified: now,
	}
	s.previewSessions[cookieVal] = ps
	parent.previewSessions[cookieVal] = ps
	s.mu.Unlock()

	s.setPreviewCookie(w, cookieVal, max(1, int(exp.Sub(now).Seconds())))
	http.Redirect(w, r, tk.path, http.StatusSeeOther)
}

func (s *Server) lookupPreviewSession(r *http.Request, port int, sandboxID string) (*previewSession, *session, Identity) {
	c, err := r.Cookie(s.previewCookieName())
	if err != nil || c.Value == "" {
		return nil, nil, Identity{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	ps := s.previewSessions[c.Value]
	if ps == nil {
		return nil, nil, Identity{}
	}
	parent := s.sessions[ps.parentID]
	if parent == nil || !now.Before(ps.expires) || !now.Before(parent.expires) ||
		ps.host != r.Host || ps.port != port || ps.sandboxID != sandboxID ||
		parent.identity.Project != ps.projectID || parent.identity.Subject != ps.userSubject {
		delete(s.previewSessions, c.Value)
		if parent != nil {
			delete(parent.previewSessions, c.Value)
		}
		return nil, nil, Identity{}
	}
	return ps, parent, parent.identity
}

func (s *Server) revalidatePreviewSession(ctx context.Context, ps *previewSession, parent *session, token string, ident Identity) error {
	ps.verifyMu.Lock()
	defer ps.verifyMu.Unlock()
	if s.now().Sub(ps.lastVerified) < previewRevalidateInterval {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, s.terminalPolicy.checkTimeout)
	defer cancel()
	liveIdent, err := s.identity(checkCtx, token, ident.Project)
	if liveIdent.Subject != "" && liveIdent.Subject != ident.Subject {
		s.remove(parent.id)
		return errDenied
	}
	if err != nil || liveIdent != ident {
		return errDenied
	}
	if err := s.checkSandboxUse(checkCtx, token, ident.Project, ps.sandboxID); err != nil {
		return err
	}
	sb, found, err := s.lookupSandbox(checkCtx, token, ident.Project, ps.sandboxID)
	if err != nil {
		return err
	}
	if !found || sb.AccessRevoked || (sb.Access != nil && !sb.Access.Use) ||
		!strings.EqualFold(sb.Observed, "running") || !strings.EqualFold(sb.Readiness, "ready") ||
		sb.Generation != ps.generation || protocol.IsBlockedGuestPort(ps.port, sb.NetworkPolicy) {
		return errDenied
	}
	ps.lastVerified = s.now()
	return nil
}

func (s *Server) invalidatePreviewSession(ps *previewSession) {
	if ps == nil {
		return
	}
	var poolToClose *previewPool
	var wsToClose []net.Conn
	s.mu.Lock()
	delete(s.previewSessions, ps.id)
	if parent := s.sessions[ps.parentID]; parent != nil {
		delete(parent.previewSessions, ps.id)
		key := previewPoolKey{sandboxID: ps.sandboxID, generation: ps.generation, port: ps.port}
		if pool, ok := parent.previewPools[key]; ok {
			delete(parent.previewPools, key)
			poolToClose = pool
		}
		for id, ws := range parent.previewWS {
			if ws.key == key {
				delete(parent.previewWS, id)
				wsToClose = append(wsToClose, ws.conns...)
			}
		}
	}
	s.mu.Unlock()
	if poolToClose != nil {
		poolToClose.close()
	}
	for _, c := range wsToClose {
		_ = c.Close()
	}
}

func (s *Server) handlePreviewUnauthenticated(w http.ResponseWriter, r *http.Request, port int, sandboxID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.setPreviewCookie(w, "", -1)
	if r.Method == http.MethodGet &&
		r.Header.Get("Sec-Fetch-Dest") == "document" &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" {
		target := fmt.Sprintf("%s/console/?instance=%s&work=preview:%d", s.cfg.PublicOrigin, sandboxID, port)
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	fail(w, 401, "preview authentication required")
}

var errPreviewPoolLimit = errors.New("preview pool limit reached")

type trackedPreviewWS struct {
	key   previewPoolKey
	conns []net.Conn
}

func (s *Server) getPreviewPool(ctx context.Context, parent *session, ident Identity, sandboxID string, generation int64, port int) (*previewPool, error) {
	key := previewPoolKey{sandboxID: sandboxID, generation: generation, port: port}
	for {
		var stalePools []*previewPool
		s.mu.Lock()
		if s.sessions[parent.id] != parent || parent.identity != ident || !s.now().Before(parent.expires) {
			s.mu.Unlock()
			return nil, errors.New("session ended")
		}
		if parent.previewPools == nil {
			parent.previewPools = make(map[previewPoolKey]*previewPool)
		}
		// Evict any stale generation pools for the same (sandboxID, port).
		for k, p := range parent.previewPools {
			if k.sandboxID == sandboxID && k.port == port && k.generation != generation {
				delete(parent.previewPools, k)
				stalePools = append(stalePools, p)
			}
		}
		if existing, ok := parent.previewPools[key]; ok {
			existing.lastUsed = s.now()
			ready := existing.ready
			s.mu.Unlock()
			for _, old := range stalePools {
				old.close()
			}
			select {
			case <-ready:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if existing.err != nil {
				return nil, existing.err
			}
			s.mu.Lock()
			still := parent.previewPools[key] == existing
			if still {
				existing.lastUsed = s.now()
			}
			s.mu.Unlock()
			if still {
				return existing, nil
			}
			continue
		}
		if len(parent.previewPools) >= maxPreviewPoolsPerSession {
			activeWSKeys := map[previewPoolKey]bool{}
			for _, ws := range parent.previewWS {
				activeWSKeys[ws.key] = true
			}
			var evictKey previewPoolKey
			var evictPool *previewPool
			for k, p := range parent.previewPools {
				if activeWSKeys[k] {
					continue
				}
				select {
				case <-p.ready:
				default:
					continue
				}
				if evictPool == nil || p.lastUsed.Before(evictPool.lastUsed) {
					evictKey = k
					evictPool = p
				}
			}
			if evictPool == nil {
				s.mu.Unlock()
				for _, old := range stalePools {
					old.close()
				}
				return nil, errPreviewPoolLimit
			}
			delete(parent.previewPools, evictKey)
			stalePools = append(stalePools, evictPool)
		}
		pool := &previewPool{
			key:      key,
			ready:    make(chan struct{}),
			lastUsed: s.now(),
		}
		parent.previewPools[key] = pool
		s.mu.Unlock()
		for _, old := range stalePools {
			old.close()
		}

		dialCtx, cancel := context.WithTimeout(ctx, previewDialTimeout)
		tr, err := s.dialPreview(dialCtx, s.streamToken(parent), ident, sandboxID, generation, port, func() {
			s.retirePreviewPool(parent, key, pool)
		})
		cancel()

		s.mu.Lock()
		stillValid := err == nil && tr != nil && s.sessions[parent.id] == parent && parent.identity == ident && parent.previewPools[key] == pool
		if stillValid {
			pool.transport = tr
			pool.httpTr = &http.Transport{
				Proxy: nil,
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					return tr.Dial(dctx)
				},
				ForceAttemptHTTP2:     false,
				MaxIdleConns:          16,
				MaxIdleConnsPerHost:   16,
				IdleConnTimeout:       60 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
			}
			pool.lastUsed = s.now()
		} else {
			if err == nil {
				err = errors.New("session ended")
			}
			pool.err = err
			if parent.previewPools[key] == pool {
				delete(parent.previewPools, key)
			}
		}
		close(pool.ready)
		s.mu.Unlock()

		if !stillValid {
			if tr != nil {
				_ = tr.Close()
			}
			return nil, err
		}
		return pool, nil
	}
}

func (s *Server) retirePreviewPool(parent *session, key previewPoolKey, pool *previewPool) {
	var wsToClose []net.Conn
	s.mu.Lock()
	if parent.previewPools[key] == pool {
		delete(parent.previewPools, key)
	}
	for id, ws := range parent.previewWS {
		if ws.key == key {
			delete(parent.previewWS, id)
			wsToClose = append(wsToClose, ws.conns...)
		}
	}
	s.mu.Unlock()
	for _, c := range wsToClose {
		_ = c.Close()
	}
	pool.close()
}

func (s *Server) openPreviewTransport(ctx context.Context, current streamToken, identity Identity, sandboxID string, generation int64, port int, onClosed func()) (previewTransport, error) {
	token, err := current(ctx)
	if err != nil {
		return nil, err
	}
	peer := transport.NewClient("")
	success := false
	defer func() {
		if !success {
			drainClientTCP(peer)
			_ = peer.Close()
		}
	}()
	raw, _ := json.Marshal(protocol.ConnectionRequest{
		SandboxID:     sandboxID,
		Action:        "port-forward",
		TargetPort:    port,
		SourcePeerKey: peer.PeerKey(),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControlURL+"/v1/connections", bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("port-forward grant unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", identity.Project)
	req.Header.Set("Content-Type", "application/json")
	response, err := s.controlClient.Do(req)
	if err != nil {
		return nil, errors.New("port-forward grant unavailable")
	}
	defer response.Body.Close()
	var connection protocol.Connection
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
	if response.StatusCode != http.StatusCreated || readErr != nil || len(responseBody) > 32768 || json.Unmarshal(responseBody, &connection) != nil {
		return nil, errors.New("port-forward grant denied or unavailable")
	}
	var grant protocol.Grant
	payload, err := base64.RawURLEncoding.DecodeString(connection.Grant.Payload)
	if err != nil || len(connection.Grant.Payload) > 16384 || len(connection.Grant.Signature) != 86 ||
		json.Unmarshal(payload, &grant) != nil ||
		grant.Actor != identity.Subject ||
		grant.Project != identity.Project ||
		grant.TargetSandboxID != sandboxID ||
		grant.SourcePeerKey != peer.PeerKey() ||
		grant.Action != "port-forward" ||
		grant.ServiceID != "" ||
		grant.LinkID != "" ||
		grant.TargetPort != port ||
		isBlockedPreviewPort(grant.TargetPort) ||
		grant.SourceNodeID != "" ||
		grant.SourceSandboxID != "" ||
		grant.SourceGeneration != 0 ||
		grant.TargetGeneration < 1 ||
		(generation > 0 && grant.TargetGeneration != generation) ||
		!protocol.ValidID(grant.TargetNodeID) ||
		!protocol.ValidID(grant.ID) ||
		grant.PolicyRevision < 1 ||
		authz.ValidateGrantTime(grant, s.now()) != nil {
		return nil, errors.New("port-forward grant mismatch")
	}
	peer.SetAddress(connection.Address)
	pfSession, err := transport.NewPortForwardSession(peer, connection.Grant)
	if err != nil {
		return nil, err
	}
	maintainCtx, cancel := context.WithCancel(context.Background())
	owned := &ownedPreviewTransport{
		session: pfSession,
		client:  peer,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	go func() {
		var err error
		func() {
			defer close(owned.done)
			err = pfSession.Maintain(maintainCtx, func(checkCtx context.Context) (protocol.SignedGrant, error) {
				latest, err := current(checkCtx)
				if err != nil {
					return protocol.SignedGrant{}, err
				}
				return s.renewPortForwardGrant(checkCtx, latest, grant)
			})
		}()
		if err != nil && maintainCtx.Err() == nil && onClosed != nil {
			onClosed()
		}
	}()
	success = true
	return owned, nil
}

func (s *Server) renewPortForwardGrant(ctx context.Context, token string, grant protocol.Grant) (protocol.SignedGrant, error) {
	var renewed protocol.SignedGrant
	body, _ := json.Marshal(map[string]string{"source_peer_key": grant.SourcePeerKey})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControlURL+"/v1/connections/"+grant.ID+"/renew", bytes.NewReader(body))
	if err != nil {
		return renewed, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", grant.Project)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.controlClient.Do(req)
	if err != nil {
		return renewed, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 401, 403, 404, 409:
		return renewed, fmt.Errorf("%w: port-forward renewal denied", transport.ErrPortForwardAuthorizationDenied)
	case http.StatusOK:
	default:
		return renewed, errors.New("port-forward renewal unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32769))
	if err != nil {
		return renewed, err
	}
	if len(raw) > 32768 || json.Unmarshal(raw, &renewed) != nil {
		return renewed, fmt.Errorf("%w: invalid port-forward renewal response", transport.ErrPortForwardAuthorizationDenied)
	}
	return renewed, nil
}

// cancelPreviews revokes all preview tickets, preview cookies, PortForwardSession
// pools, and active preview WebSockets belonging to parent session v.
func (s *Server) cancelPreviews(v *session) {
	if v == nil {
		return
	}
	var pools []*previewPool
	var wsConns []net.Conn
	s.mu.Lock()
	for k, tk := range s.previewTickets {
		if tk.sessionID == v.id {
			delete(s.previewTickets, k)
		}
	}
	for k := range v.previewSessions {
		delete(s.previewSessions, k)
	}
	v.previewSessions = nil
	for _, p := range v.previewPools {
		pools = append(pools, p)
	}
	v.previewPools = nil
	for _, ws := range v.previewWS {
		wsConns = append(wsConns, ws.conns...)
	}
	v.previewWS = nil
	s.mu.Unlock()
	for _, c := range wsConns {
		_ = c.Close()
	}
	for _, p := range pools {
		p.close()
	}
}

// sweepPreviews runs periodically in janitor() to expire tickets, preview cookies,
// and idle PortForwardSession pools.
func (s *Server) sweepPreviews() {
	var idlePools []*previewPool
	s.mu.Lock()
	now := s.now()
	for k, tk := range s.previewTickets {
		if !now.Before(tk.expires) {
			delete(s.previewTickets, k)
		}
	}
	for k, ps := range s.previewSessions {
		parent := s.sessions[ps.parentID]
		if parent == nil || !now.Before(ps.expires) || !now.Before(parent.expires) {
			delete(s.previewSessions, k)
			if parent != nil {
				delete(parent.previewSessions, k)
			}
		}
	}
	for _, v := range s.sessions {
		activeWSKeys := map[previewPoolKey]bool{}
		for _, ws := range v.previewWS {
			activeWSKeys[ws.key] = true
		}
		for k, p := range v.previewPools {
			if !activeWSKeys[k] && now.Sub(p.lastUsed) >= previewPoolIdleTimeout {
				delete(v.previewPools, k)
				idlePools = append(idlePools, p)
			}
		}
	}
	s.mu.Unlock()
	for _, p := range idlePools {
		p.close()
	}
}

func isGatewayCookieName(name string) bool {
	return strings.EqualFold(name, previewCookieHTTPS) ||
		strings.EqualFold(name, previewCookieLocal) ||
		strings.EqualFold(name, sessionCookie) ||
		strings.EqualFold(name, transactionCookie) ||
		strings.EqualFold(name, "sbx_console")
}

func stripGatewayCookies(headers http.Header) string {
	rawCookies := headers.Values("Cookie")
	if len(rawCookies) == 0 {
		return ""
	}
	var kept []string
	for _, line := range rawCookies {
		for _, part := range strings.Split(line, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			name, _, _ := strings.Cut(trimmed, "=")
			name = strings.TrimSpace(name)
			if isGatewayCookieName(name) {
				continue
			}
			kept = append(kept, trimmed)
		}
	}
	return strings.Join(kept, "; ")
}

func sanitizeUpstreamSetCookies(header http.Header) {
	raw := header.Values("Set-Cookie")
	if len(raw) == 0 {
		return
	}
	header.Del("Set-Cookie")
	for _, line := range raw {
		if cleaned, ok := stripSetCookieDomain(line); ok {
			header.Add("Set-Cookie", cleaned)
		}
	}
}

// stripSetCookieDomain forces every upstream Set-Cookie to be Host-Only by
// removing all Domain attributes, and blocks attempts to overwrite gateway cookies.
func stripSetCookieDomain(raw string) (string, bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return "", false
	}
	first := strings.TrimSpace(parts[0])
	if first == "" {
		return "", false
	}
	name, _, hasEq := strings.Cut(first, "=")
	name = strings.TrimSpace(name)
	if !hasEq || name == "" {
		return "", false
	}
	if isGatewayCookieName(name) {
		return "", false
	}
	kept := make([]string, 0, len(parts))
	kept = append(kept, first)
	for _, attr := range parts[1:] {
		trimmed := strings.TrimSpace(attr)
		if trimmed == "" {
			continue
		}
		key, _, _ := strings.Cut(trimmed, "=")
		if strings.EqualFold(strings.TrimSpace(key), "domain") {
			continue
		}
		kept = append(kept, trimmed)
	}
	return strings.Join(kept, "; "), true
}

func rewriteLocalhostLocation(raw, previewScheme, previewHost string, port int) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") {
		return raw
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return raw
	}
	locPort := u.Port()
	if locPort == "" {
		if u.Scheme == "https" {
			locPort = "443"
		} else {
			locPort = "80"
		}
	}
	if locPort != strconv.Itoa(port) {
		return raw
	}
	u.Scheme = previewScheme
	u.Host = previewHost
	return u.String()
}

func addVaryToken(header http.Header, token string) {
	for _, v := range header.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	header.Add("Vary", token)
}

func (s *Server) servePreviewHTTP(w http.ResponseWriter, r *http.Request, pool *previewPool, port int) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	previewHost := r.Host
	previewScheme := s.previewScheme()
	targetURL := &url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("127.0.0.1:%d", port),
	}
	proxy := &httputil.ReverseProxy{
		Transport:     pool.httpTr,
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(targetURL)
			p.Out.Host = fmt.Sprintf("localhost:%d", port)
			p.Out.Header.Del("X-Sbx-Bridge-Key")
			p.Out.Header.Del("X-Sbx-Session")
			p.Out.Header.Del("X-Sbx-CSRF")
			cleaned := stripGatewayCookies(p.In.Header)
			if cleaned != "" {
				p.Out.Header.Set("Cookie", cleaned)
			} else {
				p.Out.Header.Del("Cookie")
			}
			p.Out.Header.Set("X-Forwarded-Proto", previewScheme)
			p.Out.Header.Set("X-Forwarded-Host", previewHost)
		},
		ModifyResponse: func(resp *http.Response) error {
			sanitizeUpstreamSetCookies(resp.Header)
			resp.Header.Del("X-Frame-Options")
			resp.Header.Del("X-Robots-Tag")
			addVaryToken(resp.Header, "Cookie")
			if loc := resp.Header.Get("Location"); loc != "" {
				resp.Header.Set("Location", rewriteLocalhostLocation(loc, previewScheme, previewHost, port))
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			rw.Header().Set("Cache-Control", "no-store")
			rw.Header().Set("X-Robots-Tag", "noindex, nofollow")
			fail(rw, 502, "preview upstream unavailable")
		},
	}

	pw := &progressDeadlineWriter{
		ResponseWriter: w,
		rc:             http.NewResponseController(w),
		idle:           previewWriteIdleTimeout,
	}
	_ = pw.refresh()
	proxy.ServeHTTP(pw, r)
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func isWebSocketUpgrade(r *http.Request) bool {
	return headerContainsToken(r.Header, "Connection", "upgrade") &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func (s *Server) servePreviewWS(w http.ResponseWriter, r *http.Request, parent *session, pool *previewPool, port int) {
	if r.Method != http.MethodGet {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		fail(w, 405, "GET required")
		return
	}
	// Strict CSWSH defense: Origin must exactly match the preview Origin.
	expectedOrigin := s.previewScheme() + "://" + r.Host
	if r.Header.Get("Origin") != expectedOrigin {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		fail(w, 403, "websocket origin denied")
		return
	}

	wsID := random()
	s.mu.Lock()
	if s.sessions[parent.id] != parent || !s.now().Before(parent.expires) {
		s.mu.Unlock()
		fail(w, 401, "session expired")
		return
	}
	if len(parent.previewWS) >= maxPreviewWSPerSession {
		s.mu.Unlock()
		fail(w, 429, "preview websocket limit reached")
		return
	}
	if parent.previewWS == nil {
		parent.previewWS = make(map[string]*trackedPreviewWS)
	}
	tracked := &trackedPreviewWS{key: pool.key}
	parent.previewWS[wsID] = tracked
	s.mu.Unlock()

	unregister := func() {
		s.mu.Lock()
		delete(parent.previewWS, wsID)
		s.mu.Unlock()
	}
	defer unregister()

	dialCtx, cancel := context.WithTimeout(r.Context(), previewDialTimeout)
	upstream, err := pool.transport.Dial(dialCtx)
	cancel()
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		fail(w, 502, "preview websocket upstream unavailable")
		return
	}
	defer upstream.Close()

	s.mu.Lock()
	if parent.previewWS[wsID] != tracked {
		s.mu.Unlock()
		return
	}
	tracked.conns = append(tracked.conns, upstream)
	s.mu.Unlock()

	// Forward a sanitized HTTP/1.1 Upgrade request to the guest port.
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&reqBuf, "Host: localhost:%d\r\n", port)
	fmt.Fprintf(&reqBuf, "Origin: http://localhost:%d\r\n", port)
	fmt.Fprintf(&reqBuf, "X-Forwarded-Proto: %s\r\n", s.previewScheme())
	fmt.Fprintf(&reqBuf, "X-Forwarded-Host: %s\r\n", r.Host)
	if cleaned := stripGatewayCookies(r.Header); cleaned != "" {
		fmt.Fprintf(&reqBuf, "Cookie: %s\r\n", cleaned)
	}
	for k, vals := range r.Header {
		switch strings.ToLower(k) {
		case "host", "origin", "cookie", "x-forwarded-proto", "x-forwarded-host",
			"x-sbx-bridge-key", "x-sbx-session", "x-sbx-csrf":
			continue
		}
		for _, val := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, val)
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := upstream.Write(reqBuf.Bytes()); err != nil {
		w.Header().Set("Cache-Control", "no-store")
		fail(w, 502, "preview websocket handshake write failed")
		return
	}

	upstreamReader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upstreamReader, r)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		fail(w, 502, "preview websocket handshake read failed")
		return
	}
	defer resp.Body.Close()

	sanitizeUpstreamSetCookies(resp.Header)
	resp.Header.Del("X-Frame-Options")
	resp.Header.Set("X-Robots-Tag", "noindex, nofollow")

	if resp.StatusCode != http.StatusSwitchingProtocols {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		resp.Header.Del("X-Robots-Tag")
		hopByHop := map[string]bool{
			"connection":          true,
			"keep-alive":          true,
			"proxy-authenticate":  true,
			"proxy-authorization": true,
			"te":                  true,
			"trailer":             true,
			"transfer-encoding":   true,
			"upgrade":             true,
			"content-length":      true,
		}
		for _, v := range resp.Header.Values("Connection") {
			for _, tok := range strings.Split(v, ",") {
				if name := strings.ToLower(strings.TrimSpace(tok)); name != "" {
					hopByHop[name] = true
				}
			}
		}
		for k, vals := range resp.Header {
			if hopByHop[strings.ToLower(k)] {
				continue
			}
			for _, val := range vals {
				if strings.EqualFold(k, "Location") {
					val = rewriteLocalhostLocation(val, s.previewScheme(), r.Host, port)
				}
				w.Header().Add(k, val)
			}
		}
		addVaryToken(w.Header(), "Cookie")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
		return
	}

	rc := http.NewResponseController(w)
	clientConn, clientRW, err := rc.Hijack()
	if err != nil {
		fail(w, 500, "websocket hijack unavailable")
		return
	}
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Time{})

	s.mu.Lock()
	if parent.previewWS[wsID] != tracked {
		s.mu.Unlock()
		return
	}
	tracked.conns = append(tracked.conns, clientConn)
	s.mu.Unlock()

	var respBuf bytes.Buffer
	fmt.Fprintf(&respBuf, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	_ = resp.Header.Write(&respBuf)
	respBuf.WriteString("\r\n")
	if _, err := clientRW.Write(respBuf.Bytes()); err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientRW)
		_ = upstream.Close()
		_ = clientConn.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamReader)
		_ = clientConn.Close()
		_ = upstream.Close()
	}()
	wg.Wait()
}
