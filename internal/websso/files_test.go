package websso

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guestfiles"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (f *fixture) filesRequest(cookie *http.Cookie, csrf, id, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, f.s.cfg.PublicOrigin+"/api/sandboxes/"+id+"/files", strings.NewReader(body))
	if cookie != nil {
		r.AddCookie(cookie)
	}
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", csrf)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	return w
}

func TestNativeFilesRejectsPathBeforeBridge(t *testing.T) {
	f := setup(t)
	cookie, csrf := f.login("alice")
	w := f.filesRequest(cookie, csrf, "sbx-test", `{"path":"/workspace/../etc","action":"list"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.forwarded != nil {
		t.Fatal("native files request reached legacy bridge")
	}
}

func TestNativeFilesRejectsViewer(t *testing.T) {
	f := setup(t)
	f.controlRole = "viewer"
	cookie, csrf := f.login("alice")
	w := f.filesRequest(cookie, csrf, "sbx-test", `{"path":"/workspace","action":"list"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

type testFileClient struct {
	closed chan struct{}
	once   sync.Once
	calls  atomic.Int32
	run    func(context.Context, protocol.ExecRequest) (protocol.ExecResult, error)
}

func newTestFileClient() *testFileClient { return &testFileClient{closed: make(chan struct{})} }
func (c *testFileClient) Close() error   { c.once.Do(func() { close(c.closed) }); return nil }
func (c *testFileClient) Exec(ctx context.Context, r protocol.ExecRequest) (protocol.ExecResult, error) {
	count := c.calls.Add(1)
	if c.run != nil {
		return c.run(ctx, r)
	}
	if len(r.Argv) != 5 || r.Argv[0] != "python3" || r.Argv[1] != "-c" || r.Argv[2] != guestfiles.Script || r.TimeoutSeconds != 60 {
		return protocol.ExecResult{}, errors.New("unexpected guest program")
	}
	raw, _ := json.Marshal(map[string]any{"path": r.Argv[3], "root": "/workspace", "roots": []string{"/workspace", "/data"}, "size": 0, "modified": time.Now().UTC().Format(time.RFC3339Nano), "truncated": false, "entries": []any{}, "read_number": count})
	return protocol.ExecResult{State: "completed", ExitCode: 0, Stdout: raw}, nil
}

type fileFixture struct {
	*fixture
	cookie  *http.Cookie
	csrf    string
	dials   atomic.Int32
	clients chan *testFileClient
	ttl     time.Duration
}

func setupFiles(t *testing.T) *fileFixture {
	f := &fileFixture{fixture: setup(t), clients: make(chan *testFileClient, 20), ttl: time.Minute}
	f.cookie, f.csrf = f.login("alice")
	f.s.dialFiles = func(ctx context.Context, token string, identity Identity, id string) (fileClient, time.Time, error) {
		if token == "" || identity.Project != "test-project" || !strings.HasPrefix(id, "sbx-") {
			return nil, time.Time{}, errors.New("invalid dial")
		}
		f.dials.Add(1)
		c := newTestFileClient()
		f.clients <- c
		return c, time.Now().Add(f.ttl), nil
	}
	return f
}
func (f *fileFixture) read(id string) *httptest.ResponseRecorder {
	return f.filesRequest(f.cookie, f.csrf, id, `{"path":"/workspace","action":"list"}`)
}
func requireFileStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status=%d want=%d body=%s", w.Code, status, w.Body.String())
	}
}
func requireFileClosed(t *testing.T, c *testFileClient) {
	t.Helper()
	select {
	case <-c.closed:
	case <-time.After(time.Second):
		t.Fatal("file peer not closed")
	}
}

func TestNativeFilesReusesPeerButChecksIdentityAndReadsFresh(t *testing.T) {
	f := setupFiles(t)
	f.mu.Lock()
	before := f.controlCalls
	f.mu.Unlock()
	w := f.read("sbx-test")
	requireFileStatus(t, w, 200)
	c := <-f.clients
	w = f.read("sbx-test")
	requireFileStatus(t, w, 200)
	if f.dials.Load() != 1 || c.calls.Load() != 2 {
		t.Fatal("peer not reused or guest result cached")
	}
	if !strings.Contains(w.Body.String(), `"read_number":2`) {
		t.Fatal("stale result")
	}
	if !strings.Contains(w.Header().Get("Server-Timing"), "identity;dur=") || !strings.Contains(w.Header().Get("Server-Timing"), "file_exec;dur=") {
		t.Fatal("timing missing")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.controlCalls-before != 2 || f.forwarded != nil {
		t.Fatalf("expected one live identity request per file read, got %d", f.controlCalls-before)
	}
}

func TestNativeFilesSessionTargetIsolationAndBound(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-one"), 200)
	one := <-f.clients
	requireFileStatus(t, f.read("sbx-two"), 200)
	two := <-f.clients
	requireFileStatus(t, f.read("sbx-three"), 200)
	three := <-f.clients
	requireFileClosed(t, one)
	bob, csrf := f.login("bob")
	requireFileStatus(t, f.filesRequest(bob, csrf, "sbx-three", `{"path":"/workspace"}`), 200)
	bobClient := <-f.clients
	if f.dials.Load() != 4 || bobClient == three {
		t.Fatal("file capability shared between users")
	}
	f.s.mu.Lock()
	count := len(f.s.sessions[f.cookie.Value].files)
	f.s.mu.Unlock()
	if count != 2 {
		t.Fatalf("peer count=%d", count)
	}
	f.s.Close()
	requireFileClosed(t, two)
	requireFileClosed(t, three)
	requireFileClosed(t, bobClient)
}

func TestNativeFilesValidationAndNoAuthenticationBypass(t *testing.T) {
	f := setupFiles(t)
	for _, body := range []string{`{"path":"/etc"}`, `{"path":"/workspace/../etc"}`, `{"path":"/workspace\u0000"}`, `{"path":"/workspace","action":"delete"}`, `{"path":"/workspace","argv":["sh"]}`, `{} {}`, `null`, strings.Repeat(" ", 4097) + `{}`} {
		requireFileStatus(t, f.filesRequest(f.cookie, f.csrf, "sbx-test", body), 400)
	}
	requireFileStatus(t, f.filesRequest(nil, f.csrf, "sbx-test", `{}`), 401)
	requireFileStatus(t, f.filesRequest(f.cookie, "wrong", "sbx-test", `{}`), 403)
	requireFileStatus(t, f.filesRequest(f.cookie, f.csrf, "bad/path", `{}`), 400)
	if f.dials.Load() != 0 {
		t.Fatal("invalid request opened capability")
	}
}

func TestNativeFilesIdentityFailureNeverUsesCachedPeer(t *testing.T) {
	for _, status := range []int{503, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			f := setupFiles(t)
			requireFileStatus(t, f.read("sbx-test"), 200)
			c := <-f.clients
			f.mu.Lock()
			f.controlStatus = status
			f.mu.Unlock()
			want := 503
			if status == 403 {
				want = 401
			}
			requireFileStatus(t, f.read("sbx-test"), want)
			if c.calls.Load() != 1 {
				t.Fatal("cached grant bypassed live identity")
			}
			if status == 403 {
				requireFileClosed(t, c)
			}
		})
	}
}

func TestNativeFilesRoleChangeClosesPeer(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	f.mu.Lock()
	f.controlRole = "viewer"
	f.mu.Unlock()
	requireFileStatus(t, f.read("sbx-test"), 403)
	requireFileClosed(t, c)
	if c.calls.Load() != 1 {
		t.Fatal("changed role used cached grant")
	}
}

func TestNativeFilesGrantExpiryClosesAndExplicitRequestReopens(t *testing.T) {
	f := setupFiles(t)
	f.ttl = 40 * time.Millisecond
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	requireFileClosed(t, c)
	requireFileStatus(t, f.read("sbx-test"), 200)
	if f.dials.Load() != 2 {
		t.Fatal("expired grant reused")
	}
}

func TestNativeFilesUnknownIsNotReplayed(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	c.run = func(context.Context, protocol.ExecRequest) (protocol.ExecResult, error) {
		return protocol.ExecResult{State: "unknown", ExitCode: -1}, errors.New("secret diagnostic must not escape")
	}
	w := f.read("sbx-test")
	requireFileStatus(t, w, 503)
	requireFileClosed(t, c)
	if c.calls.Load() != 2 || f.dials.Load() != 1 || strings.Contains(w.Body.String(), "secret") {
		t.Fatal("unknown retried or sensitive error exposed")
	}
	requireFileStatus(t, f.read("sbx-test"), 200)
	if f.dials.Load() != 2 {
		t.Fatal("next explicit request did not open new peer")
	}
}

func TestNativeFilesGuestPathErrorDoesNotDestroyHealthyPeer(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	c.run = func(context.Context, protocol.ExecRequest) (protocol.ExecResult, error) {
		return protocol.ExecResult{State: "completed", Stdout: []byte(`{"error":"not_found"}`)}, nil
	}
	requireFileStatus(t, f.read("sbx-test"), 404)
	select {
	case <-c.closed:
		t.Fatal("ordinary missing file closed healthy peer")
	default:
	}
	if c.calls.Load() != 2 || f.dials.Load() != 1 {
		t.Fatal("missing file automatically retried")
	}
}

func TestNativeFilesLogoutCancelsActiveReadBeforeWaiting(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	started := make(chan struct{})
	c.run = func(ctx context.Context, _ protocol.ExecRequest) (protocol.ExecResult, error) {
		close(started)
		<-ctx.Done()
		return protocol.ExecResult{}, ctx.Err()
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.read("sbx-test") }()
	<-started
	requireFileStatus(t, f.read("sbx-test"), 429)
	logout := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		logout <- f.request("POST", "/auth/logout", f.cookie, map[string]string{"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": f.csrf})
	}()
	select {
	case w := <-logout:
		requireFileStatus(t, w, 200)
	case <-time.After(time.Second):
		t.Fatal("logout waited without cancelling read")
	}
	select {
	case w := <-done:
		requireFileStatus(t, w, 503)
	case <-time.After(time.Second):
		t.Fatal("active file read not cancelled")
	}
	requireFileClosed(t, c)
}

func TestNativeFilesLogoutClosesLateConstructor(t *testing.T) {
	f := setupFiles(t)
	started := make(chan struct{})
	c := newTestFileClient()
	f.s.dialFiles = func(ctx context.Context, _ string, _ Identity, _ string) (fileClient, time.Time, error) {
		close(started)
		<-ctx.Done()
		return c, time.Now().Add(time.Minute), nil
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.read("sbx-test") }()
	<-started
	w := f.request("POST", "/auth/logout", f.cookie, map[string]string{"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": f.csrf})
	requireFileStatus(t, w, 200)
	select {
	case w := <-done:
		requireFileStatus(t, w, 503)
	case <-time.After(time.Second):
		t.Fatal("constructor not cancelled")
	}
	requireFileClosed(t, c)
	if c.calls.Load() != 0 {
		t.Fatal("late constructor executed read")
	}
}

func TestNativeFilesRejectsIncompleteOrOversizedOutput(t *testing.T) {
	for name, result := range map[string]protocol.ExecResult{
		"missing":      {State: "completed", Stdout: []byte(`{}`)},
		"invalid_json": {State: "completed", Stdout: []byte(`{`)},
		"wrong_path":   {State: "completed", Stdout: []byte(`{"path":"/etc"}`)},
		"oversized":    {State: "completed", Stdout: []byte(strings.Repeat("x", 65537))},
		"exit_failure": {State: "completed", ExitCode: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupFiles(t)
			requireFileStatus(t, f.read("sbx-test"), 200)
			c := <-f.clients
			c.run = func(context.Context, protocol.ExecRequest) (protocol.ExecResult, error) { return result, nil }
			requireFileStatus(t, f.read("sbx-test"), 503)
		})
	}
}

func TestNativeFilesSessionExpiryCancelsActiveRead(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	f.s.mu.Lock()
	f.s.sessions[f.cookie.Value].expires = time.Now().Add(50 * time.Millisecond)
	f.s.mu.Unlock()
	c.run = func(ctx context.Context, _ protocol.ExecRequest) (protocol.ExecResult, error) {
		<-ctx.Done()
		return protocol.ExecResult{}, ctx.Err()
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.read("sbx-test") }()
	select {
	case w := <-done:
		requireFileStatus(t, w, 503)
	case <-time.After(time.Second):
		t.Fatal("expired session still reading")
	}
	requireFileClosed(t, c)
}

func TestNativeFilesServerCloseCancelsActiveRead(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	started := make(chan struct{})
	c.run = func(ctx context.Context, _ protocol.ExecRequest) (protocol.ExecResult, error) {
		close(started)
		<-ctx.Done()
		return protocol.ExecResult{}, ctx.Err()
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.read("sbx-test") }()
	<-started
	closed := make(chan struct{})
	go func() { f.s.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("server close did not cancel file read")
	}
	requireFileStatus(t, <-done, 503)
	requireFileClosed(t, c)
}

func TestOpenFilesRejectsUnboundGrantAndIncompleteResponse(t *testing.T) {
	for _, mode := range []string{"valid", "at-skew-limit", "over-skew-limit", "actor", "project", "sandbox", "peer", "action", "generation", "expired", "future", "policy", "source", "trailing", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			now := time.Now().UTC()
			f.s.now = func() time.Time { return now }
			control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/connections" || r.Header.Get("Authorization") != "Bearer existing-token" {
					t.Error("invalid grant request")
				}
				var req protocol.ConnectionRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.SandboxID != "sbx-test" || req.Action != "exec" || req.SourcePeerKey == "" {
					t.Error("invalid grant body")
				}
				g := protocol.Grant{ID: "grant-test", Actor: "alice", Project: "test-project", TargetSandboxID: "sbx-test", SourcePeerKey: req.SourcePeerKey, Action: "exec", TargetGeneration: 1, TargetNodeID: "node-test", PolicyRevision: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				switch mode {
				case "at-skew-limit":
					g.IssuedAt = now.Add(5 * time.Second)
				case "over-skew-limit":
					g.IssuedAt = now.Add(5*time.Second + time.Millisecond)
				case "actor":
					g.Actor = "bob"
				case "project":
					g.Project = "other"
				case "sandbox":
					g.TargetSandboxID = "sbx-other"
				case "peer":
					g.SourcePeerKey = "wrong"
				case "action":
					g.Action = "connect"
				case "generation":
					g.TargetGeneration = 0
				case "expired":
					g.ExpiresAt = now.Add(-time.Second)
				case "future":
					g.IssuedAt = now.Add(time.Minute)
					g.ExpiresAt = now.Add(2 * time.Minute)
				case "policy":
					g.PolicyRevision = 0
				case "source":
					g.SourceNodeID = "node-source"
				}
				payload, _ := json.Marshal(g)
				response := protocol.Connection{Address: "not-dialed-in-grant-contract", Grant: protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(payload)}}
				w.WriteHeader(201)
				_ = json.NewEncoder(w).Encode(response)
				if mode == "trailing" {
					_, _ = w.Write([]byte(`{}`))
				}
				if mode == "oversized" {
					_, _ = w.Write([]byte(strings.Repeat(" ", 32769)))
				}
			}))
			defer control.Close()
			f.s.cfg.ControlURL = control.URL
			f.s.controlClient = control.Client()
			client, _, err := f.s.openFiles(context.Background(), "existing-token", Identity{Subject: "alice", Role: "operator", Project: "test-project"}, "sbx-test")
			if client != nil {
				defer client.Close()
			}
			if mode == "valid" || mode == "at-skew-limit" {
				if err != nil || client == nil {
					t.Fatal("valid grant rejected")
				}
			} else if err == nil || client != nil {
				t.Fatal("invalid grant/response accepted")
			}
		})
	}
}

func TestFileResultRequiresCompleteActionSchema(t *testing.T) {
	common := func() map[string]any {
		return map[string]any{"path": "/workspace", "root": "/workspace", "roots": []any{"/workspace", "/data"}, "size": float64(0), "modified": time.Now().UTC().Format(time.RFC3339Nano), "truncated": false}
	}
	value := common()
	value["entries"] = []any{}
	if !validFileResult(value, "/workspace/./", "list") {
		t.Fatal("canonical valid empty listing rejected")
	}
	value["entries"] = []any{map[string]any{"name": "example0.txt", "path": "/workspace/example0.txt", "type": "file", "size": float64(5), "modified": time.Now().UTC().Format(time.RFC3339Nano)}}
	if !validFileResult(value, "/workspace", "list") {
		t.Fatal("valid named entry rejected")
	}
	for _, change := range []func(map[string]any){func(v map[string]any) { delete(v, "entries") }, func(v map[string]any) { v["entries"] = nil }, func(v map[string]any) { v["path"] = "/data" }, func(v map[string]any) { v["entries"] = make([]any, 201) }, func(v map[string]any) { v["entries"] = []any{map[string]any{"name": "../bad"}} }} {
		v := common()
		v["entries"] = []any{}
		change(v)
		if validFileResult(v, "/workspace", "list") {
			t.Fatal("invalid listing accepted")
		}
	}
	value = common()
	value["text"] = "hello"
	value["binary"] = false
	if !validFileResult(value, "/workspace", "read") {
		t.Fatal("valid read rejected")
	}
	value["text"] = strings.Repeat("a", 8193)
	if validFileResult(value, "/workspace", "read") {
		t.Fatal("oversized text accepted")
	}
	value["text"] = "hello"
	value["binary"] = true
	if validFileResult(value, "/workspace", "read") {
		t.Fatal("binary text accepted")
	}
}

func TestNativeFilesClientCancelDiscardsStalledPeerAndUnlocks(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	started := make(chan struct{})
	c.run = func(ctx context.Context, _ protocol.ExecRequest) (protocol.ExecResult, error) {
		close(started)
		<-ctx.Done()
		return protocol.ExecResult{}, ctx.Err()
	}
	reqCtx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodPost, f.s.cfg.PublicOrigin+"/api/sandboxes/sbx-test/files", strings.NewReader(`{"path":"/workspace","action":"list"}`)).WithContext(reqCtx)
	r.AddCookie(f.cookie)
	r.Header.Set("Origin", f.s.cfg.PublicOrigin)
	r.Header.Set("X-CSRF-Token", f.csrf)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		f.s.Handler().ServeHTTP(w, r)
		close(done)
	}()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled file request did not exit promptly")
	}
	requireFileStatus(t, w, 503)
	requireFileClosed(t, c)
	// Next explicit request must not see 429 and must dial a fresh peer.
	requireFileStatus(t, f.read("sbx-test"), 200)
	if f.dials.Load() != 2 {
		t.Fatalf("dials=%d want 2", f.dials.Load())
	}
}
