package websso

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestWorkspaceSwitchRetiresStreamsAndPreservesBrowser(t *testing.T) {
	f := setupTerminal(t)
	v := f.s.sessions[f.cookie.Value]
	var denied, changed atomic.Bool
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		project := r.Header.Get("X-HBX-Project")
		if r.Header.Get("Authorization") != "Bearer "+v.token {
			t.Error("wrong bearer")
		}
		if r.URL.Path == "/v1/sandboxes/sbx-test/access" {
			if project != "test-project" {
				t.Error("unbound file access")
			}
			respond(w, 200, map[string]bool{"view": true, "use": true})
			return
		}
		if r.URL.Path != "/v1/identity" {
			t.Errorf("unexpected call %s", r.URL.Path)
		}
		if project == "unknown" || project == "team" && denied.Load() {
			w.WriteHeader(403)
			return
		}
		if project == "" {
			project = "test-project"
		}
		sub := "alice"
		if changed.Load() {
			sub = "bob"
		}
		respond(w, 200, Identity{Subject: sub, Role: "operator", Project: project})
	}))
	defer control.Close()
	f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()

	ws, stream := f.connect(t)
	file := newTestFileClient()
	started := make(chan struct{})
	file.run = func(ctx context.Context, _ protocol.ExecRequest) (protocol.ExecResult, error) {
		close(started)
		<-ctx.Done()
		return protocol.ExecResult{}, ctx.Err()
	}
	f.s.dialFiles = func(context.Context, string, Identity, string) (fileClient, time.Time, error) {
		return file, time.Now().Add(time.Minute), nil
	}
	done := make(chan int, 1)
	go func() { done <- f.filesRequest(f.cookie, f.csrf, "sbx-test", "{}").Code }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("file read did not start")
	}
	switchTo := func(project string, want int) {
		t.Helper()
		w := onboardingRequest(f.s, "POST", "/api/session/project", `{"project_id":"`+project+`"}`, f.cookie, f.csrf)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	switchTo("unknown", 403)
	switchTo("../team", 400)
	prior := v.identity
	switchTo("team", 200)
	waitTerminalClosed(t, ws, stream)
	requireFileClosed(t, file)
	select {
	case status := <-done:
		if status == 200 {
			t.Fatal("stale file data served")
		}
	case <-time.After(time.Second):
		t.Fatal("stale read was not cancelled")
	}
	if err := f.s.bindSession(v, &prior, sessionView{Identity: prior}); err != errBindingChanged {
		t.Fatal("old verification undid switch", err)
	}
	for _, path := range []string{"/api/state", "/api/workspaces/members", "/api/members"} {
		if w := f.request("GET", path, f.cookie, map[string]string{"X-HBX-Project": "forged"}); w.Code != 409 {
			t.Fatal(path, w.Code)
		}
	}
	if w := f.request("POST", "/api/sandboxes", f.cookie, map[string]string{"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": f.csrf, "X-HBX-Project": "test-project"}); w.Code != 409 {
		t.Fatal("stale write", w.Code)
	}
	f.mu.Lock()
	forwardedBefore := f.forwarded != nil
	f.mu.Unlock()
	if forwardedBefore {
		t.Fatal("stale project reached the bridge")
	}
	if w := f.request("GET", "/api/state", f.cookie, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	f.mu.Lock()
	forwarded := f.forwarded.Clone()
	f.mu.Unlock()
	if forwarded.Get("X-HBX-Project") != "team" || forwarded.Get("X-Sbx-Session") != f.cookie.Value {
		t.Fatal("wrong bridge binding")
	}

	denied.Store(true)
	if w := onboardingRequest(f.s, "POST", "/api/sandboxes", "{}", f.cookie, f.csrf); w.Code != 403 {
		t.Fatal("replayed mutation on fallback project", w.Code)
	}
	if w := f.request("GET", "/api/session", f.cookie, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"project":"test-project"`) {
		t.Fatal("fallback lost browser", w.Code)
	}
	changed.Store(true)
	if w := f.request("GET", "/api/session", f.cookie, nil); w.Code != 401 {
		t.Fatal("subject change accepted")
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if f.s.sessions[f.cookie.Value] != nil {
		t.Fatal("subject change did not destroy session")
	}
}

func TestWorkspaceHeaderPrecondition(t *testing.T) {
	f := setup(t)
	cookie, _ := f.login("alice")
	for _, values := range [][]string{{""}, {" \t "}, {"test-project", "test-project"}} {
		r := httptest.NewRequest("GET", f.s.cfg.PublicOrigin+"/api/state", nil)
		r.AddCookie(cookie)
		for _, value := range values {
			r.Header.Add("X-HBX-Project", value)
		}
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid project header") {
			t.Fatalf("headers %q: %d %s", values, w.Code, w.Body)
		}
	}
	if f.forwarded != nil {
		t.Fatal("invalid header reached bridge")
	}
	if w := f.request("GET", "/api/session", cookie, map[string]string{"X-HBX-Project": "stale"}); w.Code != 200 {
		t.Fatal("stale tab could not refresh", w.Code)
	}
	if w := f.request("GET", "/api/state", cookie, map[string]string{"X-HBX-Project": "test-project"}); w.Code != 200 {
		t.Fatal("matching precondition rejected", w.Code)
	}
}

func TestWorkspaceCommittedSwitchCancelsInterveningBridge(t *testing.T) {
	for _, tc := range []struct {
		path, key string
		status    int
	}{
		{"/workspaces", "workspace", 201},
		{"/invites/accept", "accepted", 200},
	} {
		t.Run(tc.key, func(t *testing.T) {
			f := setup(t)
			cookie, csrf := f.login("alice")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			verifying, release := make(chan struct{}), make(chan struct{})
			var first atomic.Bool
			control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				project := r.Header.Get("X-HBX-Project")
				switch r.URL.Path {
				case "/v1" + tc.path:
					if r.Method != "POST" || project != "test-project" {
						t.Errorf("unexpected write %s %q", r.Method, project)
					}
					respond(w, tc.status, map[string]string{"project_id": "result"})
				case "/v1/identity":
					// Another tab switches after the control write commits but
					// before the gateway has verified the returned project.
					if project == "result" && first.CompareAndSwap(false, true) {
						close(verifying)
						select {
						case <-release:
						case <-ctx.Done():
							return
						}
					}
					respond(w, 200, Identity{Subject: "alice", Role: "operator", Project: project})
				default:
					t.Errorf("unexpected route %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer control.Close()
			defer cancel()
			f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
			started, cancelled := make(chan struct{}), make(chan struct{})
			transport := f.s.proxy.Transport
			f.s.proxy.Transport = terminalRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-HBX-Project") != "middle" {
					return transport.RoundTrip(r)
				}
				close(started)
				select {
				case <-r.Context().Done():
					close(cancelled)
					return nil, r.Context().Err()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			wait := func(ch <-chan struct{}, event string) {
				t.Helper()
				select {
				case <-ch:
				case <-ctx.Done():
					t.Fatal("timeout waiting for", event)
				}
			}
			finished := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				finished <- onboardingRequest(f.s, "POST", "/api"+tc.path, "{}", cookie, csrf)
			}()
			wait(verifying, "result verification")
			if w := onboardingRequest(f.s, "POST", "/api/session/project", `{"project_id":"middle"}`, cookie, csrf); w.Code != 200 {
				t.Fatal("second tab", w.Code, w.Body)
			}
			bridgeDone := make(chan struct{})
			go func() {
				defer close(bridgeDone)
				if w := f.request("GET", "/api/state", cookie, nil); w.Code == 200 {
					t.Error("stale bridge response served")
				}
			}()
			wait(started, "intervening bridge request")
			close(release)
			select {
			case w := <-finished:
				var payload struct {
					Session             struct{ User Identity }
					Workspace, Accepted struct {
						ProjectID string `json:"project_id"`
					}
				}
				if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &payload) != nil || payload.Session.User.Project != "result" ||
					tc.key == "workspace" && payload.Workspace.ProjectID != "result" || tc.key == "accepted" && payload.Accepted.ProjectID != "result" {
					t.Fatal("lost committed response", w.Code, w.Body)
				}
			case <-ctx.Done():
				t.Fatal("switch did not complete")
			}
			wait(cancelled, "bridge cancellation")
			wait(bridgeDone, "bridge completion")
			if w := f.request("GET", "/api/state", cookie, map[string]string{"X-HBX-Project": "result"}); w.Code != 200 {
				t.Fatal("new bridge unavailable", w.Code)
			}
		})
	}
}

func TestWorkspaceAccessAndCSRF(t *testing.T) {
	f := setup(t)
	cookie, csrf := f.login("alice")
	for _, endpoint := range []struct {
		method, path string
		owner        bool
	}{
		{"POST", "/api/session/project", false}, {"POST", "/api/workspaces", false}, {"POST", "/api/invites/accept", false},
		{"PUT", "/api/workspaces/members", true}, {"DELETE", "/api/workspaces/members", true}, {"DELETE", "/api/workspaces/members/bob", true},
		{"GET", "/api/workspaces/invites", true}, {"POST", "/api/workspaces/invites", true}, {"DELETE", "/api/workspaces/invites/invite-a", true},
	} {
		for _, tc := range []struct {
			cookie *http.Cookie
			csrf   string
			want   int
		}{{nil, "", 401}, {cookie, "bad", 403}, {cookie, csrf, 403}} {
			if tc.cookie != nil && ((tc.csrf == csrf && !endpoint.owner) || (tc.csrf == "bad" && endpoint.method == "GET")) {
				continue
			}
			w := onboardingRequest(f.s, endpoint.method, endpoint.path, `{"subject":"bob"}`, tc.cookie, tc.csrf)
			if w.Code != tc.want {
				t.Errorf("%s %s: %d want %d", endpoint.method, endpoint.path, w.Code, tc.want)
			}
		}
	}
	for _, bad := range []string{"", ".", "..", "%2e%2e", "a/b", "a/../b", "bob%00", "%ff", "bob?project=x"} {
		if w := onboardingRequest(f.s, "DELETE", "/api/workspaces/members/"+bad, "", cookie, csrf); w.Code != 400 {
			t.Errorf("unsafe subject %s: %d", bad, w.Code)
		}
	}
	if f.forwarded != nil {
		t.Fatal("workspace request reached bridge")
	}
}
