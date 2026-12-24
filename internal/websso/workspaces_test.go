package websso

import (
	"context"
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
	if err := f.s.bindSession(v, prior, sessionView{Identity: prior}); err != errBindingChanged {
		t.Fatal("old verification undid switch", err)
	}
	if w := f.request("GET", "/api/state", f.cookie, map[string]string{"X-HBX-Project": "forged"}); w.Code != 200 {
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

func TestWorkspaceAccessAndCSRF(t *testing.T) {
	f := setup(t)
	cookie, csrf := f.login("alice")
	for _, endpoint := range []struct {
		method, path string
		owner        bool
	}{
		{"POST", "/api/session/project", false}, {"POST", "/api/workspaces", false}, {"POST", "/api/invites/accept", false},
		{"PUT", "/api/workspaces/members", true}, {"DELETE", "/api/workspaces/members/bob", true},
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
			w := onboardingRequest(f.s, endpoint.method, endpoint.path, "{}", tc.cookie, tc.csrf)
			if w.Code != tc.want {
				t.Errorf("%s %s: %d want %d", endpoint.method, endpoint.path, w.Code, tc.want)
			}
		}
	}
	for _, bad := range []string{".", "%2e%2e", "%252e%252e", "hi%2Fthere", "hi%5cthere", "bob%00", "bob?project=x"} {
		if w := onboardingRequest(f.s, "DELETE", "/api/workspaces/members/"+bad, "", cookie, csrf); w.Code != 400 {
			t.Errorf("unsafe subject %s: %d", bad, w.Code)
		}
	}
	if f.forwarded != nil {
		t.Fatal("workspace request reached bridge")
	}
}
