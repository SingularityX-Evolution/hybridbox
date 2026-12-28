//go:build !windows && !hbx_client_only

package websso

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
)

// Exercise the actual directory, OIDC signature verification, quota and
// metering handlers through the gateway using an ephemeral SQLite store.
func TestWorkspaceControlRoundTrip(t *testing.T) {
	f := setup(t)
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			f.issuer.Config.Handler.ServeHTTP(w, r)
			return
		}
		origin := "http://" + r.Host
		respond(w, 200, map[string]string{"issuer": origin, "jwks_uri": origin + "/jwks"})
	}))
	defer issuer.Close()
	defaults := protocol.QuotaSpec{MaxActiveSandboxes: 3, MaxActiveVCPU: 8, MaxActiveMemoryMiB: 8192, MaxDiskGiB: 32}
	backend, err := control.New(control.Config{
		StateDir: t.TempDir(), Issuer: issuer.URL, ClientID: "test", Project: "root", MaxOrgsPerUser: 1,
		DefaultQuota: defaults, RegistrationMode: protocol.RegistrationOpen,
		Members: map[string]string{"alice": "operator", "bob": "viewer"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	api := httptest.NewTLSServer(backend.Handler())
	defer api.Close()
	f.s.cfg.ControlURL, f.s.controlClient = api.URL, api.Client()
	login := func(sub string) *session {
		claims, _ := json.Marshal(map[string]any{"iss": issuer.URL, "sub": sub, "aud": "test", "exp": time.Now().Add(time.Hour).Unix(), "name": "\t" + sub + "\n", "preferred_username": "user-" + sub, "email": sub + "@example.test"})
		sig, err := f.signer.Sign(claims)
		if err != nil {
			t.Fatal(err)
		}
		token, err := sig.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		info, err := f.s.lookupIdentity(t.Context(), token, "")
		if err != nil {
			t.Fatal(err)
		}
		v := &session{id: random(), csrf: random(), token: token, identity: info.Identity, expires: time.Now().Add(time.Hour)}
		f.s.mu.Lock()
		f.s.sessions[v.id] = v
		f.s.mu.Unlock()
		return v
	}
	alice, bob := login("alice"), login("bob")
	call := func(v *session, method, path, body string, status int) []byte {
		t.Helper()
		w := onboardingRequest(f.s, method, path, body, &http.Cookie{Name: sessionCookie, Value: v.id}, v.csrf)
		if w.Code != status {
			t.Fatalf("%s %s got %d want %d", method, path, w.Code, status)
		}
		return w.Body.Bytes()
	}
	checkQuotas := func(v *session, project string) {
		t.Helper()
		var quotas map[string]struct {
			Project string             `json:"project_id"`
			Quota   protocol.QuotaSpec `json:"quota"`
			Limits  protocol.QuotaSpec `json:"limits"`
		}
		if err := json.Unmarshal(call(v, "GET", "/api/workspaces/quotas", "", 200), &quotas); err != nil {
			t.Fatal(err)
		}
		if quotas["project"].Project != project || quotas["user"].Project != project ||
			quotas["project"].Quota != defaults || quotas["project"].Limits != (protocol.QuotaSpec{}) || quotas["user"].Quota != defaults {
			t.Fatalf("unexpected quota scope or limits %+v", quotas)
		}
	}
	personal := login("charlie")
	if personal.identity.Project == "root" {
		t.Fatal("expected personal workspace")
	}
	checkQuotas(personal, personal.identity.Project)
	type payload struct {
		CSRF       string               `json:"csrf"`
		User       Identity             `json:"user"`
		Workspaces []protocol.Workspace `json:"workspaces"`
		CanCreate  bool                 `json:"can_create_team"`
	}
	type switched struct {
		Session   payload            `json:"session"`
		Workspace protocol.Workspace `json:"workspace"`
		Accepted  struct {
			Project string `json:"project_id"`
		} `json:"accepted"`
	}
	var initial payload
	if json.Unmarshal(call(alice, "GET", "/api/session", "", 200), &initial) != nil || !initial.CanCreate || initial.User.OrgID != "root" {
		t.Fatal("missing initial identity")
	}
	var created switched
	if json.Unmarshal(call(alice, "POST", "/api/workspaces", `{"name":"Infra","slug":"infra"}`, 201), &created) != nil {
		t.Fatal("bad create response")
	}
	project := created.Workspace.ProjectID
	if !protocol.ValidID(project) || created.Session.User.Project != project || created.Session.User.OrgID != created.Workspace.OrgID || created.Session.User.Role != "owner" || created.Session.CSRF != alice.csrf || created.Session.CanCreate || len(created.Session.Workspaces) != 2 {
		t.Fatal("creation did not switch identity")
	}
	checkQuotas(alice, project)
	call(alice, "POST", "/api/workspaces", `{"slug":"extra"}`, 429)
	call(alice, "PUT", "/api/workspaces/members", `{"subject":"guest+a@example.test","role":"operator"}`, 200)
	call(alice, "DELETE", "/api/workspaces/members/"+url.PathEscape("guest+a@example.test"), "", 200)
	// Sign the exact subject, including a literal %2F, and verify membership
	// after both deletes. The legacy URL must be unescaped exactly once.
	const subject = `https://idp.example/域\user%2F+a=`
	guest := login(subject)
	add, _ := json.Marshal(map[string]string{"subject": subject, "role": "operator"})
	remove, _ := json.Marshal(map[string]string{"subject": subject})
	selectTeam := `{"project_id":"` + project + `"}`
	for _, endpoint := range []struct{ suffix, body string }{{"", string(remove)}, {"/" + url.PathEscape(subject), ""}} {
		call(alice, "PUT", "/api/workspaces/members", string(add), 200)
		call(guest, "POST", "/api/session/project", selectTeam, 200)
		call(alice, "DELETE", "/api/workspaces/members"+endpoint.suffix, endpoint.body, 200)
		call(guest, "POST", "/api/session/project", selectTeam, 403)
	}
	for _, body := range []string{`{}`, `{"subject":""}`, `{"subject":"a\u0000b"}`, `{"subject":"alice","role":"viewer"}`, `{"subject":"alice"} {}`,
		`{"subject":"` + strings.Repeat("x", 1025) + `"}`, `{"subject":"` + string([]byte{0xff}) + `"}`} {
		call(alice, "DELETE", "/api/workspaces/members", body, 400)
	}

	var invite struct {
		ID    string `json:"invite_id"`
		URL   string `json:"invite_url"`
		Token string `json:"token"`
	}
	if json.Unmarshal(call(alice, "POST", "/api/workspaces/invites", `{"role":"viewer"}`, 201), &invite) != nil || invite.Token == "" || invite.URL != f.s.cfg.PublicOrigin+"/console/?invite="+invite.Token {
		t.Fatal("invalid invitation URL")
	}
	if strings.Contains(string(call(alice, "GET", "/api/workspaces/invites", "", 200)), "token") {
		t.Fatal("list leaked token")
	}
	var accepted switched
	if json.Unmarshal(call(bob, "POST", "/api/invites/accept", `{"token":"`+invite.Token+`"}`, 200), &accepted) != nil || accepted.Accepted.Project != project || accepted.Session.User.Project != project || accepted.Session.User.Role != "viewer" || accepted.Session.CSRF != bob.csrf {
		t.Fatal("acceptance did not switch identity")
	}
	members := string(call(bob, "GET", "/api/workspaces/members", "", 200))
	for _, field := range []string{`"preferred_username":"user-bob"`, `"name":"bob"`, `"email":"bob@example.test"`} {
		if !strings.Contains(members, field) {
			t.Error("missing display claim", field)
		}
	}
	call(bob, "GET", "/api/workspaces/invites", "", 403)
	call(alice, "DELETE", "/api/workspaces/invites/"+invite.ID, "", 200)
	checkQuotas(bob, project)
	call(bob, "GET", "/api/workspaces/metering", "", 200)
	call(alice, "DELETE", "/api/workspaces/members/bob", "", 200)
	var fallback payload
	if json.Unmarshal(call(bob, "GET", "/api/session", "", 200), &fallback) != nil || fallback.User.Project != "root" || fallback.CSRF != bob.csrf {
		t.Fatal("lost browser after membership revocation")
	}
	call(bob, "POST", "/api/session/project", `{"project_id":"`+project+`"}`, 403)
	call(bob, "GET", "/api/session", "", 200)
}

// Use the actual callback, invitation transaction and control membership
// resolution. A pre-existing session would miss the first-login failure.
func TestInviteLoginAtCapacity(t *testing.T) {
	f := setup(t)
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			f.issuer.Config.Handler.ServeHTTP(w, r)
			return
		}
		origin := "http://" + r.Host
		respond(w, 200, map[string]string{"issuer": origin, "jwks_uri": origin + "/jwks"})
	}))
	defer issuer.Close()
	f.claims = map[string]any{"iss": issuer.URL}
	f.issueRefresh = true
	f.s.cfg.SessionTTLSeconds = 604800
	f.s.verifier = oidc.NewVerifier(issuer.URL, oidc.NewRemoteKeySet(t.Context(), issuer.URL+"/jwks"), &oidc.Config{ClientID: "client"})
	backend, err := control.New(control.Config{StateDir: t.TempDir(), Issuer: issuer.URL, ClientID: "client",
		Project: "root", Members: map[string]string{"admin": "owner"}, RegistrationMode: protocol.RegistrationOpen, MaxOpenRegistrations: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	api := httptest.NewTLSServer(backend.Handler())
	defer api.Close()
	f.s.cfg.ControlURL, f.s.controlClient = api.URL, api.Client()
	admin, csrf := f.login("admin")
	create := onboardingRequest(f.s, "POST", "/api/workspaces", `{"slug":"invited"}`, admin, csrf)
	var team struct {
		Workspace protocol.Workspace `json:"workspace"`
	}
	if create.Code != 201 || json.Unmarshal(create.Body.Bytes(), &team) != nil {
		t.Fatal("create team", create.Code)
	}
	issue := onboardingRequest(f.s, "POST", "/api/workspaces/invites", `{"role":"operator","max_uses":2}`, admin, csrf)
	var invite struct {
		Token string `json:"token"`
	}
	if issue.Code != 201 || json.Unmarshal(issue.Body.Bytes(), &invite) != nil || len(invite.Token) != 43 {
		t.Fatal("issue invite", issue.Code)
	}
	callback := func(sub, next string) *httptest.ResponseRecorder {
		q, c := f.beginAt("/auth/login?next=" + url.QueryEscape(next))
		return f.request("GET", "/auth/callback?state="+q.Get("state")+"&code="+sub, c, nil)
	}
	join := func(sub string) {
		t.Helper()
		next := "/console/?tab=members&invite=" + invite.Token
		landing := f.request("GET", next, nil, nil)
		redirect, err := url.Parse(landing.Header().Get("Location"))
		if err != nil || landing.Code != 303 || redirect.Path != "/login" || redirect.Query().Get("next") != next {
			t.Fatal("invitation lost during login redirect")
		}
		page := callback(sub, redirect.Query().Get("next"))
		binding := findCookie(page, inviteCookie)
		match := regexp.MustCompile(`name="state" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
		if page.Code != 200 || page.Header().Get("Referrer-Policy") != "origin" || binding == nil || findCookie(page, sessionCookie) != nil || len(match) != 2 || strings.Contains(page.Body.String(), invite.Token) || strings.Contains(page.Body.String(), "fixture-initial-") {
			t.Fatal("expected consent without a project session or exposed invitation", page.Code)
		}
		confirm := func(state string) *httptest.ResponseRecorder {
			body := url.Values{"state": {state}}.Encode()
			r := httptest.NewRequest("POST", f.s.cfg.PublicOrigin+"/auth/invite", strings.NewReader(body))
			r.Header.Set("Origin", f.s.cfg.PublicOrigin)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(binding)
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, r)
			return w
		}
		if confirm("wrong").Code != 403 {
			t.Fatal("accepted wrong transaction state")
		}
		w := confirm(match[1])
		c := findCookie(w, sessionCookie)
		if w.Code != 303 || c == nil || w.Header().Get("Location") != "/console/?tab=members" {
			t.Fatal("invited login failed", w.Code)
		}
		if c.MaxAge < 604798 || f.s.sessions[c.Value].refreshToken != "fixture-initial-"+sub {
			t.Fatal("invitation lost refresh grant")
		}
		if confirm(match[1]).Code != 403 {
			t.Fatal("replayed confirmation")
		}
		var view struct {
			User       Identity             `json:"user"`
			Workspaces []protocol.Workspace `json:"workspaces"`
		}
		session := f.request("GET", "/api/session", c, nil)
		if session.Code != 200 || json.Unmarshal(session.Body.Bytes(), &view) != nil || view.User.Subject != sub ||
			view.User.Project != team.Workspace.ProjectID || view.User.Role != "operator" || len(view.Workspaces) != 1 || view.Workspaces[0].Personal {
			t.Fatal("expected only the invited project", session.Code)
		}
	}
	join("early")
	// The only personal slot is still free, then becomes full.
	f.login("ordinary")
	join("late")
	expectLoginError(t, callback("overflow", "/console/"), "unavailable", "/console/")
}
