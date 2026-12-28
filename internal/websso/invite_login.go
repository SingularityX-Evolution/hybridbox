package websso

import (
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
)

const inviteCookie = "__Host-sbx-invite"

// Pending consent has no session or bridge privileges. All credentials
// stay server-side in the bounded, expiring login transaction table.
type inviteLogin struct {
	token, raw, refresh string
	id                  *oidc.IDToken
}

var invitePage = template.Must(template.New("invite").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Join workspace · Hybridbox</title>
<main><h1>Join this Hybridbox workspace?</h1>
<p>Signed in as <strong>{{.Account}}</strong>. Accept only if you trust the sender.</p>
<form method="post" action="/auth/invite">
<input type="hidden" name="state" value="{{.State}}">
<button type="submit">Accept and join</button> <a href="/login">Cancel</a>
</form></main></html>`))

func (s *Server) promptInvite(w http.ResponseWriter, next, raw, refresh string, id *oidc.IDToken) bool {
	u, err := url.Parse(next)
	if err != nil || !u.Query().Has("invite") {
		return false
	}
	q := u.Query()
	token := q.Get("invite")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if len(q["invite"]) != 1 || len(token) != 43 || err != nil || len(decoded) != 32 {
		fail(w, 400, "invalid invitation")
		return true
	}
	q.Del("invite")
	u.RawQuery = q.Encode()
	state, binding := random(), random()
	s.mu.Lock()
	if len(s.transactions) >= maxTransactions {
		s.mu.Unlock()
		fail(w, 503, "login unavailable")
		return true
	}
	s.transactions[state] = transaction{binding: binding, next: safeNext(u.String()),
		expires: s.now().Add(5 * time.Minute), invite: &inviteLogin{token, raw, refresh, id}}
	s.mu.Unlock()
	cookie(w, inviteCookie, binding, 300)
	// Send the origin for the same-origin form POST, never the callback
	// URL (which contains the authorization code).
	w.Header().Set("Referrer-Policy", "origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	account := s.verifiedProfile(id).username
	if account == "" {
		account = id.Subject
	}
	_ = invitePage.Execute(w, struct{ Account, State string }{account, state})
	return true
}

func (s *Server) confirmInvite(w http.ResponseWriter, r *http.Request) {
	binding, err := r.Cookie(inviteCookie)
	if err != nil || r.Header.Get("Origin") != s.cfg.PublicOrigin || r.URL.RawQuery != "" ||
		r.ParseForm() != nil || len(r.PostForm["state"]) != 1 {
		fail(w, 403, "invalid invitation confirmation")
		return
	}
	state := r.PostForm.Get("state")
	s.mu.Lock()
	tx := s.transactions[state]
	if tx.invite == nil || !equal(tx.binding, binding.Value) {
		s.mu.Unlock()
		fail(w, 403, "invalid invitation confirmation")
		return
	}
	delete(s.transactions, state)
	s.mu.Unlock()
	cookie(w, inviteCookie, "", -1)
	inv := tx.invite
	if !s.now().Before(tx.expires) || !s.now().Before(inv.id.Expiry) {
		fail(w, 403, "invitation confirmation expired, reopen the invitation link")
		return
	}
	body, _ := json.Marshal(map[string]string{"token": inv.token})
	status, data := s.controlJSON(r, "/v1/invites/redeem", inv.raw, "", body)
	if status != http.StatusOK {
		workspaceError(w, status, data)
		return
	}
	var accepted struct {
		Project string `json:"project_id"`
	}
	if json.Unmarshal(data, &accepted) != nil || !protocol.ValidID(accepted.Project) {
		fail(w, 503, "invalid invitation response")
		return
	}
	s.finishLogin(w, r, tx.next, inv.raw, inv.refresh, inv.id, accepted.Project)
}
