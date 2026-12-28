package websso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

var (
	errProjectDenied  = fmt.Errorf("%w: project unavailable", errDenied)
	errBindingChanged = errors.New("session binding changed")
)

type sessionView struct {
	Identity
	Workspaces    []protocol.Workspace
	CanCreateTeam bool
}

func (v *session) payload(view sessionView) map[string]any {
	user := view.Identity
	user.Name, user.PreferredUsername = v.profile.name, v.profile.username
	user.Email, user.Picture = v.profile.email, v.profile.picture
	return map[string]any{"csrf": v.csrf, "expires_at": v.expires, "user": user, "workspaces": view.Workspaces, "can_create_team": view.CanCreateTeam}
}

func (s *Server) sessionPayload(v *session, view sessionView) map[string]any {
	s.mu.Lock()
	payload := v.payload(view)
	s.mu.Unlock()
	payload["preview_enabled"] = s.cfg.PreviewBaseDomain != ""
	if s.cfg.PreviewBaseDomain != "" {
		payload["preview_base_domain"] = s.cfg.PreviewBaseDomain
	}
	return payload
}

// The browser may assert its expected workspace, never select it by header.
func checkProjectHeader(w http.ResponseWriter, r *http.Request, project string) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/session", "POST /api/session/project", "POST /api/invites/accept", "POST /api/workspaces", "POST /auth/logout":
		return true
	}
	expected := r.Header.Values("X-HBX-Project")
	if len(expected) == 0 {
		return true
	}
	if len(expected) != 1 || strings.TrimSpace(expected[0]) == "" {
		fail(w, 400, "invalid project header")
		return false
	}
	if expected[0] != project {
		fail(w, 409, "workspace changed, refresh session")
		return false
	}
	return true
}

// Caller holds Server.mu. The reverse proxy may still be holding active.RLock.
func (v *session) cancelBridge() {
	if v.bridgeCancel != nil {
		v.bridgeCancel()
		v.bridgeCtx, v.bridgeCancel = nil, nil
	}
}

// A passive refresh must match its original binding. Explicit switches pass
// nil so a concurrent tab cannot hide a successful create or invite redemption.
// Always retire the capabilities of the actual current binding under Server.mu.
func (s *Server) bindSession(v *session, previous *Identity, next sessionView) error {
	s.mu.Lock()
	current := v.identity
	if s.sessions[v.id] != v || !s.now().Before(v.expires) || current.Subject != next.Subject {
		s.mu.Unlock()
		return errDenied
	}
	if previous != nil && current != *previous {
		s.mu.Unlock()
		return errBindingChanged
	}
	if previous != nil && current.Project == next.Project && current.OrgID != "" && current.OrgID != next.OrgID {
		s.mu.Unlock()
		return errDenied
	}
	v.identity, v.workspaces, v.canCreateTeam = next.Identity, next.Workspaces, next.CanCreateTeam
	var saveErr error
	if current != next.Identity {
		saveErr = s.commitBinding()
	}
	if current != next.Identity || v.bridgeCtx == nil {
		v.cancelBridge()
		v.bridgeCtx, v.bridgeCancel = context.WithCancel(context.Background())
	}
	if current == next.Identity {
		s.mu.Unlock()
		return nil
	}
	terminals, peers := v.terminals, v.files
	v.terminals, v.files = nil, nil
	if v.fileCancel != nil {
		v.fileCancel()
		v.fileCancel = nil
	}
	for k, tk := range s.previewTickets {
		if tk.sessionID == v.id {
			delete(s.previewTickets, k)
		}
	}
	for k := range v.previewSessions {
		delete(s.previewSessions, k)
	}
	v.previewSessions = nil
	previewPools := v.previewPools
	v.previewPools = nil
	previewWS := v.previewWS
	v.previewWS = nil
	s.mu.Unlock()
	for _, cancel := range terminals {
		cancel()
	}
	for _, peer := range peers {
		peer.close()
	}
	for _, ws := range previewWS {
		for _, c := range ws.conns {
			_ = c.Close()
		}
	}
	for _, pool := range previewPools {
		pool.close()
	}
	return saveErr
}

func (s *Server) refreshSession(ctx context.Context, v *session) (sessionView, bool, error) {
	token, err := s.sessionToken(ctx, v)
	if err != nil {
		return sessionView{}, false, err
	}
	s.mu.Lock()
	previous := v.identity
	s.mu.Unlock()
	view, err := s.lookupIdentity(ctx, token, previous.Project)
	if view.Subject != "" && view.Subject != previous.Subject {
		return view, false, errDenied
	}
	fallback := errors.Is(err, errProjectDenied)
	if fallback {
		// No longer a member of this project. Re-resolve an authorized default,
		// but never execute the original project operation against the fallback.
		view, err = s.lookupIdentity(ctx, token, "")
	}
	if err != nil {
		return view, false, err
	}
	return view, fallback, s.bindSession(v, &previous, view)
}

func (s *Server) sessionError(w http.ResponseWriter, v *session, err error) {
	switch {
	case errors.Is(err, errBindingChanged):
		fail(w, 409, "workspace changed, refresh session")
	case errors.Is(err, errDenied):
		s.remove(v.id)
		cookie(w, sessionCookie, "", -1)
		fail(w, 401, "identity mismatch or session expired")
	default:
		fail(w, 503, "identity verification unavailable")
	}
}

func (s *Server) switchWorkspace(w http.ResponseWriter, r *http.Request, v *session, previous Identity, project string) (sessionView, bool) {
	next, err := s.lookupIdentity(r.Context(), s.token(v), project)
	if next.Subject != "" && next.Subject != previous.Subject {
		err = errDenied
	}
	if errors.Is(err, errProjectDenied) {
		fail(w, 403, "project membership required")
		return sessionView{}, false
	}
	if err == nil {
		err = s.bindSession(v, nil, next)
	}
	if err != nil {
		s.sessionError(w, v, err)
		return sessionView{}, false
	}
	return next, true
}
