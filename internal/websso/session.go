package websso

import (
	"context"
	"errors"
	"fmt"
	"net/http"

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

// Compare with the request's original binding before publishing a refresh.
// A delayed check for A must never undo a completed switch to B. Detach all
// capabilities while holding the same mutex used to register them.
func (s *Server) bindSession(v *session, previous Identity, next sessionView) error {
	if previous.Subject != next.Subject || previous.Project == next.Project && previous.OrgID != "" && previous.OrgID != next.OrgID {
		return errDenied
	}
	s.mu.Lock()
	if s.sessions[v.id] != v || !s.now().Before(v.expires) {
		s.mu.Unlock()
		return errDenied
	}
	if v.identity != previous {
		s.mu.Unlock()
		return errBindingChanged
	}
	v.identity, v.workspaces, v.canCreateTeam = next.Identity, next.Workspaces, next.CanCreateTeam
	if previous == next.Identity {
		s.mu.Unlock()
		return nil
	}
	terminals, peers := v.terminals, v.files
	v.terminals, v.files = nil, nil
	if v.fileCancel != nil {
		v.fileCancel()
		v.fileCancel = nil
	}
	s.mu.Unlock()
	for _, cancel := range terminals {
		cancel()
	}
	for _, peer := range peers {
		peer.close()
	}
	return nil
}

func (s *Server) refreshSession(ctx context.Context, v *session) (sessionView, bool, error) {
	s.mu.Lock()
	previous := v.identity
	s.mu.Unlock()
	view, err := s.lookupIdentity(ctx, v.token, previous.Project)
	if view.Subject != "" && view.Subject != previous.Subject {
		return view, false, errDenied
	}
	fallback := errors.Is(err, errProjectDenied)
	if fallback {
		// No longer a member of this project. Re-resolve an authorized default,
		// but never execute the original project operation against the fallback.
		view, err = s.lookupIdentity(ctx, v.token, "")
	}
	if err != nil {
		return view, false, err
	}
	return view, fallback, s.bindSession(v, previous, view)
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
	next, err := s.lookupIdentity(r.Context(), v.token, project)
	if next.Subject != "" && next.Subject != previous.Subject {
		err = errDenied
	}
	if errors.Is(err, errProjectDenied) {
		fail(w, 403, "project membership required")
		return sessionView{}, false
	}
	if err == nil {
		err = s.bindSession(v, previous, next)
	}
	if err != nil {
		s.sessionError(w, v, err)
		return sessionView{}, false
	}
	return next, true
}
