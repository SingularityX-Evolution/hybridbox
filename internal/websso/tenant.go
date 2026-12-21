package websso

import (
	"net/http"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// TenantContext is the verified session binding, never a browser assertion.
// A switch requires a fresh control identity response for the chosen project.
type TenantContext struct {
	Identity
	OrgID string `json:"org_id,omitempty"`
}

// ResolveTenant validates both the old binding and the selected membership.
// The old session's role and quota are never carried into the new project.
func ResolveTenant(previous TenantContext, info protocol.IdentityInfo, requested string) (TenantContext, error) {
	denied := TenantContext{}
	validRole := func(role string) bool { return role == "owner" || role == "operator" || role == "viewer" }
	if previous.Subject == "" || previous.Subject != info.Subject || !protocol.ValidID(info.Project) || !validRole(info.Role) {
		return denied, errDenied
	}
	if requested == "" {
		requested = previous.Project
	}
	if requested != "" && requested != info.Project {
		return denied, errDenied
	}
	next := TenantContext{Identity: Identity{Subject: info.Subject, Project: info.Project, Role: info.Role}, OrgID: info.OrgID}
	if info.OrgID == "" && len(info.Projects) == 0 {
		// Legacy responses establish a single project, never a switch
		// or a downgrade from an organization-bound session.
		if previous.OrgID != "" || previous.Project != "" && previous.Project != info.Project {
			return denied, errDenied
		}
		return next, nil
	}
	seen := map[string]protocol.ProjectMember{}
	for _, m := range info.Projects {
		_, duplicate := seen[m.ProjectID]
		if duplicate || m.Revoked || m.Subject != info.Subject || !validRole(m.Role) ||
			!protocol.ValidID(m.ProjectID) || !protocol.ValidID(m.OrgID) {
			return denied, errDenied
		}
		seen[m.ProjectID] = m
	}
	if previous.Project != "" {
		prior, ok := seen[previous.Project]
		if !ok || previous.OrgID != "" && prior.OrgID != previous.OrgID {
			return denied, errDenied
		}
	}
	active, ok := seen[info.Project]
	if !ok || active.OrgID != info.OrgID || active.Role != info.Role {
		return denied, errDenied
	}
	return next, nil
}

// BindRequest pins one outgoing control request to the verified project.
// Conflicting or duplicated inbound selections must be resolved explicitly.
func (t TenantContext) BindRequest(r *http.Request) error {
	if t.Subject == "" || !protocol.ValidID(t.Project) || (t.OrgID != "" && !protocol.ValidID(t.OrgID)) {
		return errDenied
	}
	values := r.Header.Values("X-HBX-Project")
	if len(values) > 1 || len(values) == 1 && values[0] != t.Project {
		return errDenied
	}
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	r.Header.Set("X-HBX-Project", t.Project)
	return nil
}
