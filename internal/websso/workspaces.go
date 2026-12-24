package websso

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (s *Server) workspaceAPI(w http.ResponseWriter, r *http.Request, v *session, identity Identity) bool {
	path := r.URL.Path
	if path != "/api/session/project" && path != "/api/invites/accept" && path != "/api/workspaces" && !strings.HasPrefix(path, "/api/workspaces/") {
		return false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, 400, "unexpected query")
		return true
	}
	if path == "/api/session/project" {
		if r.Method != "POST" {
			fail(w, 405, "POST required")
			return true
		}
		var req struct {
			ProjectID string `json:"project_id"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !protocol.ValidID(req.ProjectID) {
			fail(w, 400, "invalid project")
			return true
		}
		if next, ok := s.switchWorkspace(w, r, v, identity, req.ProjectID); ok {
			respond(w, 200, v.payload(next))
		}
		return true
	}

	project := identity.Project
	base := "/v1/projects/" + project
	var target, wrapper string
	var owner, issue bool
	expected := 200
	switch {
	case path == "/api/workspaces" && r.Method == "POST":
		target, wrapper, expected = "/v1/workspaces", "workspace", 201
	case path == "/api/invites/accept" && r.Method == "POST":
		target, wrapper = "/v1/invites/accept", "accepted"
	case path == "/api/workspaces/members" && (r.Method == "GET" || r.Method == "PUT"):
		target, owner = base+"/members", r.Method == "PUT"
	case strings.HasPrefix(path, "/api/workspaces/members/") && r.Method == "DELETE":
		// net/http has already URL-decoded Path. Require a single subject,
		// then escape it exactly once for the outgoing request.
		subject := strings.TrimPrefix(path, "/api/workspaces/members/")
		if subject == "" || len(subject) > 1024 || subject == "." || subject == ".." || !utf8.ValidString(subject) || strings.ContainsAny(subject, "/\\%") || strings.IndexFunc(subject, unicode.IsControl) >= 0 {
			fail(w, 400, "invalid subject")
			return true
		}
		target, owner = base+"/members/"+url.PathEscape(subject), true
	case path == "/api/workspaces/invites" && (r.Method == "GET" || r.Method == "POST"):
		target, owner = base+"/invites", true
		if r.Method == "POST" {
			issue, expected = true, 201
		}
	case strings.HasPrefix(path, "/api/workspaces/invites/") && r.Method == "DELETE":
		id := strings.TrimPrefix(path, "/api/workspaces/invites/")
		if !protocol.ValidID(id) {
			fail(w, 400, "invalid invitation")
			return true
		}
		target, owner = base+"/invites/"+id, true
	case path == "/api/workspaces/metering" && r.Method == "GET":
		target = "/v1/metering/summary"
	case path == "/api/workspaces/quotas" && r.Method == "GET":
		s.workspaceQuotas(w, r, v.token, project)
		return true
	default:
		fail(w, 404, "workspace endpoint not found")
		return true
	}
	if owner && identity.Role != "owner" {
		fail(w, 403, "project owner required")
		return true
	}

	var body []byte
	if r.Method == "PUT" || r.Method == "POST" {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil || !json.Valid(body) {
			fail(w, 400, "bounded JSON body required")
			return true
		}
	}
	status, data := s.controlJSON(r, target, v.token, project, body)
	if status != expected || data == nil {
		workspaceError(w, status, data)
		return true
	}
	switch {
	case wrapper != "":
		var result struct {
			ProjectID string `json:"project_id"`
		}
		if json.Unmarshal(data, &result) != nil || !protocol.ValidID(result.ProjectID) {
			fail(w, 503, "invalid workspace response")
			return true
		}
		if next, ok := s.switchWorkspace(w, r, v, identity, result.ProjectID); ok {
			respond(w, status, map[string]any{wrapper: data, "session": v.payload(next)})
		}
	case issue:
		var invite map[string]any
		if json.Unmarshal(data, &invite) != nil {
			fail(w, 503, "invalid invitation response")
			return true
		}
		token, _ := invite["token"].(string)
		if token == "" {
			fail(w, 503, "missing invitation token")
			return true
		}
		invite["invite_url"] = s.cfg.PublicOrigin + "/console/?invite=" + url.QueryEscape(token)
		respond(w, status, invite)
	default:
		respond(w, status, data)
	}
	return true
}

func workspaceError(w http.ResponseWriter, status int, data json.RawMessage) {
	if status >= 400 && status < 500 {
		var api protocol.APIError
		if json.Unmarshal(data, &api) == nil && api.Code != "" {
			respond(w, status, api)
			return
		}
		fail(w, status, "workspace request denied")
		return
	}
	fail(w, 503, "workspace service unavailable")
}

func (s *Server) workspaceQuotas(w http.ResponseWriter, r *http.Request, token, project string) {
	status, team := s.controlJSON(r, "/v1/quotas?scope_kind=project", token, project, nil)
	if status != 200 || team == nil {
		workspaceError(w, status, team)
		return
	}
	status, user := s.controlJSON(r, "/v1/quotas?scope_kind=user", token, project, nil)
	if status == 403 || status == 404 {
		user = nil
	} else if status != 200 || user == nil {
		workspaceError(w, status, user)
		return
	}
	respond(w, 200, map[string]json.RawMessage{"project": team, "user": user})
}
