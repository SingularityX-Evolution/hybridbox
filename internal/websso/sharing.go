package websso

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Sharing routes use the browser's verified user token. The control service
// remains authoritative for both instance ownership and recipient membership.
func (s *Server) sharing(w http.ResponseWriter, r *http.Request, v *session, project string) bool {
	path := r.URL.Path
	isMembers := path == "/api/members"
	if !isMembers && !(strings.HasPrefix(path, "/api/sandboxes/") && strings.Contains(path, "/shares")) {
		return false
	}
	if r.URL.RawQuery != "" || r.URL.EscapedPath() != path {
		fail(w, 400, "invalid sharing path")
		return true
	}
	if isMembers {
		if r.Method != http.MethodGet {
			fail(w, 405, "GET required")
			return true
		}
	} else {
		parts := strings.Split(strings.TrimPrefix(path, "/api/sandboxes/"), "/")
		if len(parts) < 2 || !protocol.ValidID(parts[0]) || parts[1] != "shares" || len(parts) > 3 || len(parts) == 3 && parts[2] != "revoke" {
			fail(w, 404, "sharing endpoint not found")
			return true
		}
		if r.Method != http.MethodPost && (r.Method != http.MethodGet || len(parts) == 3) {
			fail(w, 405, "unsupported sharing method")
			return true
		}
	}
	s.proxyControlJSON(w, r, "/v1/"+strings.TrimPrefix(path, "/api/"), s.token(v), project)
	return true
}

// The cached file transport peer is not an authorization cache. Each explicit
// file request rechecks instance use before reusing its existing grant.
func (s *Server) checkSandboxUse(ctx context.Context, token, project, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.ControlURL+"/v1/sandboxes/"+id+"/access", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", project)
	res, err := s.controlClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 404 {
		return errDenied
	}
	if res.StatusCode != http.StatusOK {
		return errors.New("sandbox policy unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	var access struct {
		View bool `json:"view"`
		Use  bool `json:"use"`
	}
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &access) != nil {
		return errors.New("sandbox policy invalid")
	}
	if !access.View || !access.Use {
		return errDenied
	}
	return nil
}
