package websso

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (s *Server) privateOnboarding(w http.ResponseWriter, r *http.Request, v *session, identity Identity) bool {
	if s.privateNodeProbe(w, r, v, identity) {
		return true
	}
	const prefix = "/api/enrollment-sessions"
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		return false
	}
	if identity.Role != "owner" {
		fail(w, 403, "只有项目管理员可以接入计算节点")
		return true
	}
	if s.onboarding == nil {
		fail(w, 503, "节点安装服务尚未配置，请联系部署管理员")
		return true
	}
	path := strings.TrimPrefix(r.URL.Path, prefix)
	valid := path == "" && r.Method == http.MethodPost
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) >= 1 && protocol.ValidID(parts[0]) {
		valid = len(parts) == 1 && r.Method == http.MethodGet || len(parts) == 2 && (parts[1] == "approve" || parts[1] == "cancel") && r.Method == http.MethodPost
	}
	if !valid || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		fail(w, 404, "enrollment endpoint not found")
		return true
	}
	s.proxyControlJSON(w, r, "/v1/enrollment-sessions"+path, s.token(v), identity.Project)
	return true
}

func (s *Server) proxyControlJSON(w http.ResponseWriter, r *http.Request, path, token, project string) {
	var body []byte
	if r.Method != http.MethodGet {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
		if err != nil || len(body) > 64<<10 || !json.Valid(body) {
			fail(w, 400, "bounded JSON body required")
			return
		}
		if path == "/v1/enrollment-sessions" {
			var create protocol.EnrollmentSessionRequest
			d := json.NewDecoder(bytes.NewReader(body))
			d.DisallowUnknownFields()
			if d.Decode(&create) != nil {
				fail(w, 400, "invalid pairing request")
				return
			}
			if create.Project != "" && create.Project != project {
				fail(w, 403, "wrong project")
				return
			}
			create.Project = project
			body, err = json.Marshal(create)
			if err != nil {
				fail(w, 400, "invalid pairing request")
				return
			}
		}
	}
	status, response := s.controlJSON(r, path, token, project, body)
	if response == nil {
		fail(w, 503, "控制面请求未完成，请刷新核对实际状态")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(response)
}

// Only gateway-supplied credentials and a verified project cross this boundary.
func (s *Server) controlJSON(r *http.Request, path, token, project string, body []byte) (int, json.RawMessage) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, s.cfg.ControlURL+path, bytes.NewReader(body))
	if err != nil {
		return 503, nil
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-HBX-Project", project)
	}
	res, err := s.controlClient.Do(req)
	if err != nil {
		return 503, nil
	}
	defer res.Body.Close()
	response, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil || len(response) > 1<<20 || !json.Valid(response) {
		return res.StatusCode, nil
	}
	return res.StatusCode, response
}
