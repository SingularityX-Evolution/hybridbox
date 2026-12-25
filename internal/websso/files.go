package websso

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guestfiles"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const (
	fileRequestTimeout = 20 * time.Second
	fileDialTimeout    = 10 * time.Second
)

type fileClient interface {
	Exec(context.Context, protocol.ExecRequest) (protocol.ExecResult, error)
	Close() error
}

type fileDialer func(context.Context, string, Identity, string) (fileClient, time.Time, error)

type filePeer struct {
	client        fileClient
	identity      Identity
	expires, used time.Time
	timer         *time.Timer
	once          sync.Once
}

func (p *filePeer) close() {
	p.once.Do(func() {
		if p.timer != nil {
			p.timer.Stop()
		}
		_ = p.client.Close()
	})
}

// File peers cache a short-lived capability, never identity decisions or data.
// Every HTTP request still passes live control identity verification, and every
// Exec is reauthorized by the node against policy, expiry and target generation.
func (s *Server) cancelFiles(v *session) {
	s.mu.Lock()
	cancel, peers := v.fileCancel, v.files
	v.fileCancel, v.files = nil, nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, peer := range peers {
		peer.close()
	}
}

func (s *Server) discardFilePeer(v *session, id string, peer *filePeer) {
	s.mu.Lock()
	if v.files[id] == peer {
		delete(v.files, id)
	}
	s.mu.Unlock()
	peer.close()
}

func validFilePath(path string) bool {
	if len(path) > 2048 || strings.ContainsRune(path, '\x00') {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return false
		}
	}
	return path == "/workspace" || strings.HasPrefix(path, "/workspace/") || path == "/data" || strings.HasPrefix(path, "/data/")
}

func (s *Server) files(w http.ResponseWriter, r *http.Request, v *session, identity Identity, identityTime time.Duration) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/sandboxes/"), "/files")
	if r.Method != http.MethodPost {
		fail(w, 405, "POST required")
		return
	}
	if !protocol.ValidID(id) || r.URL.RawQuery != "" {
		fail(w, 400, "invalid file request")
		return
	}
	if identity.Role != "owner" && identity.Role != "operator" {
		fail(w, 403, "企业身份权限已变化或没有文件访问权限，请重新登录")
		return
	}
	body := &struct {
		Path   string `json:"path"`
		Action string `json:"action"`
	}{Path: "/workspace", Action: "list"}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body == nil || decoder.Decode(new(any)) != io.EOF || !validFilePath(body.Path) || (body.Action != "list" && body.Action != "read") {
		fail(w, 400, "只允许读取 /workspace 和 /data 中的安全路径")
		return
	}
	checkCtx, stopCheck := context.WithTimeout(r.Context(), s.terminalPolicy.checkTimeout)
	accessErr := s.checkSandboxUse(checkCtx, v.token, identity.Project, id)
	stopCheck()
	if accessErr != nil {
		s.mu.Lock()
		peer := v.files[id]
		if v.identity != identity {
			peer = nil
		}
		s.mu.Unlock()
		if peer != nil {
			s.discardFilePeer(v, id, peer)
		}
		if errors.Is(accessErr, errDenied) {
			fail(w, 403, "此实例的使用权限已撤销或不足")
		} else {
			fail(w, 503, "暂时无法验证实例权限，请稍后重试")
		}
		return
	}
	deadline := s.now().Add(fileRequestTimeout)
	if v.expires.Before(deadline) {
		deadline = v.expires
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	s.mu.Lock()
	if s.sessions[v.id] != v || !s.now().Before(v.expires) {
		s.mu.Unlock()
		fail(w, 401, "SSO login required")
		return
	}
	if v.identity != identity {
		s.mu.Unlock()
		fail(w, 403, "session binding changed")
		return
	}
	if v.fileBusy {
		s.mu.Unlock()
		fail(w, 429, "正在读取文件，请稍后再试")
		return
	}
	v.fileBusy, v.fileCancel = true, cancel
	s.mu.Unlock()
	defer func() { s.mu.Lock(); v.fileBusy, v.fileCancel = false, nil; s.mu.Unlock() }()

	start := time.Now()
	peer, err := s.filePeer(ctx, v, identity, id)
	grantTime := time.Since(start)
	if err != nil {
		fail(w, 503, "文件连接暂不可用，请检查实例状态后重试")
		return
	}
	execCtx, stopExec := context.WithDeadline(ctx, peer.expires)
	defer stopExec()
	start = time.Now()
	result, err := peer.client.Exec(execCtx, protocol.ExecRequest{Argv: []string{"python3", "-c", guestfiles.Script, body.Path, body.Action}, TimeoutSeconds: 60})
	execTime := time.Since(start)
	w.Header().Set("Server-Timing", fmt.Sprintf("identity;dur=%.1f, file_grant;dur=%.1f, file_exec;dur=%.1f", float64(identityTime.Microseconds())/1000, float64(grantTime.Microseconds())/1000, float64(execTime.Microseconds())/1000))
	if err != nil || execCtx.Err() != nil || result.State != "completed" || result.ExitCode != 0 || len(result.Stdout) > 65536 || len(result.Stderr) > 65536 {
		s.discardFilePeer(v, id, peer)
		fail(w, 503, "未取得完整文件结果；不会自动重试，请检查实例连接")
		return
	}
	var value map[string]any
	if json.Unmarshal(result.Stdout, &value) != nil || value == nil {
		s.discardFilePeer(v, id, peer)
		fail(w, 503, "文件结果无效")
		return
	}
	if code, ok := value["error"].(string); ok {
		message := map[string]string{"not_found": "路径不存在", "not_directory": "路径不是目录", "permission_denied": "当前 guest 用户无权读取", "unsafe_or_unsupported_path": "不支持符号链接、特殊文件或不安全路径", "path_denied": "路径不允许访问"}[code]
		if message == "" {
			message = "文件读取失败"
		}
		status := 400
		if code == "not_found" {
			status = 404
		}
		fail(w, status, message)
		return
	}
	if !validFileResult(value, body.Path, body.Action) {
		s.discardFilePeer(v, id, peer)
		fail(w, 503, "文件结果不完整或路径无效")
		return
	}
	respond(w, 200, value)
}

func validFileResult(value map[string]any, requested, action string) bool {
	canonical := path.Clean(requested)
	root := "/workspace"
	if canonical == "/data" || strings.HasPrefix(canonical, "/data/") {
		root = "/data"
	}
	validSize := func(v any) bool { n, ok := v.(float64); return ok && n >= 0 && n <= 1<<53 && n == float64(int64(n)) }
	validTime := func(v any) bool {
		text, ok := v.(string)
		if !ok {
			return false
		}
		_, err := time.Parse(time.RFC3339Nano, text)
		return err == nil
	}
	roots, ok := value["roots"].([]any)
	if value["path"] != canonical || value["root"] != root || !ok || len(roots) != 2 || roots[0] != "/workspace" || roots[1] != "/data" || !validSize(value["size"]) || !validTime(value["modified"]) {
		return false
	}
	if _, ok := value["truncated"].(bool); !ok {
		return false
	}
	if action == "list" {
		entries, ok := value["entries"].([]any)
		if !ok || len(entries) > 200 {
			return false
		}
		for _, raw := range entries {
			entry, ok := raw.(map[string]any)
			if !ok {
				return false
			}
			name, ok := entry["name"].(string)
			if !ok || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || entry["path"] != canonical+"/"+name || !validSize(entry["size"]) || !validTime(entry["modified"]) {
				return false
			}
			switch entry["type"] {
			case "directory", "file", "symlink", "special":
			default:
				return false
			}
		}
		return true
	}
	text, ok := value["text"].(string)
	binary, bok := value["binary"].(bool)
	return ok && bok && len(text) <= 8192 && (!binary || text == "")
}

func (s *Server) filePeer(ctx context.Context, v *session, identity Identity, id string) (*filePeer, error) {
	var retire []*filePeer
	s.mu.Lock()
	if s.sessions[v.id] != v || ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errors.New("session ended")
	}
	for key, peer := range v.files {
		if !s.now().Before(peer.expires) || peer.identity != identity {
			delete(v.files, key)
			retire = append(retire, peer)
		}
	}
	peer := v.files[id]
	if peer != nil {
		peer.used = s.now()
	}
	s.mu.Unlock()
	for _, old := range retire {
		old.close()
	}
	if peer != nil {
		return peer, nil
	}
	openCtx, stop := context.WithTimeout(ctx, fileDialTimeout)
	client, expires, err := s.dialFiles(openCtx, v.token, identity, id)
	openErr := openCtx.Err()
	stop()
	if err != nil || openErr != nil {
		if client != nil {
			_ = client.Close()
		}
		return nil, errors.New("file connection unavailable")
	}
	if v.expires.Before(expires) {
		expires = v.expires
	}
	if client == nil || ctx.Err() != nil || !s.now().Before(expires) || expires.Sub(s.now()) > 5*time.Minute {
		if client != nil {
			_ = client.Close()
		}
		return nil, errors.New("file connection expired")
	}
	peer = &filePeer{client: client, identity: identity, expires: expires, used: s.now()}
	s.mu.Lock()
	if s.sessions[v.id] != v || ctx.Err() != nil {
		s.mu.Unlock()
		peer.close()
		return nil, errors.New("session ended")
	}
	if v.files == nil {
		v.files = map[string]*filePeer{}
	}
	if len(v.files) >= 2 {
		var oldest string
		for key, p := range v.files {
			if oldest == "" || p.used.Before(v.files[oldest].used) {
				oldest = key
			}
		}
		retire = []*filePeer{v.files[oldest]}
		delete(v.files, oldest)
	} else {
		retire = nil
	}
	v.files[id] = peer
	peer.timer = time.AfterFunc(time.Until(expires), func() { s.discardFilePeer(v, id, peer) })
	s.mu.Unlock()
	for _, old := range retire {
		old.close()
	}
	return peer, nil
}

type grantedFileClient struct {
	client *transport.Client
	grant  protocol.SignedGrant
}

func (c *grantedFileClient) Exec(ctx context.Context, r protocol.ExecRequest) (protocol.ExecResult, error) {
	return c.client.Exec(ctx, c.grant, r)
}
func (c *grantedFileClient) Close() error { return c.client.Close() }

func (s *Server) openFiles(ctx context.Context, token string, identity Identity, id string) (fileClient, time.Time, error) {
	peer := transport.NewClient("")
	success := false
	defer func() {
		if !success {
			_ = peer.Close()
		}
	}()
	raw, _ := json.Marshal(protocol.ConnectionRequest{SandboxID: id, Action: "exec", SourcePeerKey: peer.PeerKey()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControlURL+"/v1/connections", bytes.NewReader(raw))
	if err != nil {
		return nil, time.Time{}, errors.New("file grant unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", identity.Project)
	req.Header.Set("Content-Type", "application/json")
	response, err := s.controlClient.Do(req)
	if err != nil {
		return nil, time.Time{}, errors.New("file grant unavailable")
	}
	defer response.Body.Close()
	var connection protocol.Connection
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
	if response.StatusCode != http.StatusCreated || readErr != nil || len(responseBody) > 32768 || json.Unmarshal(responseBody, &connection) != nil {
		return nil, time.Time{}, errors.New("file grant denied or unavailable")
	}
	var grant protocol.Grant
	payload, err := base64.RawURLEncoding.DecodeString(connection.Grant.Payload)
	if err != nil || json.Unmarshal(payload, &grant) != nil || grant.Actor != identity.Subject || grant.Project != identity.Project || grant.TargetSandboxID != id || grant.SourcePeerKey != peer.PeerKey() || grant.Action != "exec" || grant.ServiceID != "" || grant.LinkID != "" || grant.SourceNodeID != "" || grant.SourceSandboxID != "" || grant.SourceGeneration != 0 || grant.TargetGeneration < 1 || !protocol.ValidID(grant.TargetNodeID) || !protocol.ValidID(grant.ID) || grant.PolicyRevision < 1 || grant.IssuedAt.After(s.now().Add(30*time.Second)) || !s.now().Before(grant.ExpiresAt) || grant.ExpiresAt.Sub(grant.IssuedAt) > 5*time.Minute || !grant.ExpiresAt.After(grant.IssuedAt) {
		return nil, time.Time{}, errors.New("file grant mismatch")
	}
	peer.SetAddress(connection.Address)
	success = true
	return &grantedFileClient{client: peer, grant: connection.Grant}, grant.ExpiresAt, nil
}
