package websso

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type nodeProbeClient interface {
	PeerKey() string
	SetAddress(string)
	Probe(context.Context, protocol.SignedGrant) (transport.NodeProbeResult, error)
	Close() error
}

func (s *Server) privateNodeProbe(w http.ResponseWriter, r *http.Request, v *session, identity Identity) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/nodes/") || !strings.HasSuffix(r.URL.Path, "/probe") {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/nodes/"), "/probe")
	if r.Method != http.MethodPost || !protocol.ValidID(id) || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		fail(w, 400, "invalid node probe request")
		return true
	}
	if identity.Role != "owner" {
		fail(w, 403, "只有项目管理员可以检查节点接入")
		return true
	}
	var body map[string]any
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	if d.Decode(&body) != nil || body == nil || len(body) != 0 || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "node probe does not accept connection parameters")
		return true
	}
	s.mu.Lock()
	if s.nodeProbes >= 4 {
		s.mu.Unlock()
		fail(w, 429, "正在检查其他节点连接，请稍后重试")
		return true
	}
	s.nodeProbes++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.nodeProbes--; s.mu.Unlock() }()
	deadline := s.now().Add(15 * time.Second)
	if v.expires.Before(deadline) {
		deadline = v.expires
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	if err := s.probeNode(ctx, v.token, identity, id); err != nil {
		fail(w, 503, "未能完成到节点的授权连接，请检查目标机器网络与 relay 后重试")
		return true
	}
	respond(w, 200, map[string]any{"ok": true, "checked_at": s.now()})
	return true
}

func (s *Server) onboardingPost(ctx context.Context, token, project, path string, body, result any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControlURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", project)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.controlClient.Do(req)
	if err != nil {
		return errors.New("node control request unavailable")
	}
	defer res.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(res.Body, 32769))
	if err != nil || len(raw) > 32768 || res.StatusCode < 200 || res.StatusCode >= 300 {
		return errors.New("node control request rejected")
	}
	if result != nil && json.Unmarshal(raw, result) != nil {
		return errors.New("invalid node control result")
	}
	return nil
}

func (s *Server) probeNode(ctx context.Context, token string, identity Identity, nodeID string) error {
	var peer nodeProbeClient
	if s.newNodeProbe != nil {
		peer = s.newNodeProbe()
	} else {
		peer = transport.NewClient("")
	}
	defer peer.Close()
	nonce := protocol.NewID("probe")
	var connection protocol.Connection
	if err := s.onboardingPost(ctx, token, identity.Project, "/v1/nodes/"+nodeID+"/probe-grants", protocol.NodeProbeRequest{SourcePeerKey: peer.PeerKey(), Nonce: nonce}, &connection); err != nil {
		return err
	}
	var grant protocol.Grant
	payload, err := base64.RawURLEncoding.DecodeString(connection.Grant.Payload)
	if err != nil || json.Unmarshal(payload, &grant) != nil || grant.Actor != identity.Subject || grant.Project != identity.Project || grant.TargetNodeID != nodeID || grant.SourcePeerKey != peer.PeerKey() || grant.ProbeNonce != nonce || grant.Action != "node-probe" || grant.TargetLeaseEpoch < 1 || grant.SourceLeaseEpoch != 0 || grant.TargetSandboxID != "" || grant.SourceSandboxID != "" || grant.SourceNodeID != "" || grant.ServiceID != "" || grant.LinkID != "" || grant.TargetGeneration != 0 || grant.SourceGeneration != 0 || !protocol.ValidID(grant.ID) || grant.PolicyRevision < 1 || grant.IssuedAt.After(s.now().Add(5*time.Second)) || !s.now().Before(grant.ExpiresAt) || !grant.ExpiresAt.After(grant.IssuedAt) || grant.ExpiresAt.Sub(grant.IssuedAt) > 15*time.Second {
		return errors.New("node probe grant mismatch")
	}
	peer.SetAddress(connection.Address)
	probeCtx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	result, err := peer.Probe(probeCtx, connection.Grant)
	if err != nil || result.Nonce != nonce || result.Version != protocol.Version || result.Error != "" {
		return errors.New("node probe challenge mismatch")
	}
	return s.onboardingPost(probeCtx, token, identity.Project, "/v1/nodes/"+nodeID+"/probe-results", protocol.NodeProbeResultRequest{GrantID: grant.ID, Nonce: nonce}, nil)
}
