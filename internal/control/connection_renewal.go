package control

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func connectionRenewalPath(path string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/v1/connections/"), "/")
	if !strings.HasPrefix(path, "/v1/connections/") || len(parts) != 2 || parts[1] != "renew" || !protocol.ValidID(parts[0]) {
		return "", false
	}
	return parts[0], true
}

// renewConnection extends authorization for the same direct terminal or
// port-forward transport. It never creates a new grant identity.
func (s *Server) renewConnection(w http.ResponseWriter, r *http.Request, a actor, id string) error {
	if a.node != nil {
		return fail(403, "forbidden", "renewal requires the original user identity")
	}
	var req struct {
		SourcePeerKey string `json:"source_peer_key"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	if !transport.ValidPeerKey(req.SourcePeerKey) {
		return fail(400, "invalid_request", "source peer key required")
	}
	grant, err := get[protocol.Grant](s.store.db, "grant", id)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "connection grant not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	directAction := grant.ValidSSHScope() || (grant.Action == "exec" && grant.TargetPort == 0) ||
		(grant.Action == "port-forward" && grant.TargetPort >= 1 && grant.TargetPort <= 65535 && !protocol.IsReservedGuestPort(grant.TargetPort))
	if grant.ID != id || grant.Actor != a.subject || !s.inProject(a, grant.Project) || grant.SourcePeerKey != req.SourcePeerKey || !directAction || grant.ServiceID != "" || grant.LinkID != "" || grant.SourceNodeID != "" || grant.SourceSandboxID != "" || grant.SourceGeneration != 0 || grant.SourceLeaseEpoch != 0 || grant.ProbeNonce != "" {
		return fail(403, "forbidden", "only the original direct exec, SSH or port-forward grant can be renewed")
	}
	now := s.now()
	if grant.IssuedAt.IsZero() || grant.IssuedAt.After(now) || !now.Before(grant.ExpiresAt) || !grant.ExpiresAt.After(grant.IssuedAt) || grant.ExpiresAt.Sub(grant.IssuedAt) > authz.MaxGrantTTL {
		return fail(403, "grant_expired", "connection grant is not currently valid")
	}
	var revoked int
	err = s.store.db.QueryRow("SELECT 1 FROM objects WHERE kind='revoked-grant' AND id=$1", id).Scan(&revoked)
	if err == nil {
		return fail(403, "access_revoked", "connection grant has been revoked")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	box, err := get[protocol.Sandbox](s.store.db, "sandbox", grant.TargetSandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "sandbox not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	if box.ID != grant.TargetSandboxID || !s.inProject(a, box.Project) || box.NodeID != grant.TargetNodeID || box.Generation != grant.TargetGeneration {
		return fail(409, "stale_connection", "sandbox identity changed; open a new terminal")
	}
	access, err := s.sandboxAccess(s.store.db, a, box)
	if err != nil {
		return err
	}
	if !access.Use {
		return fail(403, "forbidden", "sandbox use permission required")
	}
	if box.AccessRevoked || box.Desired != "running" || box.Observed != "running" || box.Readiness != "ready" {
		return fail(409, "not_ready", "target sandbox is not ready")
	}
	if grant.Action == "port-forward" && protocol.IsBlockedGuestPort(grant.TargetPort, box.NetworkPolicy) {
		return fail(403, "reserved_port", "target port is reserved and cannot be forwarded")
	}
	node, err := get[protocol.Node](s.store.db, "node", grant.TargetNodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if err == nil && !s.inProject(a, node.Project) {
		return fail(404, "not_found", "node not found")
	}
	if err != nil || !s.online(node) {
		return fail(409, "node_offline", "target node unavailable")
	}
	if err := s.nodeEligible(node); err != nil {
		return err
	}
	if node.OwnerKind == "project" {
		lease, err := s.currentNodeLease(node.ID)
		if err != nil {
			return err
		}
		if grant.TargetLeaseEpoch != lease.Epoch {
			return fail(409, "stale_connection", "node execution lease changed; open a new terminal")
		}
	} else if grant.TargetLeaseEpoch != 0 {
		return fail(409, "stale_connection", "node execution identity changed; open a new terminal")
	}
	if grant.Action == protocol.ActionSSHTunnel {
		binding, e := s.sshBinding(box, grant.Actor)
		if e != nil {
			return e
		}
		if !matchesSSH(grant, binding, node.PeerKey) {
			return fail(403, "ssh_stale", "SSH identity changed")
		}
	}
	grant.PolicyRevision, err = policyRevision(s.store.db)
	if err != nil {
		return databaseUnavailable()
	}
	// Recheck after all potentially slow policy reads. An expired lease must
	// never become renewable merely because its request arrived before expiry.
	now = s.now()
	if !now.Before(grant.ExpiresAt) {
		return fail(403, "grant_expired", "connection grant has expired")
	}
	if !now.After(grant.IssuedAt) {
		return fail(409, "renewal_not_advanced", "connection grant clock has not advanced")
	}
	grant.IssuedAt, grant.ExpiresAt = now, now.Add(authz.MaxGrantTTL)
	signed, err := authz.Sign(s.grantKey, grant)
	if err != nil {
		return err
	}
	if err := s.tx(func(tx *storeTx) error {
		if err := put(tx, "grant", id, grant); err != nil {
			return err
		}
		return s.audit(tx, a.subject, "connection.renew", id)
	}); err != nil {
		return err
	}
	write(w, http.StatusOK, signed)
	return nil
}
