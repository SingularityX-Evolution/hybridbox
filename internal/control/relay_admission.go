package control

import (
	"net/http"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

// Admission does not register a peer or replace per-service grants. DERP must
// independently prove possession of the caller-supplied node public key.
func (s *Server) relayAdmission(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		NodePublic string `json:"node_public"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	if !transport.ValidPeerKey(req.NodePublic) {
		return fail(400, "invalid_peer", "valid relay node public key required")
	}
	objects, err := listKinds(s.store.db, "node", "grant", "revoked-grant")
	if err != nil {
		return databaseUnavailable()
	}
	nodes, err := decodeKind[protocol.Node](objects, "node")
	if err != nil {
		return databaseUnavailable()
	}
	byID := make(map[string]protocol.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
		if n.PeerKey != req.NodePublic {
			continue
		}
		allowed, err := s.relayNodeAllowed(n, 0)
		if err != nil {
			return err
		}
		if allowed {
			write(w, 200, map[string]bool{"allow": true})
			return nil
		}
	}
	grants, err := decodeKind[protocol.Grant](objects, "grant")
	if err != nil {
		return databaseUnavailable()
	}
	revoked, err := decodeKind[string](objects, "revoked-grant")
	if err != nil {
		return databaseUnavailable()
	}
	revokedIDs := make(map[string]bool, len(revoked))
	for _, id := range revoked {
		revokedIDs[id] = true
	}
	for _, g := range grants {
		if g.SourcePeerKey != req.NodePublic || g.Project != s.cfg.Project || revokedIDs[g.ID] || !s.now().Before(g.ExpiresAt) || g.IssuedAt.After(s.now()) {
			continue
		}
		role, err := s.memberRole(g.Actor)
		if err != nil {
			return err
		}
		if role != "owner" && role != "operator" {
			continue
		}
		target, ok := byID[g.TargetNodeID]
		if !ok || (target.OwnerKind == "project" && g.TargetLeaseEpoch < 1) {
			continue
		}
		allowed, err := s.relayNodeAllowed(target, g.TargetLeaseEpoch)
		if err != nil {
			return err
		}
		if !allowed {
			continue
		}
		if g.SourceNodeID != "" {
			source, ok := byID[g.SourceNodeID]
			if !ok || source.PeerKey != req.NodePublic || (source.OwnerKind == "project" && g.SourceLeaseEpoch < 1) {
				continue
			}
			allowed, err := s.relayNodeAllowed(source, g.SourceLeaseEpoch)
			if err != nil {
				return err
			}
			if !allowed {
				continue
			}
		}
		if g.Action != "node-probe" && g.Action != "exec" && g.Action != "connect" {
			continue
		}
		write(w, 200, map[string]bool{"allow": true})
		return nil
	}
	write(w, 200, map[string]bool{"allow": false})
	return nil
}

func (s *Server) relayNodeAllowed(n protocol.Node, epoch int64) (bool, error) {
	if !s.online(n) {
		return false, nil
	}
	if err := s.nodeEligible(n); err != nil {
		if e, ok := err.(*apiError); ok && e.status == http.StatusForbidden {
			return false, nil
		}
		return false, err
	}
	if n.OwnerKind == "project" {
		lease, err := s.currentNodeLease(n.ID)
		if err != nil {
			if e, ok := err.(*apiError); ok && e.status == http.StatusConflict {
				return false, nil
			}
			return false, err
		}
		if epoch != 0 && epoch != lease.Epoch {
			return false, nil
		}
	}
	return true, nil
}
