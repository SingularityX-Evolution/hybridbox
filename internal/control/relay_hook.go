package control

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func init() {
	newTransportRelayHook = func(s *Server) transportRelayHook {
		return &relayHook{s: s}
	}
}

type relayHook struct {
	s *Server
}

const (
	relayObservedStateReported   = "reported"
	relayObservedStateUnreported = "unreported"
)

// relayPolicy stores the control-plane desired relay configuration for a
// project. By default STUNEnabled is false to match the m1-contracts edge
// relay default until an owner explicitly configures STUN. Note that
// desired_policy records desired intent only: runtime enforcement of
// force_derp_relay is currently unsupported on tailcat@v0.7.0 (which fails
// closed on ForceDERPOnly).
type relayPolicy struct {
	Project        string    `json:"project"`
	STUNEnabled    bool      `json:"stun_enabled"`
	ForceDERPRelay bool      `json:"force_derp_relay"`
	Configured     bool      `json:"configured"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

type relayPolicyUpdate struct {
	STUNEnabled    *bool `json:"stun_enabled"`
	ForceDERPRelay *bool `json:"force_derp_relay"`
}

type relayPathCounts struct {
	Total      int `json:"total"`
	Online     int `json:"online"`
	Reported   int `json:"reported"`
	Unreported int `json:"unreported"`
	P2PDirect  int `json:"p2p_direct"`
	DERPRelay  int `json:"derp_relay"`
	Unknown    int `json:"unknown"`
}

// relayNodePathSummary intentionally excludes node Address, PeerKey, and any
// raw candidate endpoints so status responses remain strictly redacted.
type relayNodePathSummary struct {
	NodeID        string                        `json:"node_id"`
	Name          string                        `json:"name"`
	Online        bool                          `json:"online"`
	ObservedState string                        `json:"observed_state"`
	TransportPath *protocol.TransportPathStatus `json:"transport_path,omitempty"`
}

// relayStatusSummary cleanly separates the control-plane desired_policy
// (persisted operator intent; force_derp_relay enforcement is not yet supported
// by the tailcat@v0.7.0 runtime) from observed_nodes reported by enrolled nodes.
type relayStatusSummary struct {
	Project       string                 `json:"project"`
	DesiredPolicy relayPolicy            `json:"desired_policy"`
	Counts        relayPathCounts        `json:"counts"`
	ObservedNodes []relayNodePathSummary `json:"observed_nodes"`
	ObservedAt    time.Time              `json:"observed_at"`
}

type relayAdminStatus struct {
	relayStatusSummary
	ActiveGrants int `json:"active_grants"`
}

// RelayAdmissionExtra keeps /v1/relay-admission strictly fail-closed: only
// enrolled eligible nodes and valid active grants are admitted.
func (h *relayHook) RelayAdmissionExtra(querier, string) (bool, bool, error) {
	return false, false, nil
}

func (h *relayHook) HandleRelayAdminRoute(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	switch r.URL.Path {
	case "/v1/relay/status":
		return true, h.handleStatus(w, r, a)
	case "/v1/relay-admin/status":
		return true, h.handleAdminStatus(w, r, a)
	case "/v1/relay-admin/policy":
		return true, h.handleAdminPolicy(w, r, a)
	default:
		return false, nil
	}
}

func (h *relayHook) authorizeProjectMember(a actor) error {
	if a.node != nil || a.relayReporter {
		return fail(403, "forbidden", "user identity required")
	}
	if a.role != "owner" && a.role != "operator" && a.role != "viewer" {
		return fail(403, "forbidden", "project membership required")
	}
	allowed, err := h.s.tenant.AllowsProject(h.s.store.db, a, a.project)
	if err != nil {
		return err
	}
	if !allowed {
		return fail(403, "forbidden", "project membership required")
	}
	return nil
}

func (h *relayHook) loadPolicy(q querier, project string) (relayPolicy, error) {
	p, err := get[relayPolicy](q, "relay-policy", project)
	if errors.Is(err, sql.ErrNoRows) {
		return relayPolicy{
			Project:        project,
			STUNEnabled:    false,
			ForceDERPRelay: false,
			Configured:     false,
		}, nil
	}
	if err != nil {
		return relayPolicy{}, databaseUnavailable()
	}
	p.Project = project
	return p, nil
}

func (h *relayHook) buildSummary(a actor, policy relayPolicy) (relayStatusSummary, error) {
	nodes, err := list[protocol.Node](h.s.store.db, "node")
	if err != nil {
		return relayStatusSummary{}, databaseUnavailable()
	}
	summary := relayStatusSummary{
		Project:       a.project,
		DesiredPolicy: policy,
		ObservedNodes: []relayNodePathSummary{},
		ObservedAt:    h.s.now().UTC(),
	}
	for _, n := range nodes {
		allowed, err := h.s.allowsProject(a, n.Project)
		if err != nil {
			return relayStatusSummary{}, err
		}
		if !allowed {
			continue
		}
		summary.Counts.Total++
		online := h.s.online(n)
		if online {
			summary.Counts.Online++
		}
		nodeSummary := relayNodePathSummary{
			NodeID:        n.ID,
			Name:          n.Name,
			Online:        online,
			ObservedState: relayObservedStateUnreported,
		}
		if n.Status != nil && n.Status.TransportPath != nil && n.Status.TransportPath.Validate() == nil {
			tp := *n.Status.TransportPath
			tp.FallbackReason = transport.SanitizeFallbackReason(tp.FallbackReason)
			nodeSummary.ObservedState = relayObservedStateReported
			nodeSummary.TransportPath = &tp
			summary.Counts.Reported++
			switch tp.Kind {
			case protocol.TransportPathP2PDirect:
				summary.Counts.P2PDirect++
			case protocol.TransportPathDERPRelay:
				summary.Counts.DERPRelay++
			default:
				summary.Counts.Unknown++
			}
		} else {
			summary.Counts.Unreported++
			summary.Counts.Unknown++
		}
		summary.ObservedNodes = append(summary.ObservedNodes, nodeSummary)
	}
	return summary, nil
}

func (h *relayHook) handleStatus(w http.ResponseWriter, r *http.Request, a actor) error {
	if err := h.authorizeProjectMember(a); err != nil {
		return err
	}
	if r.Method != http.MethodGet {
		return fail(405, "method", "unsupported method")
	}
	policy, err := h.loadPolicy(h.s.store.db, a.project)
	if err != nil {
		return err
	}
	summary, err := h.buildSummary(a, policy)
	if err != nil {
		return err
	}
	write(w, 200, summary)
	return nil
}

func (h *relayHook) handleAdminStatus(w http.ResponseWriter, r *http.Request, a actor) error {
	if err := h.authorizeProjectMember(a); err != nil {
		return err
	}
	if err := requireOwner(a); err != nil {
		return err
	}
	if r.Method != http.MethodGet {
		return fail(405, "method", "unsupported method")
	}
	policy, err := h.loadPolicy(h.s.store.db, a.project)
	if err != nil {
		return err
	}
	summary, err := h.buildSummary(a, policy)
	if err != nil {
		return err
	}
	objects, err := listKinds(h.s.store.db, "grant", "revoked-grant")
	if err != nil {
		return databaseUnavailable()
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
	now := h.s.now()
	activeGrants := 0
	for _, g := range grants {
		if !h.s.inProject(a, g.Project) {
			continue
		}
		if revokedIDs[g.ID] || !now.Before(g.ExpiresAt) || g.IssuedAt.After(now) {
			continue
		}
		activeGrants++
	}
	write(w, 200, relayAdminStatus{
		relayStatusSummary: summary,
		ActiveGrants:       activeGrants,
	})
	return nil
}

func (h *relayHook) handleAdminPolicy(w http.ResponseWriter, r *http.Request, a actor) error {
	if err := h.authorizeProjectMember(a); err != nil {
		return err
	}
	if err := requireOwner(a); err != nil {
		return err
	}
	switch r.Method {
	case http.MethodGet:
		policy, err := h.loadPolicy(h.s.store.db, a.project)
		if err != nil {
			return err
		}
		write(w, 200, policy)
		return nil
	case http.MethodPost, http.MethodPut:
		var req relayPolicyUpdate
		if err := read(r, &req); err != nil {
			return err
		}
		if req.STUNEnabled == nil && req.ForceDERPRelay == nil {
			return fail(400, "invalid_request", "stun_enabled or force_derp_relay required")
		}
		var updated relayPolicy
		if err := h.s.tx(func(tx *storeTx) error {
			policy, err := h.loadPolicy(tx, a.project)
			if err != nil {
				return err
			}
			if req.ForceDERPRelay != nil {
				policy.ForceDERPRelay = *req.ForceDERPRelay
				if policy.ForceDERPRelay && req.STUNEnabled == nil {
					policy.STUNEnabled = false
				}
			}
			if req.STUNEnabled != nil {
				policy.STUNEnabled = *req.STUNEnabled
			}
			if policy.ForceDERPRelay && policy.STUNEnabled {
				return fail(400, "invalid_request", "force_derp_relay requires stun_enabled to be false")
			}
			policy.Project = a.project
			policy.Configured = true
			policy.UpdatedBy = a.subject
			policy.UpdatedAt = h.s.now().UTC()
			if err := put(tx, "relay-policy", a.project, policy); err != nil {
				return err
			}
			if err := bumpPolicy(tx); err != nil {
				return err
			}
			if err := h.s.audit(tx, a.subject, "relay.policy.update", a.project); err != nil {
				return err
			}
			updated = policy
			return nil
		}); err != nil {
			return err
		}
		write(w, 200, updated)
		return nil
	default:
		return fail(405, "method", "unsupported method")
	}
}
