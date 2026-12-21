package control

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type creatorPolicy struct{ s *Server }

func init() { newEgressPolicyHook = func(s *Server) egressPolicyHook { return creatorPolicy{s} } }

type daemonLease struct {
	InstanceID string `json:"instance_id"`
	Epoch      int64  `json:"epoch"`
	ProxyKind  string `json:"proxy_kind"`
}

func egressDenied() error { return fail(403, "egress_denied", "creator egress unavailable") }

func (h creatorPolicy) live(n protocol.Node) bool {
	age := h.s.now().Sub(n.LastSeen)
	return n.Role == protocol.NodeRoleEgressOnly && n.ComputeQuota != nil && *n.ComputeQuota == 0 && h.s.online(n) && age >= 0 && age < egress.NodeTimeout
}

func (h creatorPolicy) ValidateEgressPolicy(q querier, a actor, b protocol.Sandbox) error {
	p := b.NetworkPolicy
	if p == nil || p.EgressMode != protocol.EgressModeCreator {
		return nil
	}
	if p.Validate() != nil || !h.s.inProject(a, b.Project) || b.NodeID == p.EgressNodeID || b.TrustedLab {
		return egressDenied()
	}
	// Firecracker translates these flags directly to host NAT rules, before
	// guest proxy setup. Never admit a policy with an independent host route.
	if b.Runtime != "mac-vz" && (p.AllowPublicInternet || len(p.L4Allowlist) > 0) {
		return fail(400, "unsafe_egress", "runtime cannot isolate creator egress")
	}
	n, err := get[protocol.Node](q, "node", p.EgressNodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if !h.live(n) || n.ID != p.EgressNodeID || !h.s.inProject(a, n.Project) || n.Owner != b.Owner || n.OwnerKind == "project" {
		return egressDenied()
	}
	return nil
}

func (h creatorPolicy) AllowEgressGrant(q querier, g protocol.Grant) error {
	now := h.s.now()
	if g.Action != "egress" || !protocol.ValidID(g.ID) || !protocol.ValidID(g.Project) ||
		!protocol.ValidID(g.SourceNodeID) || !protocol.ValidID(g.TargetNodeID) ||
		!protocol.ValidID(g.TargetSandboxID) || g.TargetGeneration < 1 ||
		g.ServiceID != "" || g.LinkID != "" || g.SourceSandboxID != "" ||
		g.SourceGeneration != 0 || g.ProbeNonce != "" || g.IssuedAt.After(now) ||
		!now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > authz.MaxGrantTTL {
		return egressDenied()
	}
	stored, err := get[protocol.Grant](q, "grant", g.ID)
	if err != nil || stored != g {
		return egressDenied()
	}
	if _, err = get[string](q, "revoked-grant", g.ID); !errors.Is(err, sql.ErrNoRows) {
		return egressDenied()
	}
	active, err := h.s.tenant.ProjectActive(q, g.Project)
	if err != nil || !active {
		return egressDenied()
	}
	role, err := h.s.tenant.MemberRole(q, g.Project, g.Actor)
	if err != nil || (role != "owner" && role != "operator") {
		return egressDenied()
	}
	b, err := get[protocol.Sandbox](q, "sandbox", g.TargetSandboxID)
	if err != nil || b.ID != g.TargetSandboxID || b.Project != g.Project ||
		b.NodeID != g.SourceNodeID || b.Generation != g.TargetGeneration || b.Desired != "running" || b.AccessRevoked ||
		b.Owner != g.Actor ||
		b.NetworkPolicy == nil || b.NetworkPolicy.EgressMode != protocol.EgressModeCreator ||
		b.NetworkPolicy.EgressNodeID != g.TargetNodeID {
		return egressDenied()
	}
	if h.ValidateEgressPolicy(q, actor{project: g.Project}, b) != nil {
		return egressDenied()
	}
	lease, err := get[daemonLease](q, "egress-session", g.TargetNodeID)
	if err != nil || lease.Epoch < 1 || lease.Epoch != g.TargetLeaseEpoch {
		return egressDenied()
	}
	src, err := get[protocol.Node](q, "node", g.SourceNodeID)
	if err != nil || src.ID != g.SourceNodeID || h.s.projectOf(src.Project) != g.Project ||
		src.Role == protocol.NodeRoleEgressOnly || !h.s.online(src) || src.PeerKey != g.SourcePeerKey || !transport.ValidPeerKey(src.PeerKey) {
		return egressDenied()
	}
	if src.OwnerKind == "project" {
		l, err := get[protocol.NodeLease](q, "node-lease", src.ID)
		if err != nil || src.Owner != g.Project || l.Epoch < 1 || l.Epoch != g.SourceLeaseEpoch || !now.Before(l.ExpiresAt) {
			return egressDenied()
		}
	} else {
		role, err := h.s.tenant.MemberRole(q, g.Project, src.Owner)
		if err != nil || role == "" || g.SourceLeaseEpoch != 0 || (src.OwnerKind != "" && src.OwnerKind != "legacy_member") {
			return egressDenied()
		}
	}
	return nil
}

func (h creatorPolicy) HandleEgressRoute(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/egress/nodes":
		return true, h.nodes(w, a)
	case "POST /v1/egress/nodes":
		return true, h.register(w, r, a)
	case "POST /v1/egress/grants":
		return true, h.issue(w, r, a)
	case "POST /v1/egress/grants/check":
		return true, h.check(w, r, a)
	case "POST /v1/egress/revoke":
		return true, h.revoke(w, r, a)
	}
	return false, nil
}

func (h creatorPolicy) status(n protocol.Node, l daemonLease) egress.NodeStatus {
	state := "disconnected"
	if n.Revoked {
		state = "revoked"
	} else if h.live(n) {
		state = "connected"
	}
	return egress.NodeStatus{
		NodeID: n.ID, Role: n.Role, ComputeQuota: 0,
		Status: protocol.EgressTunnelStatus{Mode: protocol.EgressModeCreator, State: state, UpdatedAt: n.LastSeen, ProxyKind: l.ProxyKind},
	}
}
func (h creatorPolicy) nodes(w http.ResponseWriter, a actor) error {
	if a.node != nil {
		return egressDenied()
	}
	db := h.s.store.db
	nodes, err := list[protocol.Node](db, "node")
	if err != nil {
		return databaseUnavailable()
	}
	out := egress.Directory{GrantPublicKey: h.s.publicKey(), Nodes: []egress.NodeStatus{}}
	for _, n := range nodes {
		if n.Role != protocol.NodeRoleEgressOnly || !h.s.inProject(a, n.Project) || !canRead(a, n.Owner) {
			continue
		}
		l, err := get[daemonLease](db, "egress-session", n.ID)
		if err != nil {
			return databaseUnavailable()
		}
		out.Nodes = append(out.Nodes, h.status(n, l))
	}
	write(w, 200, out)
	return nil
}

func (h creatorPolicy) register(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.node != nil || (a.role != "owner" && a.role != "operator") {
		return egressDenied()
	}
	var req egress.Registration
	if err := read(r, &req); err != nil {
		return err
	}
	status := protocol.EgressTunnelStatus{ProxyKind: req.ProxyKind}
	if !protocol.ValidID(req.NodeID) || !protocol.ValidID(req.InstanceID) ||
		req.Role != protocol.NodeRoleEgressOnly || req.ComputeQuota != 0 ||
		req.ProxyKind == "" || status.Validate() != nil || len(req.Address) > 16384 ||
		transport.ValidateAddress(req.Address, req.PeerKey) != nil {
		return fail(400, "invalid_egress_node", "invalid egress registration")
	}
	var out egress.NodeStatus
	err := h.s.tx(func(tx *storeTx) error {
		n, err := get[protocol.Node](tx, "node", req.NodeID)
		var l daemonLease
		switch {
		case errors.Is(err, sql.ErrNoRows):
			nodes, err := list[protocol.Node](tx, "node")
			if err != nil {
				return err
			}
			for _, other := range nodes {
				if other.PeerKey == req.PeerKey {
					return egressDenied()
				}
			}
			n = protocol.Node{ID: req.NodeID, Name: req.NodeID, Project: a.project, OrgID: a.orgID, Owner: a.subject, Role: req.Role, ComputeQuota: new(int), PeerKey: req.PeerKey}
			if err = h.s.audit(tx, a.subject, "egress.register", n.ID); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if n.ID != req.NodeID || n.Revoked || n.Role != protocol.NodeRoleEgressOnly ||
				n.Owner != a.subject || n.Project != a.project || n.PeerKey != req.PeerKey || n.ComputeQuota == nil || *n.ComputeQuota != 0 {
				return egressDenied()
			}
			l, err = get[daemonLease](tx, "egress-session", n.ID)
			if err != nil {
				return err
			}
			if h.live(n) && l.InstanceID != req.InstanceID {
				return fail(409, "egress_busy", "creator already connected")
			}
		}
		if !h.live(n) || l.InstanceID != req.InstanceID || req.Address != n.Address || req.ProxyKind != l.ProxyKind {
			l.Epoch++
			l.InstanceID, l.ProxyKind = req.InstanceID, req.ProxyKind
			if err = put(tx, "egress-session", n.ID, l); err != nil {
				return err
			}
		}
		n.Address, n.LastSeen = req.Address, h.s.now().UTC()
		if err = put(tx, "node", n.ID, n); err != nil {
			return err
		}
		out = h.status(n, l)
		return nil
	})
	if err != nil {
		return err
	}
	write(w, 200, out)
	return nil
}

func (h creatorPolicy) issue(w http.ResponseWriter, r *http.Request, a actor) error {
	var req egress.GrantRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if a.node == nil || a.node.Role == protocol.NodeRoleEgressOnly || req.SourcePeerKey != a.node.PeerKey || !protocol.ValidID(req.SandboxID) || !protocol.ValidID(req.NodeID) || req.Generation < 1 {
		return egressDenied()
	}
	instance, epoch := leaseRequestProof(r)
	source, err := h.s.checkNodeLease(*a.node, instance, epoch)
	if err != nil {
		return err
	}
	var conn protocol.Connection
	err = h.s.tx(func(tx *storeTx) error {
		b, err := get[protocol.Sandbox](tx, "sandbox", req.SandboxID)
		if err != nil || b.Project != a.project || b.NodeID != a.node.ID || b.Generation != req.Generation || b.NetworkPolicy == nil || b.NetworkPolicy.EgressNodeID != req.NodeID {
			return egressDenied()
		}
		n, err := get[protocol.Node](tx, "node", req.NodeID)
		if err != nil || transport.ValidateAddress(n.Address, n.PeerKey) != nil {
			return egressDenied()
		}
		target, err := get[daemonLease](tx, "egress-session", n.ID)
		if err != nil {
			return egressDenied()
		}
		rev, err := policyRevision(tx)
		if err != nil {
			return err
		}
		now := h.s.now().UTC()
		g := protocol.Grant{
			ID: protocol.NewID("grant"), Actor: b.Owner, Project: b.Project, Action: "egress",
			SourcePeerKey: req.SourcePeerKey, SourceNodeID: a.node.ID, SourceLeaseEpoch: source.Epoch,
			TargetNodeID: n.ID, TargetLeaseEpoch: target.Epoch,
			TargetSandboxID: b.ID, TargetGeneration: b.Generation,
			IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute), PolicyRevision: rev,
		}
		if err := put(tx, "grant", g.ID, g); err != nil {
			return err
		}
		if err := h.AllowEgressGrant(tx, g); err != nil {
			return err
		}
		conn.Address = n.Address
		conn.Grant, err = authz.Sign(h.s.grantKey, g)
		if err != nil {
			return err
		}
		return h.s.audit(tx, b.Owner, "egress.grant", g.ID)
	})
	if err != nil {
		return err
	}
	write(w, 201, conn)
	return nil
}

func (h creatorPolicy) check(w http.ResponseWriter, r *http.Request, a actor) error {
	var req egress.CheckRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if a.role == "viewer" || !protocol.ValidID(req.NodeID) || !protocol.ValidID(req.SandboxID) {
		return egressDenied()
	}
	db := h.s.store.db
	if a.node != nil {
		// Only the bound compute identity may recheck its own active grant.
		// Do not grant devices the creator's sandbox lookup capability.
		if !protocol.ValidID(req.GrantID) || a.node.Role == protocol.NodeRoleEgressOnly {
			return egressDenied()
		}
		g, err := get[protocol.Grant](db, "grant", req.GrantID)
		if err != nil || g.Project != a.project || g.SourceNodeID != a.node.ID ||
			g.SourcePeerKey != a.node.PeerKey || g.TargetNodeID != req.NodeID || g.TargetSandboxID != req.SandboxID {
			return egressDenied()
		}
		instance, epoch := leaseRequestProof(r)
		lease, err := h.s.checkNodeLease(*a.node, instance, epoch)
		if err != nil || lease.Epoch != g.SourceLeaseEpoch || h.AllowEgressGrant(db, g) != nil {
			return egressDenied()
		}
		write(w, 200, egress.CheckResult{Grant: g})
		return nil
	}
	b, err := get[protocol.Sandbox](db, "sandbox", req.SandboxID)
	if err != nil || b.Owner != a.subject || b.Project != a.project || b.AccessRevoked || b.Desired != "running" ||
		b.NetworkPolicy == nil || b.NetworkPolicy.EgressMode != protocol.EgressModeCreator || b.NetworkPolicy.EgressNodeID != req.NodeID || h.ValidateEgressPolicy(db, a, b) != nil {
		return egressDenied()
	}
	// Omit workloads, mounts, images and unrelated sandbox configuration.
	out := egress.CheckResult{Sandbox: protocol.Sandbox{
		ID: b.ID, Project: b.Project, Owner: b.Owner, NodeID: b.NodeID,
		Generation: b.Generation, Desired: b.Desired, NetworkPolicy: b.NetworkPolicy,
	}}
	if req.GrantID != "" {
		g, err := get[protocol.Grant](db, "grant", req.GrantID)
		if err != nil || g.TargetSandboxID != b.ID || g.TargetNodeID != req.NodeID || h.AllowEgressGrant(db, g) != nil {
			return egressDenied()
		}
		out.Grant = g
	}
	write(w, 200, out)
	return nil
}

func (h creatorPolicy) revoke(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		NodeID  string `json:"node_id"`
		GrantID string `json:"grant_id"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	if a.node != nil || a.role == "viewer" || (req.NodeID == "") == (req.GrantID == "") {
		return egressDenied()
	}
	err := h.s.tx(func(tx *storeTx) error {
		id := req.NodeID
		if id != "" {
			n, err := get[protocol.Node](tx, "node", id)
			if err != nil || n.Role != protocol.NodeRoleEgressOnly || !h.s.inProject(a, n.Project) || !canWrite(a, n.Owner) {
				return egressDenied()
			}
			n.Revoked = true
			if err = put(tx, "node", n.ID, n); err != nil {
				return err
			}
			// Publish to the compute nodes in the same commit, even if the
			// revoked daemon deliberately ignores its authorization checks.
			grants, err := list[protocol.Grant](tx, "grant")
			if err != nil {
				return err
			}
			now := h.s.now()
			for _, g := range grants {
				if g.Action == "egress" && h.s.inProject(a, g.Project) && g.TargetNodeID == n.ID && now.Before(g.ExpiresAt) {
					if err = put(tx, "revoked-grant", g.ID, g.ID); err != nil {
						return err
					}
				}
			}
		} else {
			id = req.GrantID
			g, err := get[protocol.Grant](tx, "grant", id)
			if err != nil || g.Action != "egress" || g.Project != a.project || !canWrite(a, g.Actor) {
				return egressDenied()
			}
			if err = put(tx, "revoked-grant", id, id); err != nil {
				return err
			}
		}
		if err := bumpPolicy(tx); err != nil {
			return err
		}
		return h.s.audit(tx, a.subject, "egress.revoke", id)
	})
	if err != nil {
		return err
	}
	write(w, 200, map[string]bool{"revoked": true})
	return nil
}
