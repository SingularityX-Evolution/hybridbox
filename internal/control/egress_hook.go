package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type creatorPolicy struct{ s *Server }

func init() { newEgressPolicyHook = func(s *Server) egressPolicyHook { return creatorPolicy{s} } }

var daemonName = regexp.MustCompile(`^[\p{L}\p{N} ._()-]{1,80}$`)

type daemonLease struct {
	Streaming  bool     `json:"streaming,omitempty"`
	OS         string   `json:"os,omitempty"`
	Arch       string   `json:"arch,omitempty"`
	Features   []string `json:"features,omitempty"`
	InstanceID string   `json:"instance_id"`
	Epoch      int64    `json:"epoch"`
	ProxyKind  string   `json:"proxy_kind"`
}

func egressDenied() error { return fail(403, "egress_denied", "creator egress unavailable") }

func (h creatorPolicy) live(n protocol.Node, l daemonLease) bool {
	if l.Streaming {
		c := h.s.creators[n.ID]
		return c != nil && !c.closed.Load() && c.epoch == l.Epoch && c.instance == l.InstanceID && time.Since(c.seen) < protocol.CreatorSessionTimeout && !n.Revoked && n.Address != "" && n.PeerKey != "" && n.Role == protocol.NodeRoleEgressOnly && n.ComputeQuota != nil && *n.ComputeQuota == 0
	}
	age := h.s.now().Sub(n.LastSeen)
	return n.Role == protocol.NodeRoleEgressOnly && n.ComputeQuota != nil && *n.ComputeQuota == 0 && h.s.online(n) && age >= 0 && age < egress.NodeTimeout
}

func (h creatorPolicy) ValidateEgressPolicy(q querier, a actor, b protocol.Sandbox) error {
	if err := verifyLocality(q, b); err != nil {
		return err
	}
	p := b.NetworkPolicy
	if p == nil || !p.EgressMode.Tunnel() {
		return nil
	}
	if p.Validate() != nil || !h.s.inProject(a, b.Project) || b.NodeID == p.EgressNodeID || b.TrustedLab {
		return egressDenied()
	}
	// Firecracker translates these flags directly to host NAT rules, before
	// guest proxy setup. Never admit a policy with an independent host route.
	if b.Runtime != "mac-vz" && (p.AllowPublicInternet || len(p.L4Allowlist) > 0) {
		return fail(400, "unsafe_egress", "use proxy_public_web instead of host routing")
	}
	n, err := get[protocol.Node](q, "node", p.EgressNodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if n.Project != b.Project || n.Revoked || n.Role != protocol.NodeRoleEgressOnly || n.ComputeQuota == nil || *n.ComputeQuota != 0 || n.ID != p.EgressNodeID || !h.s.inProject(a, n.Project) {
		return egressDenied()
	}
	if p.EgressMode == protocol.EgressModeRelay {
		if err := h.validateRelay(q, n, b); err != nil {
			return err
		}
	} else if n.Owner != b.Owner || n.OwnerKind == "project" {
		return egressDenied()
	}
	if p.ProxyPublicWeb {
		l, err := get[daemonLease](q, "egress-session", n.ID)
		if p.Locality != nil && (err != nil || !slices.Contains(l.Features, "locality_v1")) {
			return egressDenied()
		}
		if err != nil || !slices.Contains(l.Features, "proxy_public_web") {
			return fail(409, "egress_daemon_outdated", "upgrade hbx daemon for proxy_public_web")
		}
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
		b.NetworkPolicy == nil || !b.NetworkPolicy.EgressMode.Tunnel() ||
		b.NetworkPolicy.EgressNodeID != g.TargetNodeID {
		return egressDenied()
	}
	target, err := get[protocol.Node](q, "node", g.TargetNodeID)
	if err != nil {
		return egressDenied()
	}
	if h.ValidateEgressPolicy(q, actor{project: g.Project}, b) != nil {
		return egressDenied()
	}
	lease, err := get[daemonLease](q, "egress-session", g.TargetNodeID)
	if err != nil || !h.live(target, lease) || lease.Epoch < 1 || lease.Epoch != g.TargetLeaseEpoch {
		return egressDenied()
	}
	if target.OwnerKind == "project" {
		l, err := get[protocol.NodeLease](q, "node-lease", target.ID)
		if err != nil || l.InstanceID != lease.InstanceID || !now.Before(l.ExpiresAt) {
			return egressDenied()
		}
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
	case "POST /v1/egress/set":
		return true, h.migrate(w, r, a)
	case "POST /v1/egress/profiles":
		return true, h.profile(w, r, a)
	case "POST /v1/egress/profiles/material":
		return true, h.material(w, r, a)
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
	} else if h.live(n, l) {
		state = "connected"
	}
	mode := protocol.EgressModeCreator
	if n.OwnerKind == "project" {
		mode = protocol.EgressModeRelay
	}
	return egress.NodeStatus{Name: n.Name, OS: l.OS, Arch: l.Arch, Features: l.Features,
		NodeID: n.ID, Role: n.Role, ComputeQuota: 0,
		Status: protocol.EgressTunnelStatus{Mode: mode, State: state, UpdatedAt: n.LastSeen, ProxyKind: l.ProxyKind},
	}
}

// Use the catalog snapshot under the server lock. A persisted streaming
// lease alone never proves that its WebSocket is still connected.
func (h creatorPolicy) onlineCreators(a actor, objects []storedObject) ([]string, error) {
	ids := []string{}
	if a.node != nil || a.subject == "" {
		return ids, nil
	}
	leases := make(map[string]daemonLease)
	for _, o := range objects {
		if o.kind == "egress-session" {
			var l daemonLease
			if err := json.Unmarshal(o.data, &l); err != nil {
				return nil, err
			}
			leases[o.id] = l
		}
	}
	nodes, err := decodeKind[protocol.Node](objects, "node")
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.Role != protocol.NodeRoleEgressOnly || n.Owner != a.subject || n.OwnerKind == "project" || !h.s.inProject(a, n.Project) {
			continue
		}
		if l, ok := leases[n.ID]; ok && h.live(n, l) && slices.Contains(l.Features, "proxy_public_web") {
			ids = append(ids, n.ID)
		}
	}
	return ids, nil
}

func (h creatorPolicy) nodes(w http.ResponseWriter, a actor) error {
	if a.node != nil {
		if !h.managed(*a.node) {
			return egressDenied()
		}
		write(w, 200, egress.Directory{GrantPublicKey: h.s.publicKey()})
		return nil
	}
	db := h.s.store.db
	nodes, err := list[protocol.Node](db, "node")
	if err != nil {
		return databaseUnavailable()
	}
	out := egress.Directory{CreatorSession: true, GrantPublicKey: h.s.publicKey(), Nodes: []egress.NodeStatus{}}
	for _, n := range nodes {
		if n.Role != protocol.NodeRoleEgressOnly || !h.s.inProject(a, n.Project) || (n.Owner != a.subject && !h.managed(n)) {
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
	managed := a.node != nil
	if managed && (!h.managed(*a.node) || !h.proof(r, *a.node)) || !managed && a.role != "owner" && a.role != "operator" {
		return egressDenied()
	}
	var req egress.Registration
	if err := read(r, &req); err != nil {
		return err
	}
	return h.registerNode(w, r, a, req, nil)
}

func (h creatorPolicy) registerNode(w http.ResponseWriter, r *http.Request, a actor, req egress.Registration, stream *creatorSession) error {
	managed := a.node != nil
	status := protocol.EgressTunnelStatus{ProxyKind: req.ProxyKind}
	if (req.Name != "" && !daemonName.MatchString(req.Name)) || (req.OS != "" && (!protocol.ValidID(req.OS) || len(req.OS) > 24)) || (req.Arch != "" && (!protocol.ValidID(req.Arch) || len(req.Arch) > 24)) || len(req.Features) > 2 || len(req.Features) > 0 && req.Features[0] != "proxy_public_web" || len(req.Features) == 2 && (!managed || req.Features[1] != "locality_v1") || !protocol.ValidID(req.NodeID) || !protocol.ValidID(req.InstanceID) ||
		req.Role != protocol.NodeRoleEgressOnly || req.ComputeQuota != 0 ||
		req.ProxyKind == "" || status.Validate() != nil || len(req.Address) > 16384 ||
		transport.ValidateAddress(req.Address, req.PeerKey) != nil {
		return fail(400, "invalid_egress_node", "invalid egress registration")
	}
	if managed != (req.ProxyKind == "managed") {
		return egressDenied()
	}
	if managed {
		instance, _ := leaseRequestProof(r)
		if req.NodeID != a.node.ID || req.InstanceID != instance {
			return egressDenied()
		}
	}
	var epoch int64
	var out egress.NodeStatus
	started := time.Now()
	err := h.s.tx(func(tx *storeTx) error {
		n, err := get[protocol.Node](tx, "node", req.NodeID)
		var l daemonLease
		switch {
		case managed:
			if err != nil || !h.managed(n) || n.Revoked || n.Project != a.project {
				return egressDenied()
			}
			if n.Role != protocol.NodeRoleEgressOnly || n.PeerKey == "" {
				boxes, err := list[protocol.Sandbox](tx, "sandbox")
				if err != nil {
					return err
				}
				for _, b := range boxes {
					if b.NodeID == n.ID {
						return egressDenied()
					}
				}
				nodes, err := list[protocol.Node](tx, "node")
				if err != nil {
					return err
				}
				for _, other := range nodes {
					if other.ID != n.ID && other.PeerKey == req.PeerKey {
						return egressDenied()
					}
				}
				n.Role, n.ComputeQuota, n.PeerKey = protocol.NodeRoleEgressOnly, new(int), req.PeerKey
				n.Status = nil
				n.Capabilities = nil
				if err = h.s.audit(tx, n.ID, "egress.managed", n.ID); err != nil {
					return err
				}
			}
			if n.PeerKey != req.PeerKey {
				return egressDenied()
			}
			l, err = get[daemonLease](tx, "egress-session", n.ID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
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
			if n.OwnerKind == "project" || n.ID != req.NodeID || n.Revoked || n.Role != protocol.NodeRoleEgressOnly ||
				n.Owner != a.subject || n.Project != a.project || n.PeerKey != req.PeerKey || n.ComputeQuota == nil || *n.ComputeQuota != 0 {
				return egressDenied()
			}
			l, err = get[daemonLease](tx, "egress-session", n.ID)
			if err != nil {
				return err
			}
			if h.live(n, l) && (l.InstanceID != req.InstanceID || l.Streaming != (stream != nil)) {
				return fail(409, "egress_busy", "creator already connected")
			}
		}
		if req.Name != "" {
			n.Name = req.Name
		}
		if stream != nil || l.Streaming || l.OS != req.OS || l.Arch != req.Arch || !slices.Equal(l.Features, req.Features) || !h.live(n, l) || l.InstanceID != req.InstanceID || req.Address != n.Address || req.ProxyKind != l.ProxyKind {
			l.OS, l.Arch, l.Features = req.OS, req.Arch, req.Features
			l.Streaming = stream != nil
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
		epoch = l.Epoch
		out = h.status(n, l)
		diag.Record(r.Context(), "transaction", started, nil, 0)
		return nil
	})
	if err != nil {
		return err
	}
	diag.Record(r.Context(), "commit", started, nil, 0)
	h.s.cancelCreator(req.NodeID)
	if stream != nil {
		stream.epoch = epoch
		stream.seen = time.Now()
		stream.status = out
		stream.status.Status.State = "connected"
		if h.s.creators == nil {
			h.s.creators = make(map[string]*creatorSession)
		}
		h.s.creators[req.NodeID] = stream
		return nil
	}
	if h.s.componentEnabled() {
		w.Header().Set("X-HBX-Egress-Epoch", strconv.FormatInt(epoch, 10))
	}
	started = time.Now()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	writeErr := json.NewEncoder(w).Encode(out)
	diag.Record(r.Context(), "response_write", started, writeErr, 0)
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
	var issued protocol.Grant
	var stream *creatorSession
	err = h.s.tx(func(tx *storeTx) error {
		b, err := get[protocol.Sandbox](tx, "sandbox", req.SandboxID)
		if err != nil || b.Project != a.project || b.NodeID != a.node.ID || b.Generation != req.Generation || b.NetworkPolicy == nil || b.NetworkPolicy.EgressNodeID != req.NodeID {
			return egressDenied()
		}
		n, err := get[protocol.Node](tx, "node", req.NodeID)
		if err != nil {
			return egressDenied()
		}
		target, err := get[daemonLease](tx, "egress-session", n.ID)
		if err != nil {
			return egressDenied()
		}
		if !h.live(n, target) {
			// Only the bound compute node may distinguish an offline creator
			// from a revoked or otherwise disallowed route.
			if b.NetworkPolicy.EgressMode == protocol.EgressModeCreator && !b.AccessRevoked && b.Desired == "running" &&
				h.ValidateEgressPolicy(tx, a, b) == nil {
				return fail(503, "creator_daemon_offline", "creator daemon is offline")
			}
			return egressDenied()
		}
		// Disconnect clears the address even when the registration is valid.
		if transport.ValidateAddress(n.Address, n.PeerKey) != nil {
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
		if target.Streaming {
			stream, issued = h.s.creators[n.ID], g
		}
		return h.s.audit(tx, b.Owner, "egress.grant", g.ID)
	})
	if err != nil {
		return err
	}
	if stream != nil {
		stream.trackGrant(issued)
		if stream.closed.Load() {
			return egressDenied()
		}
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
	managed := a.node != nil && h.managed(*a.node)
	if managed && (a.node.ID != req.NodeID || a.node.Role != protocol.NodeRoleEgressOnly || !h.proof(r, *a.node)) {
		return egressDenied()
	}
	if a.node != nil && !managed {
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
	if err != nil || (!managed && b.Owner != a.subject) || b.Project != a.project || b.AccessRevoked || b.Desired != "running" ||
		b.NetworkPolicy == nil || !b.NetworkPolicy.EgressMode.Tunnel() || managed != (b.NetworkPolicy.EgressMode == protocol.EgressModeRelay) || b.NetworkPolicy.EgressNodeID != req.NodeID || h.ValidateEgressPolicy(db, a, b) != nil {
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
	var revoked protocol.Grant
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
					if err = h.s.revokeGrant(tx, g.ID); err != nil {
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
			if err = h.s.revokeGrant(tx, id); err != nil {
				return err
			}
			revoked = g
		}
		if err := bumpPolicy(tx); err != nil {
			return err
		}
		return h.s.audit(tx, a.subject, "egress.revoke", id)
	})
	if err != nil {
		return err
	}
	if req.NodeID != "" {
		h.s.cancelCreator(req.NodeID)
	} else if c := h.s.creators[revoked.TargetNodeID]; c != nil && c.epoch == revoked.TargetLeaseEpoch {
		delete(c.grants, revoked.ID)
	}
	write(w, 200, map[string]bool{"revoked": true})
	return nil
}
