package control

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const nodeLeaseTTL = 30 * time.Second

func (s *Server) currentNodeLease(id string) (protocol.NodeLease, error) {
	l, err := get[protocol.NodeLease](s.store.db, "node-lease", id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return l, databaseUnavailable()
	}
	if err == nil && l.Epoch >= 1 {
		s.setNodeLease(id, l)
	}
	if err != nil || l.Epoch < 1 || !s.now().Before(l.ExpiresAt) {
		return l, fail(409, "lease_required", "node must acquire a current execution lease")
	}
	return l, nil
}

func (s *Server) checkNodeLease(n protocol.Node, instance, epoch string) (protocol.NodeLease, error) {
	if n.OwnerKind != "project" {
		return protocol.NodeLease{}, nil
	}
	l, err := s.currentNodeLease(n.ID)
	if err != nil {
		return l, err
	}
	v, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || !protocol.ValidID(instance) || instance != l.InstanceID || v != l.Epoch {
		return l, fail(409, "lease_conflict", "node process does not hold the current execution lease")
	}
	return l, nil
}

func leaseRequestProof(r *http.Request) (string, string) {
	instance, epoch := r.Header.Get("X-Sbx-Node-Instance"), r.Header.Get("X-Sbx-Node-Epoch")
	if instance == "" {
		instance = r.URL.Query().Get("instance_id")
	}
	if epoch == "" {
		epoch = r.URL.Query().Get("lease_epoch")
	}
	return instance, epoch
}

func (s *Server) acquireNodeLease(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.node.OwnerKind != "project" {
		return fail(409, "legacy_identity", "legacy nodes retain their existing execution protocol")
	}
	var req protocol.NodeLeaseRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if !protocol.ValidID(req.InstanceID) {
		return fail(400, "invalid_instance", "valid node process instance ID required")
	}
	l, err := get[protocol.NodeLease](s.store.db, "node-lease", a.node.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	active := err == nil && s.now().Before(l.ExpiresAt)
	if active && l.InstanceID != req.InstanceID {
		return fail(409, "lease_conflict", "another node process holds the execution lease; preserve its identity and wait for reconciliation")
	}
	n := *a.node
	changed := !active
	if changed {
		h, err := loadHandover(s.store.db, n)
		if err != nil {
			return err
		}
		if h.InstanceID == req.InstanceID {
			return leaseConflict()
		}
		l.Epoch++
		l.InstanceID = req.InstanceID
		n.AccessVerifiedAt, n.AccessLeaseEpoch = time.Time{}, 0
		// A new process must report its own listener before a grant can be issued.
		n.Address, n.PeerKey = "", ""
	}
	l.ExpiresAt = s.now().Add(nodeLeaseTTL)
	if err := s.tx(func(tx *storeTx) error {
		if err := put(tx, "node-lease", n.ID, l); err != nil {
			return err
		}
		if !changed {
			return nil
		}
		if err := put(tx, "node", n.ID, n); err != nil {
			return err
		}
		if err := s.invalidateNodeGrants(tx, n); err != nil {
			return err
		}
		return s.audit(tx, n.ID, "node.lease.acquire", n.ID)
	}); err != nil {
		return err
	}
	s.setNodeLease(n.ID, l)
	if changed {
		s.evictNodeSSHReports(n.ID)
		for id, entry := range s.listeningPorts {
			if entry.nodeID == n.ID {
				delete(s.listeningPorts, id)
			}
		}
	}
	write(w, 200, l)
	return nil
}

func (s *Server) nodeAdmissionReady(n protocol.Node) error {
	if n.OwnerKind != "project" {
		return nil
	}
	if held, err := s.handoverActive(n); err != nil {
		return err
	} else if held {
		return fail(409, "node_draining", "node handover in progress")
	}
	if !s.online(n) || n.Limits == nil || n.Status == nil || n.Status.Phase != "ready" || s.now().Sub(n.Status.CheckedAt) > nodeLeaseTTL || n.Status.CheckedAt.After(s.now().Add(time.Second)) {
		return fail(409, "node_not_ready", "target node runtime and capacity checks are not ready")
	}
	l, err := s.currentNodeLease(n.ID)
	if err != nil {
		return err
	}
	if n.AccessVerifiedAt.IsZero() || n.AccessLeaseEpoch != l.Epoch {
		return fail(409, "node_access_unverified", "verify the node connection from the console before creating or starting a VM")
	}
	return nil
}

func (s *Server) nodeAdminAction(w http.ResponseWriter, r *http.Request, a actor) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/nodes/"), "/")
	if len(parts) != 2 || !protocol.ValidID(parts[0]) || (parts[1] != "probe-grants" && parts[1] != "probe-results") {
		return fail(404, "not_found", "endpoint not found")
	}
	n, err := get[protocol.Node](s.store.db, "node", parts[0])
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if err != nil || n.Project != a.project {
		return fail(404, "not_found", "node not found")
	}
	if err := s.nodeEligible(n); err != nil {
		return err
	}
	if n.OwnerKind != "project" {
		return fail(409, "legacy_identity", "legacy nodes use existing sandbox connection checks")
	}
	l, err := s.currentNodeLease(n.ID)
	if err != nil {
		return err
	}
	if !s.online(n) {
		return fail(409, "node_offline", "node has no current transport listener")
	}
	if parts[1] == "probe-results" {
		var req protocol.NodeProbeResultRequest
		if err := read(r, &req); err != nil {
			return err
		}
		g, err := get[protocol.Grant](s.store.db, "grant", req.GrantID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if err != nil || g.Action != "node-probe" || g.Actor != a.subject || g.Project != n.Project || g.TargetNodeID != n.ID || g.TargetLeaseEpoch != l.Epoch || g.ProbeNonce != req.Nonce || !s.now().Before(g.ExpiresAt) || g.IssuedAt.After(s.now()) {
			return fail(403, "invalid_probe", "current matching node probe grant required")
		}
		_, err = get[string](s.store.db, "revoked-grant", g.ID)
		if err == nil {
			return fail(403, "invalid_probe", "probe grant is revoked")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		n.AccessVerifiedAt, n.AccessLeaseEpoch = s.now(), l.Epoch
		if err := s.tx(func(tx *storeTx) error {
			if err := put(tx, "node", n.ID, n); err != nil {
				return err
			}
			return s.audit(tx, a.subject, "node.probe.verified", n.ID)
		}); err != nil {
			return err
		}
		write(w, 200, publicNode(n))
		return nil
	}
	var req protocol.NodeProbeRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if !transport.ValidPeerKey(req.SourcePeerKey) || !protocol.ValidID(req.Nonce) {
		return fail(400, "invalid_request", "valid peer key and probe nonce required")
	}
	revision, err := policyRevision(s.store.db)
	if err != nil {
		return err
	}
	now := s.now()
	g := protocol.Grant{ID: protocol.NewID("grant"), Actor: a.subject, Project: n.Project, SourcePeerKey: req.SourcePeerKey, TargetNodeID: n.ID, TargetLeaseEpoch: l.Epoch, Action: "node-probe", ProbeNonce: req.Nonce, PolicyRevision: revision, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}
	signed, err := authz.Sign(s.grantKey, g)
	if err != nil {
		return err
	}
	if err := s.tx(func(tx *storeTx) error {
		if err := put(tx, "grant", g.ID, g); err != nil {
			return err
		}
		return s.audit(tx, a.subject, "node.probe.issue", n.ID)
	}); err != nil {
		return err
	}
	write(w, 201, protocol.Connection{Address: n.Address, Grant: signed})
	return nil
}

func validateNodeStatus(status protocol.NodeStatus, approved *protocol.NodeLimits) error {
	if !cleanLabel(status.Reason, 512) || !cleanLabel(status.AgentVersion, 128) || (status.Platform != "darwin" && status.Platform != "linux") || (status.Arch != "arm64" && status.Arch != "amd64") || len(status.Environments) > 64 {
		return fail(400, "invalid_status", "invalid node runtime status")
	}
	switch status.Phase {
	case "initializing", "preparing", "ready", "notready", "blocked", "busy", "failed":
	default:
		return fail(400, "invalid_status", "invalid node runtime phase")
	}
	if err := status.Limits.Validate(); err != nil {
		return fail(400, "invalid_status", "invalid node resource limits")
	}
	if approved != nil && (status.Limits.MaxVCPU > approved.MaxVCPU || status.Limits.MaxMemoryMiB > approved.MaxMemoryMiB || status.Limits.MaxDiskGiB > approved.MaxDiskGiB || status.Limits.MaxVMs > approved.MaxVMs || status.Limits.MinFreeDiskGiB < approved.MinFreeDiskGiB ||
		status.Limits.VMLimits != approved.VMLimits.Intersect(status.Limits.VMLimits)) {
		return fail(400, "invalid_status", "node limits cannot exceed the approved allocation")
	}
	c := status.Capacity
	if c.TotalVCPU < 0 || c.TotalMemoryMiB < 0 || c.AllocatedVCPU < 0 || c.AllocatedMemoryMiB < 0 || c.ReservedVCPU < 0 || c.ReservedMemoryMiB < 0 || c.DiskFreeBytes < 0 || c.ManagedDiskBytes < 0 || c.CommittedDiskBytes < 0 || c.ReservedDiskBytes < 0 || c.RunningVMs < 0 || c.ReservedVMs < 0 {
		return fail(400, "invalid_status", "node capacity must not be negative")
	}
	if status.Phase == "ready" && len(status.Environments) == 0 {
		return fail(400, "invalid_status", "ready node must have an approved environment")
	}
	for _, env := range status.Environments {
		if !protocol.ValidID(env.ID) || env.Arch != status.Arch || !validDigest(env.ImageSHA256) || env.Image == "" || len(env.Image) > 8192 || len(env.HelperPath) > 4096 {
			return fail(400, "invalid_status", "invalid node environment")
		}
	}
	return validateTopology(status.NodeCapabilities)
}

func (s *Server) invalidateNodeGrants(tx *storeTx, n protocol.Node) error {
	grants, err := list[protocol.Grant](tx, "grant")
	if err != nil {
		return err
	}
	for _, g := range grants {
		if (g.TargetNodeID == n.ID || g.SourceNodeID == n.ID) && s.now().Before(g.ExpiresAt) {
			if err := s.revokeGrant(tx, g.ID); err != nil {
				return err
			}
		}
	}
	if err := bumpPolicy(tx); err != nil {
		return err
	}
	s.revocations.MarkTx(tx)
	return nil
}
