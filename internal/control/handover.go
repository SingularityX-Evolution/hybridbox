package control

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

// One bounded record per node, including the idempotency receipt. Expiry is
// checked on read, so losing the supervisor cannot strand a permanent cordon.
type nodeHandover struct {
	protocol.PlannedRelease
	Expires       time.Time
	CooldownUntil time.Time
	ProbeAttempt  string
	ProbeCount    int
	Transport     bool
	ProbeEpoch    int64
	ProbeID       string
	Verified      int64
}

const (
	handoverTTL                 = 3 * time.Minute // admission only, not a recovery deadline
	handoverCooldown            = 30 * time.Second
	maxConcurrentHandoverProbes = 4
)

func handoverThrottled(w http.ResponseWriter) error {
	w.Header().Set("Retry-After", "1")
	return fail(429, "handover_throttled", "retry node handover later")
}

func idleSandboxState(state string) bool {
	switch state {
	case "", "absent", "stopped", "deleted":
		return true
	}
	return false
}

var attemptPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,96}$")

func loadHandover(q querier, n protocol.Node) (nodeHandover, error) {
	h, err := get[nodeHandover](q, "node-handover", n.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nodeHandover{}, nil
	}
	if err != nil || h.NodeID != n.ID || h.Project != n.Project {
		return nodeHandover{}, databaseUnavailable()
	}
	return h, nil
}
func (s *Server) handoverActive(n protocol.Node) (bool, error) {
	h, err := loadHandover(s.store.db, n)
	return s.now().Before(h.Expires), err
}
func leaseConflict() error { return fail(409, "lease_conflict", "node lease or handover changed") }
func validateHandover(r *http.Request, n protocol.Node, b protocol.Handover) error {
	projects := r.Header.Values("X-HBX-Project")
	if n.OwnerKind != "project" || b.NodeID != n.ID || b.Project != n.Project || len(projects) > 1 || len(projects) == 1 && projects[0] != n.Project {
		return fail(403, "handover_denied", "project device required")
	}
	if !protocol.ValidID(b.InstanceID) || b.LeaseEpoch < 1 || !attemptPattern.MatchString(b.AttemptID) {
		return leaseConflict()
	}
	return nil
}

func (s *Server) plannedRelease(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.PlannedRelease
	if e := read(r, &req); e != nil {
		return e
	}
	n := *a.node
	if e := validateHandover(r, n, req.Handover); e != nil {
		return e
	}
	if !attemptPattern.MatchString(req.Nonce) {
		return fail(400, "invalid_nonce", "handover nonce required")
	}
	var released protocol.NodeLease
	err := s.tx(func(tx *storeTx) error {
		h, err := loadHandover(tx, n)
		if err != nil {
			return err
		}
		if h.PlannedRelease == req {
			return nil
		}
		if err := guardRelease(tx, n, req.RollbackRequest, s.now()); err != nil {
			return err
		}
		if h.AttemptID == req.AttemptID || h.Nonce == req.Nonce {
			return leaseConflict()
		}
		var raw []byte
		if err = tx.QueryRow("SELECT data FROM objects WHERE kind='node-lease' AND id=$1", n.ID).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
			return leaseConflict()
		}
		if err != nil || json.Unmarshal(raw, &released) != nil {
			return databaseUnavailable()
		}
		if released.InstanceID != req.InstanceID || released.Epoch != req.LeaseEpoch || !s.now().Before(released.ExpiresAt) {
			return leaseConflict()
		}
		if s.now().Before(h.CooldownUntil) {
			return handoverThrottled(w)
		}
		if s.now().Before(h.Expires) {
			return leaseConflict()
		}
		sandboxes, err := list[protocol.Sandbox](tx, "sandbox")
		if err != nil {
			return err
		}
		for _, b := range sandboxes {
			if b.NodeID == n.ID && (!idleSandboxState(b.Desired) || !idleSandboxState(b.Observed)) {
				return fail(409, "node_busy", "node has active sandboxes")
			}
		}
		// Cover the race between the last commands response and entry into this
		// transaction. Never discard pending, deferred or outcome-unknown work.
		ops, err := list[queuedOperation](tx, "operation")
		if err != nil {
			return err
		}
		for _, op := range ops {
			if op.NodeID == n.ID && (op.State == "running" || op.State == "pending" || op.State == "unknown") {
				return fail(409, "node_busy", "unsettled operation")
			}
		}
		if n.Status != nil && (n.Status.Capacity.RunningVMs != 0 || n.Status.Capacity.ReservedVMs != 0) {
			return fail(409, "node_busy", "node capacity is in use")
		}
		released.ExpiresAt = s.now()
		data, err := json.Marshal(released)
		if err != nil {
			return err
		}
		result, err := tx.Exec("UPDATE objects SET data=$1 WHERE kind='node-lease' AND id=$2 AND data=$3", data, n.ID, raw)
		if err != nil {
			return err
		}
		if rows, err := result.RowsAffected(); err != nil || rows != 1 {
			return leaseConflict()
		}
		hadTransport := n.Address != "" || n.PeerKey != ""
		n.Address, n.PeerKey, n.AccessLeaseEpoch, n.AccessVerifiedAt = "", "", 0, time.Time{}
		if err = put(tx, "node", n.ID, n); err != nil {
			return err
		}
		if err = put(tx, "node-handover", n.ID, nodeHandover{PlannedRelease: req, Transport: hadTransport, CooldownUntil: s.now().Add(handoverCooldown), Expires: s.now().Add(handoverTTL)}); err != nil {
			return err
		}
		if err = s.invalidateNodeGrants(tx, n); err != nil {
			return err
		}
		return s.audit(tx, n.ID, "node.lease.release", n.ID)
	})
	if err != nil {
		return err
	}
	if released.Epoch != 0 {
		s.setNodeLease(n.ID, released)
		s.evictNodeSSHReports(n.ID)
		for id, e := range s.listeningPorts {
			if e.nodeID == n.ID {
				delete(s.listeningPorts, id)
			}
		}
	}
	write(w, 200, req)
	return nil
}

// The HTTP caller never sees the grant or chooses the challenge, source
// identity or dial target. Only a fresh encrypted transport connection to
// the reported peer can return the nonce. The ephemeral source key and
// grant are discarded after one try, even on timeout.
func (s *Server) handoverHealth(w http.ResponseWriter, r *http.Request, a actor) error {
	var b protocol.Handover
	if e := read(r, &b); e != nil {
		return e
	}
	n := *a.node
	if err := validateHandover(r, n, b); err != nil {
		return err
	}
	h, err := loadHandover(s.store.db, n)
	if err != nil {
		return err
	}
	l, err := s.currentNodeLease(n.ID)
	if err != nil {
		return err
	}
	// A reboot may outlast the admission hold, or the child may never
	// have delivered release. In both cases require the current live holder.
	// Preserve the original release receipt and cooldown during recovery.
	if b.InstanceID != l.InstanceID || b.LeaseEpoch != l.Epoch || h.InstanceID == b.InstanceID || l.Epoch <= h.LeaseEpoch ||
		h.AttemptID != b.AttemptID && s.now().Before(h.Expires) {
		return leaseConflict()
	}
	if h.NodeID == "" {
		h.NodeID, h.Project = n.ID, n.Project
	}
	if h.ProbeEpoch == l.Epoch && h.ProbeAttempt != "" && h.ProbeAttempt != b.AttemptID {
		return leaseConflict()
	}
	if r.URL.Path == "/v1/nodes/self/lease/ready" {
		// A failed or incomplete probe cannot be bypassed by dropping the
		// advertised listener. Only lifecycle-only nodes may skip verification.
		needsProbe := h.AttemptID == b.AttemptID && h.Transport || h.ProbeEpoch == l.Epoch || n.Address != "" || n.PeerKey != ""
		if needsProbe && (h.Verified != l.Epoch || n.AccessLeaseEpoch != l.Epoch || n.AccessVerifiedAt.IsZero()) {
			return leaseConflict()
		}
		// The trial checks readiness before sending health evidence. Only
		// the post-commit open command can lift an admission hold.
		if r.URL.Query().Get("check") != "1" && s.now().Before(h.Expires) {
			h.Expires = s.now()
			if err = put(s.store.db, "node-handover", n.ID, h); err != nil {
				return err
			}
		}
		write(w, 200, b)
		return nil
	}
	if h.Verified >= l.Epoch || h.ProbeEpoch > l.Epoch || !s.online(n) || transport.ValidateAddress(n.Address, n.PeerKey) != nil {
		return leaseConflict()
	}
	if s.handoverProbes[n.ID] || len(s.handoverProbes) >= maxConcurrentHandoverProbes {
		return handoverThrottled(w)
	}
	if h.ProbeEpoch != l.Epoch {
		h.ProbeCount = 0
	}
	if h.ProbeCount >= protocol.MaxHandoverProbes {
		return fail(409, "probe_limit", "node probe attempts exhausted")
	}
	if s.handoverProbes == nil {
		s.handoverProbes = make(map[string]bool)
	}
	s.handoverProbes[n.ID] = true
	defer delete(s.handoverProbes, n.ID)
	revision, err := policyRevision(s.store.db)
	if err != nil {
		return err
	}
	peer := transport.NewClient(n.Address)
	now := s.now()
	g := protocol.Grant{ID: protocol.NewID("grant"), Actor: protocol.HandoverProbeActor + l.InstanceID, Project: n.Project, TargetNodeID: n.ID, TargetLeaseEpoch: l.Epoch, SourcePeerKey: peer.PeerKey(), Action: "node-probe", ProbeNonce: protocol.NewID("probe"), PolicyRevision: revision, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}
	signed, err := authz.Sign(s.grantKey, g)
	if err != nil {
		peer.Close()
		return err
	}
	h.ProbeID, h.ProbeEpoch, h.ProbeAttempt = g.ID, l.Epoch, b.AttemptID
	h.ProbeCount++
	if err = put(s.store.db, "node-handover", n.ID, h); err != nil {
		peer.Close()
		return err
	}
	// Do not hold the business mutex during network I/O or peer shutdown.
	var result transport.NodeProbeResult
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		defer peer.Close()
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		result, err = peer.Probe(ctx, signed)
	}()
	if err != nil || r.Context().Err() != nil {
		if h.ProbeCount >= protocol.MaxHandoverProbes {
			return fail(409, "probe_limit", "node probe attempts exhausted")
		}
		return fail(503, "probe_unavailable", "transport challenge failed")
	}
	if result.Error != "" || result.Version != protocol.Version || subtle.ConstantTimeCompare([]byte(result.Nonce), []byte(g.ProbeNonce)) != 1 {
		return fail(409, "invalid_probe", "transport challenge failed")
	}
	if err = s.authorizeIdentity(r, &a, b.Project); err != nil {
		return err
	}
	if a.node.Project != b.Project || a.node.OrgID != n.OrgID || a.node.Address != n.Address || a.node.PeerKey != n.PeerKey {
		return leaseConflict()
	}
	err = s.tx(func(tx *storeTx) error {
		latest, err := loadHandover(tx, n)
		if err != nil {
			return err
		}
		current, err := get[protocol.NodeLease](tx, "node-lease", n.ID)
		if err != nil {
			return err
		}
		if latest != h || current.InstanceID != b.InstanceID || current.Epoch != b.LeaseEpoch || !s.now().Before(current.ExpiresAt) || !s.now().Before(g.ExpiresAt) {
			return leaseConflict()
		}
		h.ProbeID, h.Verified = "", current.Epoch
		if err = put(tx, "node-handover", n.ID, h); err != nil {
			return err
		}
		a.node.AccessVerifiedAt, a.node.AccessLeaseEpoch = s.now(), current.Epoch
		if err = put(tx, "node", n.ID, *a.node); err != nil {
			return err
		}
		return s.audit(tx, n.ID, "node.handover.verified", n.ID)
	})
	if err != nil {
		return err
	}
	write(w, 200, b)
	return nil
}
