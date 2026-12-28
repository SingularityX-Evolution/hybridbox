package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	jsonv2 "github.com/go-json-experiment/json"
)

const componentKind = "component-status"

func loadUpdatePolicy(path string) (*component.Policy, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (256<<10)+1))
	var p component.Policy
	// Reject duplicate, misspelled, case-folded and unrecognized fields.
	if err != nil || len(raw) > 256<<10 || jsonv2.Unmarshal(raw, &p, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, errors.New("invalid update policy JSON")
	}
	if err = p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Server) componentEnabled() bool { return s.updates != nil && s.updates.ComponentStatusV1 }

func componentID(project, node, role string) string {
	// All three parts are validated IDs or fixed enum values.
	return project + "/" + node + "/" + role
}

var bootIDPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func digestOrUnknown(v string) bool {
	return v == "" || v == component.Unknown || component.ValidDigest(v)
}

func validComponent(v *component.Status) bool {
	if !protocol.ValidID(v.NodeID) || !slices.Contains([]string{"agent", "daemon", "host_helper", "guest_helper"}, v.Role) ||
		!component.Platform(v.OS, v.Arch) || !v.Build.Normalize() || !digestOrUnknown(v.ArtifactSHA256) ||
		v.ReleaseSeq < 0 || v.LeaseEpoch < 0 || v.NodeLeaseEpoch < 0 || v.InstanceID != "" && !protocol.ValidID(v.InstanceID) ||
		v.EffectiveMode != "" && !v.EffectiveMode.Valid() || v.ActiveStreams < 0 || v.InflightOps < 0 ||
		!slices.Contains([]string{"", "idle", "observing", "checking", "draining", "blocked", "failed"}, v.UpdatePhase) ||
		len(v.StorageBlockers) > 8 || len(v.GuestHelpers) > 1024 || len(v.GuestHelpers) > 0 && v.Role != "agent" && v.Role != "guest_helper" {
		return false
	}
	for _, reason := range v.StorageBlockers {
		if !slices.Contains([]string{"mount", "snapshot", "restore", "busy", "low_disk", "unverified"}, reason) {
			return false
		}
	}
	seen := make(map[string]bool, len(v.GuestHelpers))
	for i := range v.GuestHelpers {
		g := &v.GuestHelpers[i]
		if !g.Build.Normalize() || !protocol.ValidID(g.SandboxID) || seen[g.SandboxID] || g.Generation < 1 || !bootIDPattern.MatchString(g.BootID) ||
			!digestOrUnknown(g.Expected) || !digestOrUnknown(g.Measured) {
			return false
		}
		seen[g.SandboxID] = true
	}
	return true
}

// The same transaction checks the live identity and persists the snapshot.
// This route never renews a lease or changes the node's last-seen time.
func (s *Server) authorizeComponent(tx *storeTx, a actor, v component.Status) error {
	denied := fail(403, "component_denied", "component identity unavailable")
	n, err := get[protocol.Node](tx, "node", v.NodeID)
	if err != nil || n.ID != v.NodeID || s.projectOf(n.Project) != a.project || n.Revoked || a.node != nil && a.node.ID != n.ID {
		return denied
	}
	if v.Role == "daemon" {
		h := creatorPolicy{s}
		if !h.live(n) {
			return denied
		}
		if a.node == nil {
			if (n.OwnerKind != "" && n.OwnerKind != "legacy_member") || n.Owner != a.subject || a.role != "owner" && a.role != "operator" || v.NodeLeaseEpoch != 0 {
				return denied
			}
		} else if !h.managed(n) {
			return denied
		}
		session, err := get[daemonLease](tx, "egress-session", n.ID)
		if err != nil || session.InstanceID != v.InstanceID || session.Epoch != v.LeaseEpoch || v.LeaseEpoch < 1 || session.OS != "" && session.OS != v.OS || session.Arch != "" && session.Arch != v.Arch {
			return denied
		}
	} else if a.node == nil || n.Role == protocol.NodeRoleEgressOnly || v.NodeLeaseEpoch != 0 {
		return denied
	}
	if n.OwnerKind == "project" {
		epoch := v.LeaseEpoch
		if v.Role == "daemon" {
			epoch = v.NodeLeaseEpoch
		}
		lease, err := get[protocol.NodeLease](tx, "node-lease", n.ID)
		if err != nil || epoch < 1 || epoch != lease.Epoch || v.InstanceID != lease.InstanceID || !s.now().Before(lease.ExpiresAt) {
			return fail(409, "lease_conflict", "current execution lease required")
		}
	} else if v.Role != "daemon" && (v.LeaseEpoch != 0 || v.InstanceID != "") {
		return denied
	}
	return nil
}

// Verify the guest set in one bounded query. A device cannot attribute a
// measurement to another node's VM, an old generation or a different boot.
func (s *Server) checkGuests(tx *storeTx, project string, v component.Status) error {
	if len(v.GuestHelpers) == 0 {
		return nil
	}
	ids := make([]any, len(v.GuestHelpers))
	marks := make([]string, len(ids))
	guests := make(map[string]component.Guest, len(ids))
	for i, g := range v.GuestHelpers {
		ids[i], marks[i], guests[g.SandboxID] = g.SandboxID, fmt.Sprintf("$%d", i+1), g
	}
	rows, err := tx.Query("SELECT data FROM objects WHERE kind='sandbox' AND id IN ("+strings.Join(marks, ",")+")", ids...)
	if err != nil {
		return databaseUnavailable()
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var b protocol.Sandbox
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &b) != nil {
			return databaseUnavailable()
		}
		g := guests[b.ID]
		if b.NodeID == v.NodeID && s.projectOf(b.Project) == project && b.Generation == g.Generation && b.BootID == g.BootID && b.Observed == "running" && !b.AccessRevoked {
			delete(guests, b.ID)
		}
	}
	if rows.Err() != nil {
		return databaseUnavailable()
	}
	if len(guests) != 0 {
		return fail(403, "component_denied", "guest identity unavailable")
	}
	return nil
}

func (s *Server) componentStatus(w http.ResponseWriter, a actor, v component.Status) error {
	if a.node != nil && v.NodeID == "" {
		v.NodeID = a.node.ID
	}
	if !validComponent(&v) {
		return fail(400, "invalid_component", "invalid component snapshot")
	}
	err := s.tx(func(tx *storeTx) error {
		if err := s.authorizeComponent(tx, a, v); err != nil {
			return err
		}
		if err := s.checkGuests(tx, a.project, v); err != nil {
			return err
		}
		key := componentID(a.project, v.NodeID, v.Role)
		old, err := get[component.Status](tx, componentKind, key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		// Only server time counts. Even changing counters cannot amplify writes.
		v.ObservedAt = s.now().UTC()
		if err == nil && old.InstanceID == v.InstanceID && old.LeaseEpoch == v.LeaseEpoch && v.ObservedAt.Sub(old.ObservedAt) < 30*time.Second {
			return nil
		}
		return put(tx, componentKind, key, v)
	})
	if err == nil {
		write(w, 200, map[string]bool{"accepted": true})
	}
	return err
}

func (s *Server) summarizeNode(n *protocol.Node, status component.Status) {
	n.VersionSummary = nil
	if s.updates == nil {
		return
	}
	role := "agent"
	if n.Role == protocol.NodeRoleEgressOnly {
		role = "daemon"
	}
	now := s.now()
	if !s.componentEnabled() || n.Revoked || status.NodeID != n.ID || status.Role != role || now.Sub(status.ObservedAt) > 2*time.Minute || now.Before(status.ObservedAt) {
		status = component.Status{Role: role}
	}
	if role == "agent" && n.Status != nil && !n.Revoked && !now.Before(n.Status.CheckedAt) && now.Sub(n.Status.CheckedAt) <= 2*time.Minute {
		// Prefer a newer report after a restart, even when it says unknown.
		if status.NodeID == "" || n.Status.CheckedAt.After(status.ObservedAt) && component.Version(n.Status.AgentVersion) != status.Version {
			status = component.Status{Role: role, OS: n.Status.Platform, Arch: n.Status.Arch, Build: component.Build{Version: n.Status.AgentVersion}}
		}
	}
	summary := s.updates.Assess(status, now)
	n.VersionSummary = &summary
}

func (s *Server) nodeWithSummary(n protocol.Node) protocol.Node {
	n = publicNode(n)
	var v component.Status
	if s.componentEnabled() {
		role := "agent"
		if n.Role == protocol.NodeRoleEgressOnly {
			role = "daemon"
		}
		v, _ = get[component.Status](s.store.db, componentKind, componentID(s.projectOf(n.Project), n.ID, role))
	}
	s.summarizeNode(&n, v)
	return n
}
