package control

import (
	"database/sql"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/bdswire"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	volumeKind = "bds-volume"
	volumeTTL  = 15 * time.Second
)

func volumeConflict() error {
	return fail(409, "volume_conflict", "volume state, writer lease or published root changed")
}

func volumeNotFound() error { return fail(404, "not_found", "volume not found") }

func projectVolume(q querier, id, project string) (protocol.Volume, error) {
	v, err := get[protocol.Volume](q, volumeKind, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (v.Project != project || v.ID != id) {
		return protocol.Volume{}, volumeNotFound()
	}
	if err != nil {
		return protocol.Volume{}, databaseUnavailable()
	}
	v.Durability = v.Durability.Normalized()
	if _, err := bdswire.Manifest(v); err != nil {
		return protocol.Volume{}, databaseUnavailable()
	}
	return v, nil
}

func (s *Server) volumes(w http.ResponseWriter, r *http.Request, a actor) error {
	if projects := r.Header.Values("X-HBX-Project"); len(projects) > 1 || len(projects) == 1 && strings.TrimSpace(projects[0]) != a.project {
		return fail(403, "forbidden", "project mismatch")
	}
	if r.Method != "GET" && a.role != "owner" && a.role != "operator" {
		return fail(403, "forbidden", "volume mutation requires an owner or operator")
	}
	if r.URL.Path == "/v1/volumes" {
		switch r.Method {
		case "GET":
			all, err := list[protocol.Volume](s.store.db, volumeKind)
			if err != nil {
				return databaseUnavailable()
			}
			out := []protocol.Volume{}
			for _, v := range all {
				if v.Project == a.project {
					v.Durability = v.Durability.Normalized()
					if _, err := bdswire.Manifest(v); err != nil {
						return databaseUnavailable()
					}
					out = append(out, v)
				}
			}
			write(w, 200, out)
			return nil
		case "POST":
			var req protocol.VolumeCreateRequest
			if err := read(r, &req); err != nil {
				return err
			}
			if !req.Valid() {
				return fail(400, "invalid_volume", "valid name, durability and 4 KiB aligned size up to 1 TiB required")
			}
			v := protocol.Volume{Durability: req.Durability.Normalized(), ID: protocol.NewID("vol"), Name: req.Name, SizeBytes: req.SizeBytes, Owner: a.subject, Project: a.project, State: protocol.VolumeAvailable}
			if err := s.tx(func(tx *storeTx) error {
				if err := put(tx, volumeKind, v.ID, v); err != nil {
					return err
				}
				return s.audit(tx, a.subject, "volume.create", v.ID)
			}); err != nil {
				return err
			}
			write(w, 201, v)
			return nil
		default:
			return fail(405, "method", "unsupported method")
		}
	}
	id, action, sub := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/volumes/"), "/")
	if !protocol.ValidVolumeID(id) || sub && action != "recover-fence" {
		return volumeNotFound()
	}
	if !sub && r.Method == "GET" {
		v, err := projectVolume(s.store.db, id, a.project)
		if err != nil {
			return err
		}
		write(w, 200, v)
		return nil
	}
	var req protocol.VolumeRecovery
	if sub && r.Method == "POST" {
		if err := read(r, &req); err != nil {
			return err
		}
	} else if sub || r.Method != "DELETE" {
		return fail(405, "method", "unsupported method")
	}
	var result protocol.Volume
	err := s.tx(func(tx *storeTx) error {
		v, err := projectVolume(tx, id, a.project)
		if err != nil {
			return err
		}
		if sub {
			// A delayed operator request must never detach a successor.
			if v.State != protocol.VolumeAttached || !v.Unsealed || req.WriterEpoch == 0 || req.WriterEpoch != v.WriterEpoch || s.now().Before(v.LeaseExpiresAt) {
				return volumeConflict()
			}
			detachVolume(&v)
			if err := put(tx, volumeKind, id, v); err != nil {
				return err
			}
		} else {
			if v.Unsealed || (v.State != protocol.VolumeAvailable && v.State != protocol.VolumeHibernated) {
				return volumeConflict()
			}
			if err := volumeReferences(tx, id, "", 0); err != nil {
				return err
			}
			if _, err := tx.Exec("DELETE FROM objects WHERE kind=$1 AND id=$2", volumeKind, id); err != nil {
				return err
			}
			action = "delete"
			v.State = "deleted"
		}
		result = v
		return s.audit(tx, a.subject, "volume."+action, id)
	})
	if err != nil {
		return err
	}
	write(w, 200, result)
	return nil
}

func detachVolume(v *protocol.Volume) {
	v.AttachedNodeID, v.AttachedSandboxID, v.NodeLeaseEpoch = "", "", 0
	v.LeaseExpiresAt = time.Time{}
	v.Unsealed = false
	v.State = protocol.VolumeHibernated
}

func volumeCapabilities(r *http.Request, req *protocol.VolumeLeaseRequest) {
	if versions := r.Header.Values(protocol.VolumeRecoveryHeader); len(versions) == 1 && versions[0] == "1" {
		req.RecoveryVersion = bdswire.RecoveryVersion
	}
	if versions := r.Header.Values(protocol.VolumeReplicaHeader); len(versions) == 1 && versions[0] == "1" {
		req.ReplicaVersion = bdswire.ReplicaVersion
	}
}

func (s *Server) nodeVolume(w http.ResponseWriter, r *http.Request, a actor) error {
	if projects := r.Header.Values("X-HBX-Project"); len(projects) > 1 || len(projects) == 1 && strings.TrimSpace(projects[0]) != a.project {
		return fail(403, "forbidden", "project mismatch")
	}
	if a.node.OwnerKind != "project" {
		return fail(403, "forbidden", "managed node required")
	}
	id, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/nodes/self/volumes/"), "/")
	if !protocol.ValidVolumeID(id) || r.URL.RawPath != "" || r.URL.RawQuery != "" {
		return volumeNotFound()
	}
	if digest, ok := strings.CutPrefix(action, "objects/"); ok {
		return s.volumeObject(w, r, a, id, digest)
	}
	if r.Method != "POST" {
		return fail(405, "method", "POST required")
	}
	if action != "claim" && action != "renew" && action != "cas" && action != "wal" && action != "release" {
		return volumeNotFound()
	}
	var req protocol.VolumeLeaseRequest
	if err := read(r, &req); err != nil {
		return err
	}
	volumeCapabilities(r, &req)
	if !protocol.ValidID(req.InstanceID) || !protocol.ValidID(req.SandboxID) || req.NodeLeaseEpoch < 1 {
		return volumeConflict()
	}
	var verified *bds.Manifest
	if action == "cas" || action == "wal" {
		var err error
		verified, err = s.verifyVolumePublication(r.Context(), a, id, action, req)
		if err != nil {
			return err
		}
	}
	var reply protocol.VolumeLeaseResponse
	// The control writer lock serializes the full transaction on both stores.
	// Never use the in-memory lease cache for a publication predicate.
	err := s.tx(func(tx *storeTx) error {
		v, lease, box, err := s.writerBinding(tx, a, id, req)
		if err != nil {
			return err
		}
		if v.Recovery != nil && req.RecoveryVersion != bdswire.RecoveryVersion {
			return volumeConflict()
		}
		if verified != nil {
			current, err := bdswire.Manifest(v)
			if err != nil || current != *verified {
				return volumeConflict()
			}
		}
		nodeID := a.node.ID
		now := s.now()
		if action == "claim" && (v.State == protocol.VolumeAvailable || v.State == protocol.VolumeHibernated) {
			if box.Desired != "running" || v.Unsealed || v.WriterEpoch == math.MaxUint64 || req.WriterEpoch != v.WriterEpoch+1 {
				return volumeConflict()
			}
			if v.Durability == protocol.ReplicatedWAL && v.WriterEpoch == 0 {
				// The receiver identity is immutable across every later lease.
				v.ReplicaID = req.ReplicaID
			}
			v.WriterEpoch++
			v.AttachedNodeID, v.AttachedSandboxID, v.NodeLeaseEpoch = nodeID, req.SandboxID, lease.Epoch
			v.State, v.Unsealed = protocol.VolumeAttached, true
			v.LeaseExpiresAt = volumeDeadline(now, lease)
		} else {
			if !activeVolume(v, nodeID, lease, req, now) {
				return volumeConflict()
			}
			switch action {
			case "claim":
				reply = protocol.VolumeLeaseResponse{Volume: v, ServerTime: now}
				return nil
			case "renew":
				v.LeaseExpiresAt = volumeDeadline(now, lease)
			case "wal":
				if verified == nil || req.NewLog == nil {
					return volumeConflict()
				}
				v.Recovery = req.NewLog
			case "cas":
				if v.Recovery != nil && verified == nil {
					return volumeConflict()
				}
				if req.ExpectedParentRoot == nil || *req.ExpectedParentRoot != v.Root || req.NewRoot == "" || !protocol.ValidVolumeRoot(req.NewRoot) || req.NewRoot == v.Root || v.Sequence == math.MaxUint64 {
					return volumeConflict()
				}
				v.Root, v.Recovery = req.NewRoot, nil
				v.Sequence++
			case "release":
				if v.Recovery != nil || req.ExpectedRoot == nil || *req.ExpectedRoot != v.Root {
					return volumeConflict()
				}
				detachVolume(&v)
			default:
				return volumeNotFound()
			}
		}
		if err := put(tx, volumeKind, id, v); err != nil {
			return err
		}
		reply = protocol.VolumeLeaseResponse{Volume: v, ServerTime: now, NewWriter: action == "claim"}
		if action == "renew" {
			return nil
		}
		return s.audit(tx, nodeID, "volume."+action, id)
	})
	if err != nil {
		return err
	}
	if s.cfg.VolumeObjects != nil && req.RecoveryVersion == bdswire.RecoveryVersion {
		reply.RecoveryVersion = bdswire.RecoveryVersion
	}
	if reply.Durability == protocol.ReplicatedWAL {
		reply.ReplicaVersion = bdswire.ReplicaVersion
	}
	write(w, 200, reply)
	return nil
}

func volumeDeadline(now time.Time, l protocol.NodeLease) time.Time {
	deadline := now.Add(volumeTTL)
	if l.ExpiresAt.Before(deadline) {
		return l.ExpiresAt
	}
	return deadline
}

func (s *Server) writerBinding(tx *storeTx, a actor, id string, req protocol.VolumeLeaseRequest) (v protocol.Volume, lease protocol.NodeLease, box protocol.Sandbox, err error) {
	v, err = projectVolume(tx, id, a.project)
	if err != nil {
		return v, lease, box, err
	}
	nodeID := a.node.ID
	lease, err = get[protocol.NodeLease](tx, "node-lease", nodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return v, lease, box, databaseUnavailable()
	}
	if err != nil || lease.InstanceID != req.InstanceID || lease.Epoch != req.NodeLeaseEpoch {
		return v, lease, box, volumeConflict()
	}
	box, err = get[protocol.Sandbox](tx, "sandbox", req.SandboxID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return v, lease, box, databaseUnavailable()
	}
	if err != nil || box.ID != req.SandboxID || box.NodeID != nodeID || box.VolumeID != id || !protocol.VolumeRuntime(box.Runtime) ||
		s.projectOf(box.Project) != v.Project || box.AccessRevoked || box.Owner != v.Owner || box.Observed == "deleted" {
		return v, lease, box, fail(403, "forbidden", "sandbox not authorized for this volume")
	}
	if req.WriterEpoch == 0 || req.WriterEpoch != box.VolumeWriterEpoch {
		return v, lease, box, volumeConflict()
	}
	now := s.now()
	if !now.Before(lease.ExpiresAt) {
		return v, lease, box, volumeConflict()
	}

	node, err := get[protocol.Node](tx, "node", nodeID)
	if err != nil || node.Revoked || node.OwnerKind != "project" || s.projectOf(node.Project) != v.Project {
		return v, lease, box, volumeConflict()
	}
	if box.VolumeDurability.Normalized() != v.Durability {
		return v, lease, box, volumeConflict()
	}
	if v.Durability == protocol.ReplicatedWAL {
		// Check both the scheduled runtime and this exact request, including
		// each object proxy recheck. An old agent cannot claim via a stale
		// capability advertisement from an earlier binary on this node.
		if s.cfg.VolumeObjects == nil || req.RecoveryVersion != bdswire.RecoveryVersion || req.ReplicaVersion != bdswire.ReplicaVersion ||
			req.ReplicaID == "" || !protocol.ValidVolumeRoot(req.ReplicaID) || v.ReplicaID != "" && v.ReplicaID != req.ReplicaID {
			return v, lease, box, volumeConflict()
		}
		for _, cap := range node.Capabilities {
			if cap.BDS && cap.BDSReplica && cap.Available && cap.Runtime == box.Runtime && cap.Arch == box.Environment.Arch {
				return v, lease, box, nil
			}
		}
		return v, lease, box, volumeConflict()
	}
	if req.ReplicaID != "" {
		return v, lease, box, volumeConflict()
	}
	return v, lease, box, nil
}
func activeVolume(v protocol.Volume, node string, lease protocol.NodeLease, req protocol.VolumeLeaseRequest, now time.Time) bool {
	return v.State == protocol.VolumeAttached && v.Unsealed && v.AttachedNodeID == node &&
		v.AttachedSandboxID == req.SandboxID && v.NodeLeaseEpoch == lease.Epoch &&
		v.WriterEpoch == req.WriterEpoch && now.Before(v.LeaseExpiresAt)
}

// A terminal observation closes the run unless the node is still starting
// it. Initial inspections often see an absent or stopped runtime.
func retireStoppedVolume(b *protocol.Sandbox, startupPending bool) {
	if startupPending {
		return
	}
	switch b.Observed {
	case "stopped", "deleted", "absent", "failed":
		b.VolumeWriterEpoch = 0
	}
}

// A cancelled startup loses its claim even when Desired is still running.
// Keep VolumeID for delete protection. A deferred or stale operation must
// never clear a different revision's reservation.
func retireStartupVolume(tx *storeTx, op protocol.Operation) (*protocol.Sandbox, error) {
	if op.Action != "create" && op.Action != "start" {
		return nil, nil
	}
	b, err := get[protocol.Sandbox](tx, "sandbox", op.SandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if b.Revision != op.ExpectedRevision || b.VolumeID == "" || b.Observed == "running" {
		return nil, nil
	}
	if b.VolumeWriterEpoch == 0 {
		// Snapshot timeout settlement may have already retired this run.
		return &b, nil
	}
	b.VolumeWriterEpoch = 0
	return &b, put(tx, "sandbox", b.ID, b)
}

// A stopped sandbox keeps its reference but gives up exclusive use.
func volumeReferences(tx *storeTx, id, starting string, epoch uint64) error {
	boxes, err := list[protocol.Sandbox](tx, "sandbox")
	if err != nil {
		return databaseUnavailable()
	}
	for _, box := range boxes {
		if box.VolumeID != id || box.Desired == "deleted" && box.Observed == "deleted" {
			continue
		}
		if starting == "" || box.ID != starting && box.Desired == "running" && box.VolumeWriterEpoch == epoch {
			return volumeConflict()
		}
	}
	return nil
}

func (s *Server) admitVolume(tx *storeTx, b *protocol.Sandbox) error {
	if !protocol.ValidVolumeID(b.VolumeID) || !protocol.VolumeRuntime(b.Runtime) || !protocol.ValidID(b.Project) {
		return fail(400, "invalid_volume", "invalid volume or runtime")
	}
	v, err := projectVolume(tx, b.VolumeID, b.Project)
	if err != nil {
		return err
	}
	if v.Owner != b.Owner {
		return fail(403, "forbidden", "volume owner mismatch")
	}
	if v.Unsealed || v.WriterEpoch == math.MaxUint64 || v.State != protocol.VolumeAvailable && v.State != protocol.VolumeHibernated {
		return volumeConflict()
	}
	node, err := get[protocol.Node](tx, "node", b.NodeID)
	if err != nil || node.Revoked || node.OwnerKind != "project" || s.projectOf(node.Project) != b.Project || s.cfg.VolumeObjects == nil {
		return volumeConflict()
	}
	// Recheck placement inside the writer transaction, including deferred
	// starts. Do not open a second connection while holding the SQLite writer.
	lease, err := get[protocol.NodeLease](tx, "node-lease", node.ID)
	now := s.now()
	if err != nil || lease.Epoch < 1 || !now.Before(lease.ExpiresAt) || node.AccessLeaseEpoch != lease.Epoch ||
		node.AccessVerifiedAt.IsZero() || !s.online(node) || node.Status == nil || (b.Runtime == "linux-firecracker" && node.Status.Platform != "linux") ||
		(b.Runtime == "mac-vz" && (node.Status.Platform != "darwin" || b.Environment.Arch != "arm64")) ||
		node.Status.Phase != "ready" || node.Limits == nil || node.Role == protocol.NodeRoleEgressOnly || node.Owner != b.Project ||
		now.Sub(node.Status.CheckedAt) > nodeLeaseTTL || node.Status.CheckedAt.After(now.Add(time.Second)) {
		return volumeConflict()
	}
	handover, err := loadHandover(tx, node)
	if err != nil {
		return err
	}
	if s.now().Before(handover.Expires) {
		return volumeConflict()
	}
	for _, c := range node.Capabilities {
		if c.BDS && (v.Durability != protocol.ReplicatedWAL || c.BDSReplica) && c.Runtime == b.Runtime && c.Arch == b.Environment.Arch && c.Available && (c.NetworkIsolation || b.TrustedLab && s.cfg.TrustedLab) {
			// Pin the authorized grant to this run. Replaying a command after
			// recover-fence cannot acquire a successor epoch.
			if v.Durability == protocol.ReplicatedWAL {
				b.VolumeDurability = v.Durability
			}
			b.VolumeWriterEpoch = v.WriterEpoch + 1
			if err := volumeReferences(tx, b.VolumeID, b.ID, b.VolumeWriterEpoch); err != nil {
				return err
			}
			return bindCapsule(tx, v, b)
		}
	}
	return fail(409, "capability_mismatch", "node cannot attach a BDS volume")
}
