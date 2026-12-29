package control

import (
	"database/sql"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	volumeKind = "sbd-volume"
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
				return fail(400, "invalid_volume", "valid name and 4 KiB aligned size up to 1 TiB required")
			}
			v := protocol.Volume{ID: protocol.NewID("vol"), Name: req.Name, SizeBytes: req.SizeBytes, Owner: a.subject, Project: a.project, State: protocol.VolumeAvailable}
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

func (s *Server) nodeVolume(w http.ResponseWriter, r *http.Request, a actor) error {
	if r.Method != "POST" {
		return fail(405, "method", "POST required")
	}
	if a.node.OwnerKind != "project" {
		return fail(403, "forbidden", "managed node required")
	}
	id, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/nodes/self/volumes/"), "/")
	if !protocol.ValidVolumeID(id) || (action != "claim" && action != "renew" && action != "cas" && action != "release") {
		return volumeNotFound()
	}
	var req protocol.VolumeLeaseRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if !protocol.ValidID(req.InstanceID) || !protocol.ValidID(req.SandboxID) || req.NodeLeaseEpoch < 1 {
		return volumeConflict()
	}
	var reply protocol.VolumeLeaseResponse
	// The control writer lock serializes the full transaction on both stores.
	// Never use the in-memory lease cache for a publication predicate.
	err := s.tx(func(tx *storeTx) error {
		v, err := projectVolume(tx, id, a.project)
		if err != nil {
			return err
		}
		nodeID := a.node.ID
		lease, err := get[protocol.NodeLease](tx, "node-lease", nodeID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if err != nil || lease.InstanceID != req.InstanceID || lease.Epoch != req.NodeLeaseEpoch {
			return volumeConflict()
		}
		box, err := get[protocol.Sandbox](tx, "sandbox", req.SandboxID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if err != nil || box.ID != req.SandboxID || box.NodeID != nodeID ||
			s.projectOf(box.Project) != v.Project || box.AccessRevoked || box.Owner != v.Owner || box.Observed == "deleted" {
			return fail(403, "forbidden", "sandbox not authorized for this volume")
		}
		now := s.now()
		if !now.Before(lease.ExpiresAt) {
			return volumeConflict()
		}
		if action == "claim" && (v.State == protocol.VolumeAvailable || v.State == protocol.VolumeHibernated) {
			if box.Desired != "running" || v.Unsealed || v.WriterEpoch == math.MaxUint64 || req.WriterEpoch != v.WriterEpoch+1 {
				return volumeConflict()
			}
			v.WriterEpoch++
			v.AttachedNodeID, v.AttachedSandboxID, v.NodeLeaseEpoch = nodeID, req.SandboxID, lease.Epoch
			v.State, v.Unsealed = protocol.VolumeAttached, true
			v.LeaseExpiresAt = volumeDeadline(now, lease)
		} else {
			if v.State != protocol.VolumeAttached || !v.Unsealed || v.AttachedNodeID != nodeID || v.AttachedSandboxID != req.SandboxID || v.NodeLeaseEpoch != lease.Epoch || v.WriterEpoch != req.WriterEpoch || !now.Before(v.LeaseExpiresAt) {
				return volumeConflict()
			}
			switch action {
			case "claim":
				reply = protocol.VolumeLeaseResponse{Volume: v, ServerTime: now}
				return nil
			case "renew":
				v.LeaseExpiresAt = volumeDeadline(now, lease)
			case "cas":
				if req.ExpectedParentRoot == nil || *req.ExpectedParentRoot != v.Root || req.NewRoot == "" || !protocol.ValidVolumeRoot(req.NewRoot) || req.NewRoot == v.Root || v.Sequence == math.MaxUint64 {
					return volumeConflict()
				}
				v.Root = req.NewRoot
				v.Sequence++
			case "release":
				if req.ExpectedRoot == nil || *req.ExpectedRoot != v.Root {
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
