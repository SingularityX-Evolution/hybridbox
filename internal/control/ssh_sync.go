package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (s *Server) sshSync(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.SSHSyncRequest
	if e := read(r, &req); e != nil {
		return e
	}
	instance, epoch := leaseRequestProof(r)
	lease, e := s.checkNodeLease(*a.node, instance, epoch)
	if e != nil {
		return e
	}
	b, e := get[protocol.Sandbox](s.store.db, "sandbox", req.SandboxID)
	if e != nil || !s.inProject(a, b.Project) || b.ID != req.SandboxID || b.NodeID != a.node.ID || b.Generation != req.Generation || b.BootID == "" || b.BootID != req.BootID || b.Desired != "running" || b.Observed != "running" || b.Readiness != "ready" || b.AccessRevoked || !s.online(*a.node) {
		return fail(409, "ssh_stale", "sandbox unavailable")
	}
	key, fp, e := protocol.CanonicalSSHKey(req.HostPublicKey)
	if e != nil || key != req.HostPublicKey || len(req.Applied) > 128 {
		return fail(400, "invalid_sync", "invalid SSH projection report")
	}
	sets, e := readSSHKeys(s.store.db, b)
	if e != nil {
		return e
	}
	rep := sshReport{node: b.NodeID, peer: a.node.PeerKey, boot: b.BootID, key: key, epoch: lease.Epoch, generation: b.Generation, at: s.now(), applied: map[string]protocol.SSHProjection{}}
	for _, ack := range req.Applied {
		if len(ack.Keys) != 0 || !protocol.ValidID(ack.Slot) || len(ack.Digest) != 64 || ack.BootID != b.BootID || ack.SandboxID != b.ID {
			return fail(400, "invalid_sync", "invalid SSH acknowledgment")
		}
		rep.applied[ack.Slot] = ack
	}
	pin, e := get[sshPin](s.store.db, sshPinKind, b.ID)
	if errors.Is(e, sql.ErrNoRows) {
		pin = sshPin{SandboxID: b.ID, NodeID: b.NodeID, PublicKey: key, Fingerprint: fp, PinRevision: 1}
		e = s.tx(func(tx *storeTx) error {
			if e := put(tx, sshPinKind, b.ID, pin); e != nil {
				return e
			}
			return s.audit(tx, b.NodeID, "ssh.enroll", b.ID+"/"+fp)
		})
	}
	if e != nil {
		return e
	}
	if s.sshReports == nil {
		s.sshReports = make(map[string]sshReport)
	}
	s.sshReports[b.ID] = rep
	if pin.Quarantined || pin.PublicKey != key || pin.NodeID != b.NodeID || pin.SandboxID != b.ID {
		if !pin.Quarantined {
			if e = s.tx(func(tx *storeTx) error {
				pin.Quarantined = true
				if e := put(tx, sshPinKind, b.ID, pin); e != nil {
					return e
				}
				if e := s.revokeSSH(tx, b.ID, ""); e != nil {
					return e
				}
				return s.audit(tx, b.NodeID, "ssh.quarantine", b.ID+"/"+fp)
			}); e != nil {
				return e
			}
		}
		return fail(409, "host_key_changed", "SSH identity mismatch")
	}
	reply := protocol.SSHSyncReply{}
	for _, v := range sets.Subjects {
		p := v.projection(b)
		if !appliedSSH(rep, p) {
			reply.Desired = append(reply.Desired, p)
		}
	}
	write(w, 200, reply)
	return nil
}

type sshUse struct{ StreamID, SessionID string }

// Decode before acquiring the fair business lock and release it before
// writing to the wire. Cancel queued checks once they can no longer help.
func (s *Server) serveSSHConfirm(w http.ResponseWriter, r *http.Request, a actor) {
	var req protocol.SSHConfirmRequest
	if e := read(r, &req); e != nil {
		writeError(w, e)
		return
	}
	if !protocol.ValidID(req.Nonce) || len(req.Sessions) == 0 || len(req.Sessions) > protocol.MaxSSHStreams {
		writeError(w, fail(400, "invalid_confirm", "invalid SSH batch"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	if e := s.mu.LockContext(ctx); e != nil {
		writeError(w, databaseUnavailable())
		return
	}
	reply, e := func() (protocol.SSHConfirmReply, error) {
		defer s.mu.Unlock()
		if e := s.authorizeIdentity(r, &a, ""); e != nil {
			return protocol.SSHConfirmReply{}, e
		}
		instance, epoch := leaseRequestProof(r)
		lease, e := s.checkNodeLease(*a.node, instance, epoch)
		if e != nil {
			return protocol.SSHConfirmReply{}, e
		}
		return s.confirmSSH(ctx, a, lease, req)
	}()
	if e != nil {
		writeError(w, e)
		return
	}
	write(w, 200, reply)
}

// One indexed lookup for the batch. Never walk historical grants or rely on
// a node's cached revocation list, even for already-consumed streams.
type sshConfirmation struct {
	grant    protocol.Grant
	use      sshUse
	consumed bool
}

func readSSHBatch(db querier, ids []string) (map[string]sshConfirmation, error) {
	args := make([]any, len(ids))
	placeholders := make([]string, len(ids))
	for i, id := range ids {
		args[i] = id
		placeholders[i] = fmt.Sprintf("$%d", i+1)
	}
	rows, e := db.Query(`SELECT g.id,g.data,u.data FROM objects g
 LEFT JOIN objects u ON u.kind='ssh-use' AND u.id=g.id
 LEFT JOIN objects r ON r.kind='revoked-grant' AND r.id=g.id
 WHERE g.kind='grant' AND r.id IS NULL AND g.id IN (`+strings.Join(placeholders, ",")+")", args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := map[string]sshConfirmation{}
	for rows.Next() {
		var id string
		var raw, use []byte
		if e = rows.Scan(&id, &raw, &use); e != nil {
			return nil, e
		}
		var row sshConfirmation
		if json.Unmarshal(raw, &row.grant) != nil || id != row.grant.ID {
			return nil, databaseUnavailable()
		}
		if use != nil {
			if json.Unmarshal(use, &row.use) != nil {
				return nil, databaseUnavailable()
			}
			row.consumed = true
		}
		result[id] = row
	}
	return result, rows.Err()
}

func (s *Server) confirmSSH(ctx context.Context, a actor, lease protocol.NodeLease, req protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error) {
	res := protocol.SSHConfirmReply{Nonce: req.Nonce, Allowed: map[string]protocol.SSHPermit{}}
	seen := map[string]bool{}
	ids := make([]string, 0, len(req.Sessions))
	for _, check := range req.Sessions {
		if !protocol.ValidID(check.GrantID) || !protocol.ValidID(check.SessionID) || !protocol.ValidID(check.StreamID) || seen[check.GrantID] || seen[check.SessionID] {
			return res, fail(400, "invalid_confirm", "invalid session identifiers")
		}
		seen[check.GrantID] = true
		seen[check.SessionID] = true
		ids = append(ids, check.GrantID)
	}
	db := s.store.db
	grants, e := readSSHBatch(db, ids)
	type cachedSubject struct {
		binding    *protocol.SSHBinding
		projection protocol.SSHProjection
	}
	checked := map[[2]string]cachedSubject{}
	opened := map[string]sshUse{}
	if e != nil {
		return res, e
	}
	for _, check := range req.Sessions {
		if ctx.Err() != nil {
			return res, databaseUnavailable()
		}
		row, ok := grants[check.GrantID]
		use := sshUse{check.StreamID, check.SessionID}
		if !ok || check.Open == row.consumed || !check.Open && use != row.use {
			continue
		}
		g := row.grant
		if !g.ValidSSHScope() || g.TargetNodeID != a.node.ID || g.TargetLeaseEpoch != lease.Epoch || !s.inProject(a, g.Project) || !s.online(*a.node) || !s.now().Before(g.ExpiresAt) || g.IssuedAt.After(s.now()) {
			continue
		}
		key := [2]string{g.Actor, g.TargetSandboxID}
		validated, ok := checked[key]
		if !ok {
			b, e := get[protocol.Sandbox](db, "sandbox", g.TargetSandboxID)
			if e != nil || b.ID != g.TargetSandboxID || !s.inProject(a, b.Project) {
				continue
			}
			role, e := s.tenant.MemberRole(db, g.Project, g.Actor)
			if e != nil || role == "" {
				continue
			}
			acc, e := s.sandboxAccess(db, actor{project: g.Project, role: role, subject: g.Actor}, b)
			if e != nil || !acc.Use {
				continue
			}
			binding, e := s.sshBinding(b, g.Actor)
			if e != nil {
				continue
			}
			k, e := readSSHKeys(db, b)
			if e != nil {
				return res, e
			}
			p := k.Subjects[g.Actor].projection(b)
			p.Keys = nil
			validated = cachedSubject{binding, p}
			checked[key] = validated
		}
		if !matchesSSH(g, validated.binding, a.node.PeerKey) {
			continue
		}
		if check.Open {
			opened[g.ID] = use
		}
		res.Allowed[check.SessionID] = protocol.SSHPermit{Projection: validated.projection, LeaseExpiry: lease.ExpiresAt}
	}
	// Consume all first opens atomically. A lost reply burns the grant safely.
	if len(opened) > 0 {
		e = s.tx(func(tx *storeTx) error {
			for id, use := range opened {
				if ctx.Err() != nil {
					return databaseUnavailable()
				}
				raw, err := json.Marshal(use)
				if err != nil {
					return err
				}
				if _, err = tx.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3)", "ssh-use", id, raw); err != nil {
					return err
				}
				if err = s.audit(tx, grants[id].grant.Actor, "ssh.open", id); err != nil {
					return err
				}
			}
			return nil
		})
		if e != nil {
			return res, e
		}
	}
	return res, nil
}

func matchesSSH(g protocol.Grant, v *protocol.SSHBinding, peer string) bool {
	return v != nil && g.ValidSSHScope() && g.Project == v.Project && g.Actor == v.Subject && g.TargetNodeID == v.NodeID && g.TargetSandboxID == v.SandboxID && g.TargetGeneration == v.Generation && g.TargetLeaseEpoch == v.LeaseEpoch && v.NodePeerKey == peer && g.TargetBootID == v.BootID && g.SSHKeyRevision == v.KeyRevision && g.SSHHostKeySHA256 == v.HostKeySHA256
}
