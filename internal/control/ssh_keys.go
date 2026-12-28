package control

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const sshKeysKind = "ssh-keysets-v1"
const sshPinKind = "ssh-host-pin-v1"

type sshKeys struct {
	SandboxID, Project, Owner string
	Subjects                  map[string]sshSubject
}

type sshSubject struct {
	Slot     string
	Revision int64
	Disabled bool
	Keys     []protocol.SSHKey
}

type sshPin struct {
	Quarantined                               bool
	SandboxID, NodeID, PublicKey, Fingerprint string
	PinRevision                               int64
}

type sshReport struct {
	node, peer, boot, key string
	epoch, generation     int64
	at                    time.Time
	applied               map[string]protocol.SSHProjection
}

func readSSHKeys(q querier, b protocol.Sandbox) (sshKeys, error) {
	k, e := get[sshKeys](q, sshKeysKind, b.ID)
	if errors.Is(e, sql.ErrNoRows) {
		return sshKeys{b.ID, b.Project, b.Owner, map[string]sshSubject{}}, nil
	}
	if e != nil || k.Subjects == nil {
		return k, databaseUnavailable()
	}
	if k.SandboxID != b.ID || k.Project != b.Project || k.Owner != b.Owner {
		return k, fail(409, "ssh_identity_changed", "sandbox ownership changed")
	}
	return k, nil
}

func (v sshSubject) projection(b protocol.Sandbox) protocol.SSHProjection {
	p := protocol.SSHProjection{SandboxID: b.ID, BootID: b.BootID, Slot: v.Slot, Revision: v.Revision}
	if !v.Disabled {
		for _, k := range v.Keys {
			p.Keys = append(p.Keys, k.PublicKey)
		}
	}
	p.Digest = protocol.SSHDigest(p.Keys)
	return p
}

func (s *Server) revokeSSH(tx *storeTx, id, subject string) error {
	grants, e := list[protocol.Grant](tx, "grant")
	if e != nil {
		return e
	}
	for _, g := range grants {
		if g.Action == protocol.ActionSSHTunnel && g.TargetSandboxID == id && (subject == "" || subject == g.Actor) && s.now().Before(g.ExpiresAt) {
			if e = s.revokeGrant(tx, g.ID); e != nil {
				return e
			}
		}
	}
	// revokeGrant already wakes revocation watchers for actual live grants.
	return bumpPolicy(tx)
}

// Called inside the same transaction as the authority change. Preserve the
// high water mark even when the guest is offline and has not seen the purge.
func (s *Server) disableSSH(tx *storeTx, b protocol.Sandbox, subject string) error {
	k, e := get[sshKeys](tx, sshKeysKind, b.ID)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	changed := false
	if k.Project != b.Project || k.Owner != b.Owner {
		subject = ""
		k.Project, k.Owner = b.Project, b.Owner
		changed = true
	}
	for sub, v := range k.Subjects {
		if (subject == "" || sub == subject) && !v.Disabled {
			v.Keys = nil
			v.Disabled = true
			v.Revision++
			k.Subjects[sub] = v
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if e = put(tx, sshKeysKind, b.ID, k); e != nil {
		return e
	}
	s.markSSHChange(tx, b)
	if err := s.revokeSSH(tx, b.ID, subject); err != nil {
		return err
	}
	// Forget only the lost subject's acknowledgement on a shared sandbox.
	// A new sync can safely rebuild this projection even after a rollback.
	if rep, ok := s.sshReports[b.ID]; ok {
		if subject != "" {
			delete(rep.applied, k.Subjects[subject].Slot)
		}
		if subject == "" || len(rep.applied) == 0 {
			delete(s.sshReports, b.ID)
		}
	}
	return nil
}

func (s *Server) recheckSSH(tx *storeTx, projects map[string]bool, subject string) error {
	sets, e := list[sshKeys](tx, sshKeysKind)
	if e != nil {
		return e
	}
	for _, k := range sets {
		if !projects[s.projectOf(k.Project)] {
			continue
		}
		b, e := get[protocol.Sandbox](tx, "sandbox", k.SandboxID)
		if e != nil {
			return e
		}
		who := subject
		if b.Owner != k.Owner || b.Project != k.Project || b.Desired == "deleted" || b.AccessRevoked {
			who = ""
		}
		if who != "" {
			role, e := s.tenant.MemberRole(tx, s.projectOf(b.Project), who)
			if e != nil {
				return e
			}
			if who == b.Owner && role == "" {
				who = ""
			} else {
				acc, e := s.sandboxAccess(tx, actor{project: s.projectOf(b.Project), subject: who, role: role}, b)
				if e != nil {
					return e
				}
				if acc.Use {
					continue
				}
			}
		}
		if e = s.disableSSH(tx, b, who); e != nil {
			return e
		}
	}
	return nil
}

func (s *Server) sshRoute(w http.ResponseWriter, r *http.Request, a actor, id, path string) error {
	b, e := get[protocol.Sandbox](s.store.db, "sandbox", id)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if !protocol.ValidID(id) || b.ID != id || !s.inProject(a, b.Project) || b.Desired == "deleted" {
		return fail(404, "not_found", "sandbox not found")
	}
	acc, e := s.sandboxAccess(s.store.db, a, b)
	if e != nil {
		return e
	}
	denied := fail(403, "forbidden", "SSH access denied")
	if !acc.Use {
		return denied
	}
	if p := r.URL.Query().Get("profile"); p != "" && p != "shell" {
		return fail(400, "ssh_profile", "only shell profile is supported")
	}
	if path == "host-pin/rotate" && r.Method == "POST" {
		if !acc.Manage {
			return denied
		}
		return s.rotateSSHPin(w, r, a, b)
	}
	sets, e := readSSHKeys(s.store.db, b)
	if e != nil {
		return e
	}
	sub := a.subject
	if path == "info" && r.Method == "GET" {
		binding, e := s.sshBinding(b, sub)
		if e != nil {
			return e
		}
		write(w, 200, binding)
		return nil
	}
	all := r.URL.Query().Get("scope") == "all"
	if all && (!acc.Manage || r.Method != "GET") {
		return denied
	}
	v := sets.Subjects[sub]
	changed := false
	switch {
	case path == "keys" && r.Method == "GET":
	case path == "keys" && r.Method == "POST":
		var req protocol.SSHAdd
		if e = read(r, &req); e != nil {
			return e
		}
		if len(req.Keys) < 1 || len(req.Keys) > 8 {
			return fail(400, "invalid_keys", "expected 1 to 8 keys")
		}
		if v.Slot == "" {
			if len(sets.Subjects) >= 128 {
				return fail(409, "key_limit", "subject limit reached")
			}
			v.Slot = protocol.NewID("slot")
		}
		for _, raw := range req.Keys {
			canonical, fp, err := protocol.CanonicalSSHKey(raw)
			if err != nil {
				return fail(400, "invalid_key", err.Error())
			}
			if slices.ContainsFunc(v.Keys, func(old protocol.SSHKey) bool { return old.Fingerprint == fp && old.PublicKey == canonical }) {
				continue
			}
			if len(v.Keys) >= 8 {
				return fail(409, "key_limit", "at most eight keys per subject")
			}
			v.Keys = append(v.Keys, protocol.SSHKey{ID: protocol.NewID("key"), Subject: sub, AddedAt: s.now().UTC(), PublicKey: canonical, Fingerprint: fp})
			changed = true
		}
		if changed && req.ExpectedRevision != v.Revision {
			return fail(409, "key_conflict", "key revision changed")
		}
	case path == "keys/remove" && r.Method == "POST":
		var req protocol.SSHRemove
		if e = read(r, &req); e != nil {
			return e
		}
		if !protocol.ValidID(req.KeyID) {
			return fail(400, "invalid_key", "key ID required")
		}
		for who, cur := range sets.Subjects {
			i := slices.IndexFunc(cur.Keys, func(key protocol.SSHKey) bool { return key.ID == req.KeyID })
			if i < 0 {
				continue
			}
			if who != sub && !acc.Manage {
				return denied
			}
			sub, v = who, cur
			v.Keys = slices.Delete(v.Keys, i, i+1)
			changed = true
			break
		}
		if !changed {
			return fail(404, "not_found", "key not found")
		}
	default:
		return fail(404, "not_found", "unknown SSH operation")
	}
	if changed {
		v.Disabled = len(v.Keys) == 0
		v.Revision++
		sets.Subjects[sub] = v
		total := 0
		for _, entry := range sets.Subjects {
			total += len(entry.Keys)
		}
		if total > 128 {
			return fail(409, "key_limit", "sandbox key limit reached")
		}
		e = s.tx(func(tx *storeTx) error {
			if e := put(tx, sshKeysKind, id, sets); e != nil {
				return e
			}
			s.markSSHChange(tx, b)
			if e := s.revokeSSH(tx, id, sub); e != nil {
				return e
			}
			return s.audit(tx, a.subject, "ssh."+strings.ReplaceAll(path, "/", "."), id+"/"+v.Slot)
		})
		if e != nil {
			return e
		}
	}
	out := protocol.SSHKeyList{Keys: []protocol.SSHKey{}, Revision: v.Revision}
	if rep, ok := s.currentSSHReport(b); ok && appliedSSH(rep, v.projection(b)) {
		out.AppliedRevision = v.Revision
	}
	for who, entry := range sets.Subjects {
		if who != sub && !all {
			continue
		}
		for _, k := range entry.Keys {
			k.PublicKey = ""
			out.Keys = append(out.Keys, k)
		}
	}
	slices.SortFunc(out.Keys, func(a, b protocol.SSHKey) int { return strings.Compare(a.ID, b.ID) })
	status := 200
	if r.Method == "POST" && out.AppliedRevision != out.Revision {
		status = 202
	}
	write(w, status, out)
	return nil
}

func appliedSSH(rep sshReport, p protocol.SSHProjection) bool {
	ack, ok := rep.applied[p.Slot]
	return ok && ack.Revision == p.Revision && ack.Digest == p.Digest && ack.BootID == p.BootID && ack.SandboxID == p.SandboxID
}

func (s *Server) evictNodeSSHReports(nodeID string) {
	for id, rep := range s.sshReports {
		if rep.node == nodeID {
			delete(s.sshReports, id)
		}
	}
}

func (rep sshReport) matchesSandbox(b protocol.Sandbox) bool {
	return b.Observed == "running" && b.Desired == "running" && b.Readiness == "ready" && !b.AccessRevoked && b.BootID != "" && rep.node == b.NodeID && rep.generation == b.Generation && rep.boot == b.BootID
}

// An applied revision describes one live execution identity. A recent sync
// alone cannot establish that the same listener and process still own it.
func (s *Server) currentSSHReport(b protocol.Sandbox) (sshReport, bool) {
	rep, ok := s.sshReports[b.ID]
	if !ok {
		return sshReport{}, false
	}
	stale := func() (sshReport, bool) { delete(s.sshReports, b.ID); return sshReport{}, false }
	age := s.now().Sub(rep.at)
	if !rep.matchesSandbox(b) || age < 0 || age >= 30*time.Second {
		return stale()
	}
	node, err := get[protocol.Node](s.store.db, "node", b.NodeID)
	if err != nil || node.ID != b.NodeID || s.projectOf(node.Project) != s.projectOf(b.Project) || !s.online(node) || node.PeerKey != rep.peer {
		return stale()
	}
	if node.OwnerKind == "project" {
		lease, err := s.currentNodeLease(node.ID)
		if err != nil || lease.Epoch != rep.epoch || !s.now().Before(lease.ExpiresAt) {
			return stale()
		}
	} else if rep.epoch != 0 {
		return stale()
	}
	return rep, true
}

func (s *Server) sshBinding(b protocol.Sandbox, sub string) (*protocol.SSHBinding, error) {
	pending := fail(409, "ssh_pending", "SSH keys or verified guest identity not ready")
	report, ok := s.currentSSHReport(b)
	if !ok {
		return nil, pending
	}
	pin, e := get[sshPin](s.store.db, sshPinKind, b.ID)
	if e != nil {
		return nil, pending
	}
	if pin.Quarantined || pin.NodeID != b.NodeID || pin.SandboxID != b.ID || pin.PublicKey != report.key {
		return nil, fail(409, "host_key_changed", "SSH host key changed; explicit rotation required")
	}
	k, e := readSSHKeys(s.store.db, b)
	if e != nil {
		return nil, e
	}
	v := k.Subjects[sub]
	if v.Disabled || len(v.Keys) == 0 || !appliedSSH(report, v.projection(b)) {
		return nil, pending
	}
	return &protocol.SSHBinding{SandboxID: b.ID, Project: s.projectOf(b.Project), Subject: sub, NodeID: b.NodeID, NodePeerKey: report.peer, Generation: b.Generation, BootID: b.BootID, HostPublicKey: pin.PublicKey, HostKeySHA256: pin.Fingerprint, PinRevision: pin.PinRevision, KeyRevision: v.Revision, LeaseEpoch: report.epoch, Profile: protocol.SSHShell}, nil
}

func (s *Server) rotateSSHPin(w http.ResponseWriter, r *http.Request, a actor, b protocol.Sandbox) error {
	var req protocol.SSHRotate
	if e := read(r, &req); e != nil {
		return e
	}
	rep, ok := s.currentSSHReport(b)
	pin, e := get[sshPin](s.store.db, sshPinKind, b.ID)
	_, fp, err := protocol.CanonicalSSHKey(rep.key)
	if !ok || err != nil || e != nil || pin.SandboxID != b.ID || req.Old != pin.Fingerprint || req.New != fp || !pin.Quarantined || req.Old == req.New {
		return fail(409, "pin_conflict", "expected old and new fingerprints required")
	}
	pin.NodeID = b.NodeID
	pin.PublicKey = rep.key
	pin.Fingerprint = fp
	pin.PinRevision++
	pin.Quarantined = false
	if e = s.tx(func(tx *storeTx) error {
		if e := s.revokeSSH(tx, b.ID, ""); e != nil {
			return e
		}
		if e := put(tx, sshPinKind, b.ID, pin); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "ssh.rotate", b.ID+"/"+req.Old+"/"+req.New)
	}); e != nil {
		return e
	}
	delete(s.sshReports, b.ID)
	write(w, 200, map[string]bool{"rotated": true})
	return nil
}

// Revalidate persisted authority before serving any traffic. This also covers
// static member configuration changes made while control was offline.
func (s *Server) reconcileStoredSSH(tx *storeTx) error {
	sets, e := list[sshKeys](tx, sshKeysKind)
	if e != nil {
		return e
	}
	for _, k := range sets {
		b, e := get[protocol.Sandbox](tx, "sandbox", k.SandboxID)
		if e != nil {
			return e
		}
		if b.Desired == "deleted" || b.AccessRevoked || b.Project != k.Project || b.Owner != k.Owner {
			if e = s.disableSSH(tx, b, ""); e != nil {
				return e
			}
			continue
		}
		for sub, v := range k.Subjects {
			if v.Disabled {
				continue
			}
			project := s.projectOf(b.Project)
			role, e := s.tenant.MemberRole(tx, project, sub)
			if e != nil {
				return e
			}
			access, e := s.sandboxAccess(tx, actor{subject: sub, role: role, project: project}, b)
			if e != nil {
				return e
			}
			if !access.Use {
				if e = s.disableSSH(tx, b, sub); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
