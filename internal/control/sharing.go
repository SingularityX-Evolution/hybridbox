package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (t staticTenant) ListMembers(q querier, a actor) ([]protocol.Member, error) {
	if a.project != t.s.cfg.Project {
		return nil, fail(403, "forbidden", "wrong project")
	}
	objects, err := listKinds(q, "revoked-member")
	if err != nil {
		return nil, databaseUnavailable()
	}
	revoked := map[string]bool{}
	for _, object := range objects {
		revoked[object.id] = true
	}
	out := []protocol.Member{}
	for subject, role := range t.s.cfg.Members {
		if !revoked[subject] {
			out = append(out, protocol.Member{Subject: subject, Role: role})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out, nil
}

func readSandboxShares(q querier, id string) (protocol.SandboxShares, error) {
	shares, err := get[protocol.SandboxShares](q, "sandbox-shares", id)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.SandboxShares{Shares: []protocol.SandboxShare{}}, nil
	}
	if err != nil {
		return shares, databaseUnavailable()
	}
	if shares.Shares == nil {
		shares.Shares = []protocol.SandboxShare{}
	}
	return shares, nil
}

// Callers authenticate membership before consulting resource authority. Device
// identities never inherit user permissions, and actor-specific access is only
// attached to response copies.
func (s *Server) sandboxAccess(q querier, a actor, b protocol.Sandbox) (protocol.SandboxAccess, error) {
	if !s.inProject(a, b.Project) {
		return protocol.SandboxAccess{}, nil
	}
	if a.node != nil || a.role == "" || canRead(a, b.Owner) || b.AccessRevoked || b.Desired == "deleted" {
		return sandboxPermissions(a, b, nil, false), nil
	}
	shares, err := readSandboxShares(q, b.ID)
	if err != nil {
		return protocol.SandboxAccess{}, err
	}
	ownerActive := false
	for _, share := range shares.Shares {
		if share.Subject == a.subject {
			role, err := s.tenant.MemberRole(q, a.project, b.Owner)
			if err != nil {
				return protocol.SandboxAccess{}, err
			}
			ownerActive = role != ""
			break
		}
	}
	return sandboxPermissions(a, b, shares.Shares, ownerActive), nil
}

func sandboxPermissions(a actor, b protocol.Sandbox, shares []protocol.SandboxShare, ownerActive bool) protocol.SandboxAccess {
	access := protocol.SandboxAccess{}
	if a.node != nil || a.role == "" {
		return access
	}
	if canRead(a, b.Owner) {
		access.View = true
		access.Use = a.role != "viewer" && !b.AccessRevoked
		access.Manage = a.role != "viewer"
		access.Share = a.role != "viewer" && !b.AccessRevoked && b.Desired != "deleted"
		access.Delete = a.role != "viewer"
		return access
	}
	if b.AccessRevoked || b.Desired == "deleted" || !ownerActive {
		return access
	}
	for _, share := range shares {
		if share.Subject != a.subject {
			continue
		}
		switch share.Permission {
		case "view":
			access.View = true
		case "use":
			access.View, access.Use = true, a.role != "viewer"
		case "manage":
			access.View, access.Use, access.Manage = true, a.role != "viewer", a.role != "viewer"
		}
		break
	}
	return access
}

// Inventory requests read shares and member revocations with the resource data
// in one database round trip, rather than querying for every displayed VM.
func (s *Server) sandboxInventory(a actor, objects []storedObject) ([]protocol.Sandbox, map[string]bool, error) {
	boxes, err := decodeKind[protocol.Sandbox](objects, "sandbox")
	if err != nil {
		return nil, nil, err
	}
	shares := map[string][]protocol.SandboxShare{}
	revoked := map[string]bool{}
	for _, object := range objects {
		switch object.kind {
		case "sandbox-shares":
			var value protocol.SandboxShares
			if err := json.Unmarshal(object.data, &value); err != nil {
				return nil, nil, databaseUnavailable()
			}
			shares[object.id] = value.Shares
		case "revoked-member":
			revoked[object.id] = true
		}
	}
	out := []protocol.Sandbox{}
	visible := make(map[string]bool, len(boxes))
	for _, box := range boxes {
		if !a.projects[box.Project] {
			continue
		}
		active := false
		if len(shares[box.ID]) > 0 && !canRead(a, box.Owner) {
			if _, static := s.tenant.(staticTenant); static {
				active = s.cfg.Members[box.Owner] != "" && !revoked[box.Owner]
			} else {
				role, err := s.tenant.MemberRole(s.store.db, a.project, box.Owner)
				if err != nil {
					return nil, nil, err
				}
				active = role != ""
			}
		}
		access := sandboxPermissions(a, box, shares[box.ID], active)
		visible[box.ID] = access.View
		if access.View {
			box.Access = &access
			if access.Use {
				box.ListeningPorts = s.sandboxListeningPorts(box)
			} else {
				box.ListeningPorts = nil
			}
			out = append(out, box)
		}
	}
	return out, visible, nil
}

func operationInInventory(a actor, op protocol.Operation, visible map[string]bool) bool {
	if a.role == "owner" {
		return true
	}
	if allowed, exists := visible[op.SandboxID]; exists {
		return allowed
	}
	return canRead(a, op.Actor)
}

func (s *Server) operationVisible(q querier, a actor, op protocol.Operation) (bool, error) {
	if a.role == "owner" {
		return true, nil
	}
	b, err := get[protocol.Sandbox](q, "sandbox", op.SandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return canRead(a, op.Actor), nil
	}
	if err != nil {
		return false, databaseUnavailable()
	}
	access, err := s.sandboxAccess(q, a, b)
	return access.View, err
}

func sandboxSharingPath(path string) (id, action string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/v1/sandboxes/"), "/")
	if !strings.HasPrefix(path, "/v1/sandboxes/") || len(parts) < 2 || !protocol.ValidID(parts[0]) {
		return "", "", false
	}
	if len(parts) == 2 && (parts[1] == "shares" || parts[1] == "access") {
		return parts[0], parts[1], true
	}
	if len(parts) == 3 && parts[1] == "shares" && parts[2] == "revoke" {
		return parts[0], "revoke", true
	}
	return "", "", false
}

func (s *Server) sharing(w http.ResponseWriter, r *http.Request, a actor, id, action string) error {
	b, err := get[protocol.Sandbox](s.store.db, "sandbox", id)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "sandbox not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	access, err := s.sandboxAccess(s.store.db, a, b)
	if err != nil {
		return err
	}
	if !access.View {
		return fail(404, "not_found", "sandbox not found")
	}
	if action == "access" {
		if r.Method != "GET" {
			return fail(405, "method", "unsupported method")
		}
		write(w, 200, access)
		return nil
	}
	if !canWrite(a, b.Owner) {
		return fail(403, "forbidden", "sandbox owner or project owner required")
	}
	shares, err := readSandboxShares(s.store.db, id)
	if err != nil {
		return err
	}
	if action == "shares" && r.Method == "GET" {
		write(w, 200, shares)
		return nil
	}
	if r.Method != "POST" {
		return fail(405, "method", "unsupported method")
	}
	var req protocol.SandboxShare
	if action == "revoke" {
		var revoke struct {
			Subject string `json:"subject"`
		}
		if err := read(r, &revoke); err != nil {
			return err
		}
		req.Subject = revoke.Subject
	} else if err := read(r, &req); err != nil {
		return err
	}
	if req.Subject == "" || req.Subject == b.Owner || req.Subject == a.subject || len(req.Subject) > 1024 {
		return fail(400, "invalid_share", "select another project member")
	}
	if action != "revoke" {
		if !access.Share {
			return fail(403, "access_revoked", "sandbox cannot be shared")
		}
		ownerRole, err := s.tenant.MemberRole(s.store.db, a.project, b.Owner)
		if err != nil {
			return err
		}
		if ownerRole == "" {
			return fail(403, "access_revoked", "sandbox owner is no longer active")
		}
		role, err := s.tenant.MemberRole(s.store.db, a.project, req.Subject)
		if err != nil {
			return err
		}
		if role == "owner" {
			return fail(400, "invalid_share", "project administrators already have full access")
		}
		if role == "" || (req.Permission != "view" && req.Permission != "use" && req.Permission != "manage") || (role == "viewer" && req.Permission != "view") {
			return fail(400, "invalid_share", "active project member and compatible view, use or manage permission required")
		}
	}
	updated := protocol.SandboxShares{Shares: []protocol.SandboxShare{}}
	previous := ""
	for _, share := range shares.Shares {
		if share.Subject == req.Subject {
			previous = share.Permission
		} else {
			updated.Shares = append(updated.Shares, share)
		}
	}
	if action != "revoke" {
		updated.Shares = append(updated.Shares, req)
	}
	sort.Slice(updated.Shares, func(i, j int) bool { return updated.Shares[i].Subject < updated.Shares[j].Subject })
	if previous == req.Permission {
		write(w, 200, updated)
		return nil
	}
	err = s.tx(func(tx *storeTx) error {
		if err := put(tx, "sandbox-shares", id, updated); err != nil {
			return err
		}
		if req.Permission != "use" && req.Permission != "manage" {
			role, e := s.tenant.MemberRole(tx, a.project, req.Subject)
			if e != nil {
				return e
			}
			if role != "owner" && req.Subject != b.Owner {
				if e = s.disableSSH(tx, b, req.Subject); e != nil {
					return e
				}
			}
		}
		grants, err := list[protocol.Grant](tx, "grant")
		if err != nil {
			return err
		}
		for _, grant := range grants {
			if s.inProject(a, grant.Project) && grant.Actor == req.Subject && grant.TargetSandboxID == id && s.now().Before(grant.ExpiresAt) {
				if err := s.revokeGrant(tx, grant.ID); err != nil {
					return err
				}
			}
		}
		// Recheck on dispatch as well; cancel queued authority in the same
		// transaction so a subsequent request cannot observe a stale allow.
		if req.Permission != "manage" {
			ops, err := list[queuedOperation](tx, "operation")
			if err != nil {
				return err
			}
			for _, op := range ops {
				if s.inProject(a, op.Project) && op.Actor == req.Subject && op.SandboxID == id && op.cancelOnAccessLoss(b) {
					if op.hasPendingQuota() {
						if err := s.tenant.ReleaseQuota(tx, op.SandboxID, "cancelled"); err != nil {
							return err
						}
					}
					if err := s.cancelOperation(tx, op, "sandbox sharing permission changed"); err != nil {
						return err
					}
				}
			}
		}
		if err := bumpPolicy(tx); err != nil {
			return err
		}
		verb := "sandbox.share.set"
		if action == "revoke" {
			verb = "sandbox.share.revoke"
		}
		return s.audit(tx, a.subject, verb, id+":"+req.Subject+":"+req.Permission)
	})
	if err != nil {
		return err
	}
	write(w, 200, updated)
	return nil
}
