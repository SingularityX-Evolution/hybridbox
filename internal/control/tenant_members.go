package control

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func validTenantSubject(sub string) bool {
	return sub != "" && len(sub) <= 1024 && utf8.ValidString(sub) && !strings.ContainsAny(sub, "\x00\r\n")
}

func validTenantRole(role string) bool {
	return role == "owner" || role == "operator" || role == "viewer"
}

const storeMemberSQL = `INSERT INTO memberships(project_id,subject,org_id,role,added_by,added_at,revoked)
 VALUES($1,$2,$3,$4,$5,$6,0) ON CONFLICT(project_id,subject) DO UPDATE SET
 role=excluded.role,added_by=excluded.added_by,added_at=excluded.added_at,revoked=0`

func storeMember(tx *storeTx, m protocol.ProjectMember) error {
	_, err := tx.Exec(storeMemberSQL, m.ProjectID, m.Subject, m.OrgID, m.Role, m.AddedBy, m.AddedAt.UnixMilli())
	return err
}

// Keep config-managed rows in sync, without overwriting explicit changes or
// resurrecting removed members. Historical revocations remain authoritative.
func (d *tenantDirectory) syncMembers(tx *storeTx, now int64) error {
	project := d.s.cfg.Project
	rows, err := tx.Query("SELECT subject,role,added_by,revoked FROM memberships WHERE project_id=$1", project)
	if err != nil {
		return err
	}
	defer rows.Close()
	type member struct {
		role, by string
		revoked  bool
	}
	current := map[string]member{}
	for rows.Next() {
		var sub string
		var m member
		if err := rows.Scan(&sub, &m.role, &m.by, &m.revoked); err != nil {
			return err
		}
		current[sub] = m
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for sub, m := range current {
		if m.by != "" || m.revoked {
			continue
		}
		if role := d.s.cfg.Members[sub]; role == "" {
			if _, err := tx.Exec("DELETE FROM memberships WHERE project_id=$1 AND subject=$2", project, sub); err != nil {
				return err
			}
		} else if role != m.role {
			if _, err := tx.Exec("UPDATE memberships SET role=$1 WHERE project_id=$2 AND subject=$3", role, project, sub); err != nil {
				return err
			}
		}
	}
	for sub, role := range d.s.cfg.Members {
		if _, ok := current[sub]; ok {
			continue
		}
		if !validTenantSubject(sub) {
			return tenantInvalid()
		}
		if err := storeMember(tx, protocol.ProjectMember{OrgID: project, ProjectID: project, Subject: sub, Role: role, AddedAt: time.UnixMilli(now)}); err != nil {
			return err
		}
	}
	return nil
}

const activeMembershipsSQL = `
 FROM memberships m JOIN projects p ON p.project_id=m.project_id AND p.org_id=m.org_id
 JOIN organizations o ON o.org_id=p.org_id
 WHERE m.revoked=0 AND p.disabled=0 AND o.disabled=0
 AND (m.project_id<>$1 OR NOT EXISTS (SELECT 1 FROM objects WHERE kind='revoked-member' AND id=m.subject))
`

const membershipFilter = activeMembershipsSQL + `
 AND (m.subject=$2 OR $2 IS NULL) AND (m.project_id=$3 OR $3 IS NULL)
 ORDER BY CASE WHEN m.project_id=$1 THEN 0 WHEN o.personal=1 AND o.created_by=m.subject THEN 1 ELSE 2 END,
 m.added_at,m.project_id,m.subject`

// A lookup always binds at least one dimension. No inactive rows escape
// through directory listings, dispatch checks, or reauthorization.
func (d *tenantDirectory) memberships(q querier, subject, project string) ([]protocol.ProjectMember, error) {
	return d.memberDetails(q, subject, project, nil, false)
}

// Fetch presentation fields only for identity and member views. Keep the
// authorization path independent of optional profile data.
func (d *tenantDirectory) memberDetails(q querier, subject, project string, workspaces *[]protocol.Workspace, profiles bool) ([]protocol.ProjectMember, error) {
	if d.startErr != nil {
		return nil, databaseUnavailable()
	}
	if subject == "" && project == "" {
		return nil, tenantDenied()
	}
	columns := "SELECT m.org_id,m.project_id,m.subject,m.role,m.added_by,m.added_at"
	if workspaces != nil {
		columns += ",p.slug,p.name,o.name,o.personal"
	}
	if profiles {
		columns += ",(SELECT data FROM objects WHERE kind='user-profile' AND id=m.subject)"
	}
	rows, err := q.Query(columns+membershipFilter, d.s.cfg.Project,
		sql.NullString{String: subject, Valid: subject != ""},
		sql.NullString{String: project, Valid: project != ""})
	if err != nil {
		return nil, databaseUnavailable()
	}
	defer rows.Close()
	out := []protocol.ProjectMember{}
	for rows.Next() {
		var m protocol.ProjectMember
		var added int64
		var workspace protocol.Workspace
		var raw []byte
		fields := []any{&m.OrgID, &m.ProjectID, &m.Subject, &m.Role, &m.AddedBy, &added}
		if workspaces != nil {
			fields = append(fields, &workspace.Slug, &workspace.Name, &workspace.OrgName, &workspace.Personal)
		}
		if profiles {
			fields = append(fields, &raw)
		}
		if err := rows.Scan(fields...); err != nil {
			return nil, databaseUnavailable()
		}
		if (subject != "" && subject != m.Subject) || (project != "" && project != m.ProjectID) {
			return nil, tenantDenied()
		}
		if !validTenantRole(m.Role) || !protocol.ValidID(m.ProjectID) || !protocol.ValidID(m.OrgID) || !validTenantSubject(m.Subject) {
			return nil, databaseUnavailable()
		}
		if workspaces != nil {
			workspace.ProjectID, workspace.OrgID, workspace.Role = m.ProjectID, m.OrgID, m.Role
			*workspaces = append(*workspaces, workspace)
		}
		if len(raw) > 0 && json.Unmarshal(raw, &m.UserProfile) != nil {
			return nil, databaseUnavailable()
		}
		m.AddedAt = time.UnixMilli(added).UTC()
		out = append(out, m)
	}
	if rows.Err() != nil {
		return nil, databaseUnavailable()
	}
	return out, nil
}

func (d *tenantDirectory) MemberRole(q querier, project, subject string) (string, error) {
	if project == "" || subject == "" {
		return "", nil
	}
	m, err := d.memberships(q, subject, project)
	if err != nil || len(m) == 0 {
		return "", err
	}
	return m[0].Role, nil
}

func (d *tenantDirectory) ListMembers(q querier, a actor) ([]protocol.Member, error) {
	if a.project == "" || a.node != nil {
		return nil, tenantDenied()
	}
	members, err := d.memberDetails(q, "", a.project, nil, true)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.Member, 0, len(members))
	authorized := false
	for _, m := range members {
		authorized = authorized || m.Subject == a.subject && m.Role == a.role
		out = append(out, protocol.Member{Subject: m.Subject, Role: m.Role, UserProfile: m.UserProfile})
	}
	if !authorized {
		return nil, tenantDenied()
	}
	return out, nil
}

func (d *tenantDirectory) checkMemberChange(tx *storeTx, a actor, subject, role string) (string, error) {
	if err := requireOwner(a); err != nil {
		return "", err
	}
	members, err := d.ListMembers(tx, a)
	if err != nil {
		return "", err
	}
	var old string
	owners := 0
	for _, m := range members {
		if m.Subject == subject {
			old = m.Role
		}
		if m.Role == "owner" {
			owners++
		}
	}
	if role == "" && old == "" {
		return "", tenantMissing()
	}
	if old == "owner" && role != "owner" && owners <= 1 {
		return "", fail(409, "last_owner", "project must retain an owner")
	}
	return old, nil
}

func (d *tenantDirectory) RevokeMember(tx *storeTx, a actor, subject string) error {
	if _, err := d.checkMemberChange(tx, a, subject, ""); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE memberships SET revoked=1 WHERE project_id=$1 AND subject=$2", a.project, subject); err != nil {
		return err
	}
	if a.project == d.s.cfg.Project {
		return put(tx, "revoked-member", subject, true)
	}
	return nil
}

func (d *tenantDirectory) members(w http.ResponseWriter, r *http.Request, a actor, tail []string) error {
	if len(tail) > 1 {
		return tenantMissing()
	}
	if r.Method == "GET" {
		var subject string
		if len(tail) == 1 {
			subject = tail[0]
			if !validTenantSubject(subject) {
				return tenantMissing()
			}
		}
		m, err := d.memberDetails(d.s.store.db, subject, a.project, nil, true)
		if err != nil {
			return err
		}
		return writeDirectory(w, subject, m)
	}
	if err := requireOwner(a); err != nil {
		return err
	}
	var req struct {
		Subject string `json:"subject"`
		Role    string `json:"role"`
	}
	switch {
	case r.Method == "DELETE" || r.Method == "POST" && len(tail) == 1 && tail[0] == "revoke":
		if r.Method == "DELETE" && len(tail) == 1 {
			req.Subject = tail[0]
		} else if err := read(r, &req); err != nil {
			return err
		}
		if !validTenantSubject(req.Subject) || req.Role != "" {
			return tenantInvalid()
		}
		// Reuse the existing transaction that cancels pending work and
		// revokes nodes, workloads, grants, links, and reservations.
		body, err := json.Marshal(map[string]string{"kind": "member", "id": req.Subject})
		if err != nil {
			return err
		}
		revoke := r.Clone(r.Context())
		revoke.Body = io.NopCloser(bytes.NewReader(body))
		return d.s.revoke(w, revoke, a)
	case r.Method == "PUT" || r.Method == "POST" && len(tail) == 0:
		if err := read(r, &req); err != nil {
			return err
		}
		if len(tail) == 1 {
			if req.Subject != "" && req.Subject != tail[0] {
				return tenantInvalid()
			}
			req.Subject = tail[0]
		}
		if !validTenantSubject(req.Subject) || !validTenantRole(req.Role) {
			return tenantInvalid()
		}
	default:
		return tenantMethod()
	}
	m := protocol.ProjectMember{OrgID: a.orgID, ProjectID: a.project, Subject: req.Subject, Role: req.Role, AddedBy: a.subject, AddedAt: d.s.now().UTC().Truncate(time.Millisecond)}
	err := d.s.tx(func(tx *storeTx) error {
		oldRole, err := d.checkMemberChange(tx, a, m.Subject, m.Role)
		if err != nil {
			return err
		}
		if err := storeMember(tx, m); err != nil {
			return err
		}
		if a.project == d.s.cfg.Project {
			if _, err := tx.Exec("DELETE FROM objects WHERE kind='revoked-member' AND id=$1", m.Subject); err != nil {
				return err
			}
		}
		if oldRole != "" && roleRank(m.Role) < roleRank(oldRole) {
			if err := d.demoteMember(tx, m); err != nil {
				return err
			}
		}
		if err := bumpPolicy(tx); err != nil {
			return err
		}
		return d.s.audit(tx, a.subject, "member.set", a.project+"/"+m.Subject)
	})
	if err != nil {
		return err
	}
	write(w, 200, m)
	return nil
}

func roleRank(role string) int {
	switch role {
	case "owner":
		return 3
	case "operator":
		return 2
	case "viewer":
		return 1
	}
	return 0
}

// Revoke every live grant in scope. An empty subject means all actors
// when a project or organization is disabled.
func (d *tenantDirectory) revokeGrants(tx *storeTx, projects map[string]bool, subject string) error {
	if e := d.s.recheckSSH(tx, projects, subject); e != nil {
		return e
	}
	grants, err := list[protocol.Grant](tx, "grant")
	if err != nil {
		return err
	}
	now := d.s.now()
	for _, g := range grants {
		if !projects[d.s.projectOf(g.Project)] || (subject != "" && g.Actor != subject) || !now.Before(g.ExpiresAt) {
			continue
		}
		if err := d.s.revokeGrant(tx, g.ID); err != nil {
			return err
		}
	}
	return nil
}

// Do not wait for an offline node to reauthorize its queue. Preserve work
// the new role still permits and cancel any transfer that lost access.
func (d *tenantDirectory) demoteMember(tx *storeTx, m protocol.ProjectMember) error {
	if err := d.revokeGrants(tx, map[string]bool{m.ProjectID: true}, m.Subject); err != nil {
		return err
	}
	ops, err := list[queuedOperation](tx, "operation")
	if err != nil {
		return err
	}
	a := actor{subject: m.Subject, project: m.ProjectID, orgID: m.OrgID, role: m.Role}
	for _, op := range ops {
		if !op.active() || op.Actor != a.subject || !d.s.inProject(a, op.Project) {
			continue
		}
		b, err := get[protocol.Sandbox](tx, "sandbox", op.SandboxID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if !op.cancelOnAccessLoss(b) {
			continue
		}
		if err == nil && (b.ID != op.SandboxID || !d.s.inProject(a, b.Project)) {
			return databaseUnavailable()
		}
		if err == nil {
			access, err := d.s.sandboxAccess(tx, a, b)
			if err != nil {
				return err
			}
			allowed := access.Manage
			switch op.Action {
			case "delete-compute", "resize":
				allowed = access.Delete
			case "create", "start", "snapshot-create":
				allowed = allowed && !b.AccessRevoked
			}
			if allowed {
				continue
			}
		}
		if op.hasPendingQuota() {
			if err := d.ReleaseQuota(tx, op.SandboxID, "cancelled"); err != nil {
				return err
			}
		}
		if err := d.s.cancelOperation(tx, op, "project role changed"); err != nil {
			return err
		}
	}
	return nil
}
