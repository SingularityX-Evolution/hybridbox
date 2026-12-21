package control

import (
	"database/sql"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// The sbx server opts in even for closed registration with unlimited quotas.
// Existing single-project embedders depend on the static identity fast path.
// Once a directory exists it is authoritative, including after a restart
// with all registration and quota flags removed.
var directoryEnabled atomic.Bool

// EnableTenantDirectory enables multi-project control for subsequent servers
// in this process, including fresh closed installations.
func EnableTenantDirectory() { directoryEnabled.Store(true) }

func init() {
	newTenantAuthorizer = func(s *Server) tenantAuthorizer {
		if !directoryEnabled.Load() && s.cfg.RegistrationMode == protocol.RegistrationClosed &&
			len(s.cfg.RegistrationDomains) == 0 && s.cfg.DefaultQuota == (protocol.QuotaSpec{}) {
			var present int
			err := s.store.db.QueryRow("SELECT 1 FROM organizations LIMIT 1").Scan(&present)
			if errors.Is(err, sql.ErrNoRows) {
				return staticTenant{s}
			}
		}
		d := &tenantDirectory{s: s}
		d.startErr = s.tx(d.bootstrap)
		return d
	}
}

type tenantDirectory struct {
	s *Server
	// The frozen factory cannot return an error. Never serve a partial seed.
	startErr error
}

func tenantDenied() error  { return fail(403, "forbidden", "project membership required") }
func tenantMissing() error { return fail(404, "not_found", "tenant resource not found") }
func tenantInvalid() error { return fail(400, "invalid_request", "invalid tenant request") }
func tenantMethod() error  { return fail(405, "method", "unsupported method") }

const (
	insertOrgSQL     = "INSERT INTO organizations(org_id,slug,name,created_by,personal,created_at,disabled) VALUES($1,$2,$3,$4,$5,$6,0)"
	insertProjectSQL = "INSERT INTO projects(project_id,org_id,slug,name,created_by,created_at,disabled) VALUES($1,$2,$3,$4,$5,$6,0)"
)

// The default project and organization share the configured ID. Empty
// created_by/added_by distinguishes configuration from OIDC mutations.
func (d *tenantDirectory) bootstrap(tx *storeTx) error {
	id := d.s.cfg.Project
	now := d.s.now().UnixMilli()
	var creator, org string
	err := tx.QueryRow("SELECT created_by FROM organizations WHERE org_id=$1", id).Scan(&creator)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.Exec(insertOrgSQL, id, id, id, "", 0, now)
	}
	if err != nil || creator != "" {
		return databaseUnavailable()
	}
	err = tx.QueryRow("SELECT org_id,created_by FROM projects WHERE project_id=$1", id).Scan(&org, &creator)
	if errors.Is(err, sql.ErrNoRows) {
		org = id
		_, err = tx.Exec(insertProjectSQL, id, id, id, id, "", now)
	}
	if err != nil || org != id || creator != "" {
		return databaseUnavailable()
	}
	if err := d.syncMembers(tx, now); err != nil {
		return err
	}
	return d.seedReservations(tx)
}

const activeProjectsSQL = " FROM projects p JOIN organizations o ON o.org_id=p.org_id WHERE p.disabled=0 AND o.disabled=0"

func (d *tenantDirectory) ProjectActive(q querier, id string) (bool, error) {
	if d.startErr != nil {
		return false, databaseUnavailable()
	}
	var found int
	err := q.QueryRow("SELECT 1"+activeProjectsSQL+" AND p.project_id=$1", id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, databaseUnavailable()
	}
	return true, nil
}

func (d *tenantDirectory) AllowsProject(q querier, a actor, id string) (bool, error) {
	if a.project == "" || a.project != d.s.projectOf(id) || a.node != nil {
		return false, nil
	}
	role, err := d.MemberRole(q, a.project, a.subject)
	return role != "" && role == a.role, err
}
func (d *tenantDirectory) VisibleProjectIDs(q querier, a actor) (map[string]bool, error) {
	ok, err := d.AllowsProject(q, a, a.project)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, tenantDenied()
	}
	return map[string]bool{a.project: true}, nil
}

func (d *tenantDirectory) canRegister(a actor) bool {
	if a.token == nil || a.token.Subject != a.subject || a.node != nil || a.relayReporter || !validTenantSubject(a.subject) {
		return false
	}
	switch d.s.cfg.RegistrationMode {
	case protocol.RegistrationOpen:
		return true
	case protocol.RegistrationOIDCDomain:
		var claims struct {
			Email    string `json:"email"`
			Verified bool   `json:"email_verified"`
		}
		if a.token.Claims(&claims) != nil || !claims.Verified || strings.Count(claims.Email, "@") != 1 {
			return false
		}
		addr, err := mail.ParseAddress(claims.Email)
		if err != nil || addr.Address != claims.Email {
			return false
		}
		_, domain, _ := strings.Cut(addr.Address, "@")
		for _, allowed := range d.s.cfg.RegistrationDomains {
			if strings.EqualFold(domain, strings.TrimSpace(allowed)) {
				return true
			}
		}
	}
	return false
}

func (d *tenantDirectory) register(a actor) (protocol.ProjectMember, error) {
	if !d.canRegister(a) {
		return protocol.ProjectMember{}, tenantDenied()
	}
	org, id := protocol.NewID("org"), protocol.NewID("project")
	now := d.s.now().UTC().Truncate(time.Millisecond)
	m := protocol.ProjectMember{Subject: a.subject, Role: "owner", AddedBy: a.subject, AddedAt: now, OrgID: org, ProjectID: id}
	err := d.s.tx(func(tx *storeTx) error {
		// A disabled or revoked account must not re-enter as a new user.
		var seen int
		err := tx.QueryRow("SELECT 1 FROM memberships WHERE subject=$1 UNION ALL SELECT 1 FROM objects WHERE kind='revoked-member' AND id=$1 LIMIT 1", a.subject).Scan(&seen)
		if err == nil {
			return tenantDenied()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err = tx.Exec(insertOrgSQL, org, org, "Personal", a.subject, 1, now.UnixMilli()); err != nil {
			return err
		}
		if _, err = tx.Exec(insertProjectSQL, id, org, "personal", "Personal", a.subject, now.UnixMilli()); err != nil {
			return err
		}
		if err = storeMember(tx, m); err != nil {
			return err
		}
		if err = setQuota(tx, "user", userQuotaID(id, a.subject), d.s.cfg.DefaultQuota); err != nil {
			return err
		}
		return d.s.audit(tx, a.subject, "tenant.register", id)
	})
	return m, err
}

func (d *tenantDirectory) AuthorizeActor(q querier, r *http.Request, a *actor, requested string) error {
	if d.startErr != nil {
		return databaseUnavailable()
	}
	if a.node != nil || a.relayReporter || !validTenantSubject(a.subject) ||
		(requested != "" && !protocol.ValidID(requested)) || (r != nil && len(r.Header.Values("X-HBX-Project")) > 1) {
		return tenantDenied()
	}
	entries, err := d.memberships(q, a.subject, requested)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		// Ordering puts the configured project first, then a personal
		// project, then the oldest remaining active membership.
		m := entries[0]
		a.orgID, a.project, a.role = m.OrgID, m.ProjectID, m.Role
		return nil
	}
	if requested != "" || r == nil || q != d.s.store.db ||
		!((r.URL.Path == "/v1/identity" && r.Method == "GET") || (r.URL.Path == "/v1/register" && r.Method == "POST")) {
		return tenantDenied()
	}
	m, err := d.register(*a)
	if err != nil {
		return err
	}
	a.orgID, a.project, a.role = m.OrgID, m.ProjectID, m.Role
	return nil
}

func (d *tenantDirectory) EnrichIdentity(q querier, a actor, out map[string]any) error {
	members, err := d.memberships(q, a.subject, "")
	if err != nil {
		return err
	}
	limits, err := readLimits(q, a.orgID, a.project, a.subject)
	if err != nil {
		return err
	}
	quota := limits.effective(d.s.cfg.DefaultQuota)
	out["org_id"], out["projects"], out["quota"] = a.orgID, members, &quota
	return nil
}

func (d *tenantDirectory) HandleTenantRoute(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	if !tenantRoute(r.URL.Path) {
		return false, nil
	}
	return true, d.route(w, r, a)
}

func (d *tenantDirectory) route(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.token == nil || a.token.Subject != a.subject || a.node != nil || a.relayReporter {
		return tenantDenied()
	}
	path := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	requested := strings.TrimSpace(r.Header.Get("X-HBX-Project"))
	if path[0] == "register" {
		if len(path) != 1 {
			return tenantMissing()
		}
		if !d.canRegister(a) {
			return tenantDenied()
		}
		if r.Method != "POST" {
			return tenantMethod()
		}
		if err := readJSON(r, &struct{}{}, true); err != nil {
			return err
		}
	}
	if err := d.AuthorizeActor(d.s.store.db, r, &a, requested); err != nil {
		return err
	}
	switch path[0] {
	case "register":
		out := map[string]any{"subject": a.subject, "project": a.project, "role": a.role}
		if err := d.EnrichIdentity(d.s.store.db, a, out); err != nil {
			return err
		}
		write(w, 200, out)
		return nil
	case "quotas":
		if len(path) == 1 {
			return d.quotas(w, r, a)
		}
	case "projects", "orgs":
		if len(path) >= 3 && path[0] == "projects" && path[2] == "members" {
			if path[1] != a.project {
				return tenantMissing()
			}
			return d.members(w, r, a, path[3:])
		}
		return d.directory(w, r, a, path)
	}
	return tenantMissing()
}

// Only the creator may administer an organization. For the compatibility
// organization, that authority belongs to owners of its original project.
// A creator can also provision the first project in an empty organization.
func (d *tenantDirectory) orgAdmin(q querier, a actor, org string) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	if org == d.s.cfg.Project {
		if a.project == org {
			return nil
		}
		if a.orgID != org {
			return tenantMissing()
		}
		return tenantDenied()
	}
	var creator string
	var projects int
	err := q.QueryRow("SELECT created_by,(SELECT COUNT(*) FROM projects WHERE org_id=$1) FROM organizations WHERE org_id=$1 AND disabled=0", org).Scan(&creator, &projects)
	if errors.Is(err, sql.ErrNoRows) {
		return tenantMissing()
	}
	if err != nil {
		return databaseUnavailable()
	}
	if creator != a.subject || (projects > 0 && a.orgID != org) {
		if a.orgID != org {
			return tenantMissing()
		}
		return tenantDenied()
	}
	return nil
}

func (d *tenantDirectory) directory(w http.ResponseWriter, r *http.Request, a actor, path []string) error {
	isOrg := path[0] == "orgs"
	if len(path) == 1 && r.Method == "POST" {
		return d.createTenant(w, r, a, isOrg)
	}
	if len(path) > 1 {
		want := a.project
		if isOrg {
			want = a.orgID
		}
		if path[1] != want {
			// An empty organization has no project to bind yet.
			if !isOrg || !protocol.ValidID(path[1]) {
				return tenantMissing()
			}
			if err := d.orgAdmin(d.s.store.db, a, path[1]); err != nil {
				return err
			}
		}
		if (len(path) == 3 && path[2] == "disable" && r.Method == "POST") || (len(path) == 2 && r.Method == "DELETE") {
			return d.disable(w, a, isOrg, path[1])
		}
		if len(path) != 2 {
			return tenantMissing()
		}
	}
	if r.Method != "GET" {
		return tenantMethod()
	}
	var id string
	if len(path) == 2 {
		id = path[1]
	}
	if isOrg {
		orgs, err := d.organizations(a, id)
		if err != nil {
			return err
		}
		return writeDirectory(w, id, orgs)
	}
	projects, err := d.projects(a, id)
	if err != nil {
		return err
	}
	return writeDirectory(w, id, projects)
}

func writeDirectory[T any](w http.ResponseWriter, id string, items []T) error {
	if id == "" {
		write(w, 200, items)
		return nil
	}
	if len(items) != 1 {
		return tenantMissing()
	}
	write(w, 200, items[0])
	return nil
}

const projectListSQL = `SELECT p.project_id,p.org_id,p.slug,p.name,p.created_by,p.created_at` + activeMembershipsSQL + `
 AND m.subject=$2 AND ($3='' OR p.project_id=$3) ORDER BY p.created_at,p.project_id`

func (d *tenantDirectory) projects(a actor, id string) ([]protocol.Project, error) {
	rows, err := d.s.store.db.Query(projectListSQL, d.s.cfg.Project, a.subject, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Project{}
	for rows.Next() {
		var p protocol.Project
		var created int64
		if err := rows.Scan(&p.ID, &p.OrgID, &p.Slug, &p.Name, &p.CreatedBy, &created); err != nil {
			return nil, err
		}
		p.CreatedAt = time.UnixMilli(created).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

const orgListSQL = `SELECT org_id,slug,name,created_by,created_at,personal FROM organizations
 WHERE disabled=0 AND ($3='' OR org_id=$3) AND
 (org_id IN (SELECT m.org_id` + activeMembershipsSQL + ` AND m.subject=$2)
 OR (created_by=$2 AND LENGTH(created_by)=LENGTH($2) AND NOT EXISTS
 (SELECT 1 FROM projects WHERE projects.org_id=organizations.org_id)))
 ORDER BY created_at,org_id`

func (d *tenantDirectory) organizations(a actor, id string) ([]protocol.Organization, error) {
	rows, err := d.s.store.db.Query(orgListSQL, d.s.cfg.Project, a.subject, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Organization{}
	for rows.Next() {
		var o protocol.Organization
		var created int64
		if err := rows.Scan(&o.ID, &o.Slug, &o.Name, &o.CreatedBy, &created, &o.Personal); err != nil {
			return nil, err
		}
		o.CreatedAt = time.UnixMilli(created).UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}

func (d *tenantDirectory) createTenant(w http.ResponseWriter, r *http.Request, a actor, isOrg bool) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	var req struct {
		Slug  string `json:"slug"`
		Name  string `json:"name"`
		OrgID string `json:"org_id"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = req.Slug
	}
	if !protocol.ValidID(req.Slug) || len(req.Name) > 255 || strings.ContainsRune(req.Name, 0) || (isOrg && req.OrgID != "") {
		return tenantInvalid()
	}
	if req.OrgID == "" {
		req.OrgID = a.orgID
	}
	now := d.s.now().UTC().Truncate(time.Millisecond)
	var result any
	err := d.s.tx(func(tx *storeTx) error {
		var exists int
		var err error
		if isOrg {
			err = tx.QueryRow("SELECT 1 FROM organizations WHERE slug=$1", req.Slug).Scan(&exists)
		} else {
			if err = d.orgAdmin(tx, a, req.OrgID); err != nil {
				return err
			}
			err = tx.QueryRow("SELECT 1 FROM projects WHERE org_id=$1 AND slug=$2", req.OrgID, req.Slug).Scan(&exists)
		}
		if err == nil {
			return fail(409, "slug_conflict", "slug already in use")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if isOrg {
			id := protocol.NewID("org")
			if _, err = tx.Exec(insertOrgSQL, id, req.Slug, req.Name, a.subject, 0, now.UnixMilli()); err != nil {
				return err
			}
			result = protocol.Organization{ID: id, Slug: req.Slug, Name: req.Name, CreatedBy: a.subject, CreatedAt: now}
			return d.s.audit(tx, a.subject, "org.create", id)
		}
		id := protocol.NewID("project")
		if _, err = tx.Exec(insertProjectSQL, id, req.OrgID, req.Slug, req.Name, a.subject, now.UnixMilli()); err != nil {
			return err
		}
		if err = storeMember(tx, protocol.ProjectMember{ProjectID: id, OrgID: req.OrgID, Subject: a.subject, Role: "owner", AddedBy: a.subject, AddedAt: now}); err != nil {
			return err
		}
		result = protocol.Project{ID: id, OrgID: req.OrgID, Slug: req.Slug, Name: req.Name, CreatedBy: a.subject, CreatedAt: now}
		return d.s.audit(tx, a.subject, "project.create", id)
	})
	if err != nil {
		return err
	}
	write(w, 201, result)
	return nil
}

func (d *tenantDirectory) disable(w http.ResponseWriter, a actor, isOrg bool, id string) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	err := d.s.tx(func(tx *storeTx) error {
		stmt, action := "UPDATE projects SET disabled=1 WHERE project_id=$1", "project.disable"
		if isOrg {
			if err := d.orgAdmin(tx, a, id); err != nil {
				return err
			}
			stmt, action = "UPDATE organizations SET disabled=1 WHERE org_id=$1", "org.disable"
		}
		if _, err := tx.Exec(stmt, id); err != nil {
			return err
		}
		if err := d.closeDisabledReservations(tx, isOrg, id); err != nil {
			return err
		}
		if err := bumpPolicy(tx); err != nil {
			return err
		}
		return d.s.audit(tx, a.subject, action, id)
	})
	if err != nil {
		return err
	}
	write(w, 200, map[string]bool{"disabled": true})
	return nil
}
