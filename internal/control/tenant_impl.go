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

var directoryEnabled atomic.Bool

// EnableTenantDirectory opts all subsequent New and NewSupervisor calls in
// this process into the directory. Call it before constructing a server (as
// hbx does). It does not change an already running server.
//
// By default, control.New keeps the legacy single-project identity fast path
// only for closed registration, no domains, zero defaults and no organizations.
// To upgrade such an embedder, stop it and opt in before reopening the same
// store. The configured project, members and existing revocations carry over.
// Directory mode enforces project headers and returns enriched identities.
// Once seeded, the store remains in directory mode across process restarts,
// even if all registration and quota options are subsequently removed.
func EnableTenantDirectory() { directoryEnabled.Store(true) }

func init() {
	newTenantAuthorizer = func(s *Server) tenantAuthorizer {
		if !directoryEnabled.Load() && s.cfg.RegistrationMode == protocol.RegistrationClosed &&
			s.cfg.MaxOrgsPerUser == 0 && len(s.cfg.RegistrationDomains) == 0 && s.cfg.DefaultQuota == (protocol.QuotaSpec{}) {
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
	// Optional test hooks counting SQL queries and loaded reservation rows
	// issued by batched heartbeat quota checks.
	quotaQueryHook func()
	quotaRowsHook  func(int)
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
	if err := d.upgradePersonalLimits(tx); err != nil {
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

// A project owner is not necessarily a platform administrator. MemberRole
// joins active projects and organizations and checks legacy revocations too.
func (d *tenantDirectory) platformAdmin(q querier, a actor) (bool, error) {
	if a.node != nil || a.relayReporter || !validTenantSubject(a.subject) {
		return false, nil
	}
	role, err := d.MemberRole(q, d.s.cfg.Project, a.subject)
	return role == "owner", err
}

func platformDenied() error {
	return fail(403, "forbidden", "active root project owner required")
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

const registrationBlockSQL = `SELECT 1 FROM objects WHERE kind='revoked-member' AND id=$1
 UNION ALL SELECT 1 FROM memberships WHERE project_id=$2 AND subject=$1 AND revoked=1 LIMIT 1`

// The original personal project has an immutable slug. Never substitute a
// sibling created by an older server for a disabled or revoked original.
const personalLookupSQL = `SELECT o.org_id,o.disabled,p.project_id FROM organizations o
 LEFT JOIN projects p ON p.org_id=o.org_id AND p.slug='personal' AND p.disabled=0
 WHERE o.personal=1 AND o.created_by=$1 AND LENGTH(o.created_by)=LENGTH($1)`

func (d *tenantDirectory) checkRegistrationBlock(q querier, subject string) error {
	var seen int
	err := q.QueryRow(registrationBlockSQL, subject, d.s.cfg.Project).Scan(&seen)
	if err == nil {
		return tenantDenied()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	return nil
}

func (d *tenantDirectory) register(a actor, requested string) (protocol.ProjectMember, error) {
	if !d.canRegister(a) {
		return protocol.ProjectMember{}, tenantDenied()
	}
	var m protocol.ProjectMember
	err := d.s.tx(func(tx *storeTx) error {
		// Memberships controlled by another tenant cannot veto registration.
		if err := d.checkRegistrationBlock(tx, a.subject); err != nil {
			return err
		}
		var org string
		var disabled bool
		var project sql.NullString
		err := tx.QueryRow(personalLookupSQL, a.subject).Scan(&org, &disabled, &project)
		if err == nil {
			if disabled || !project.Valid || (requested != "" && requested != project.String) {
				return tenantDenied()
			}
			members, err := d.memberships(tx, a.subject, project.String)
			if err != nil {
				return err
			}
			if len(members) != 1 || members[0].OrgID != org {
				return tenantDenied()
			}
			m = members[0]
			return d.s.admitRegistration(a.subject)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if requested != "" {
			return tenantDenied()
		}
		// Both explicit registration and first-time identity provisioning
		// reach this point only after eligibility and revocation checks.
		if err := d.s.admitRegistration(a.subject); err != nil {
			return err
		}
		// Server.mu and the store's exclusive writer lock serialize this
		// transaction with every other registration. Disabled personal
		// organizations still count, so closing one cannot recycle a slot.
		if limit := d.s.cfg.MaxOpenRegistrations; limit > 0 && d.s.cfg.RegistrationMode == protocol.RegistrationOpen {
			var count int
			if err := tx.QueryRow("SELECT COUNT(*) FROM organizations WHERE personal=1").Scan(&count); err != nil {
				return databaseUnavailable()
			}
			if count >= limit {
				return &apiError{status: 429, code: "registration_capacity_reached", msg: "open registration is full, please try again later or request a team invitation", retryAfter: 60}
			}
		}
		org, id := protocol.NewID("org"), protocol.NewID("project")
		now := d.s.now().UTC().Truncate(time.Millisecond)
		m = protocol.ProjectMember{Subject: a.subject, Role: "owner", AddedBy: a.subject, AddedAt: now, OrgID: org, ProjectID: id}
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
		if err = setQuota(tx, "org", org, d.s.cfg.DefaultQuota); err != nil {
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
	// An explicit registration always resolves the caller's own personal
	// space. An invitation to a team must not select that team instead.
	explicit := r != nil && r.URL.Path == "/v1/register" && r.Method == "POST"
	if !explicit {
		entries, err := d.memberships(q, a.subject, requested)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			m := entries[0]
			a.orgID, a.project, a.role = m.OrgID, m.ProjectID, m.Role
			return nil
		}
		if requested != "" || r == nil || r.URL.Path != "/v1/identity" || r.Method != "GET" {
			return tenantDenied()
		}
	}
	if q != d.s.store.db {
		return tenantDenied()
	}
	m, err := d.register(*a, requested)
	if err != nil {
		return err
	}
	a.orgID, a.project, a.role = m.OrgID, m.ProjectID, m.Role
	return nil
}

func (d *tenantDirectory) EnrichIdentity(q querier, a actor, out map[string]any) error {
	workspaces := []protocol.Workspace{}
	members, err := d.memberDetails(q, a.subject, "", &workspaces, false)
	if err != nil {
		return err
	}
	limits, err := readLimits(q, a.orgID, a.project, a.subject)
	if err != nil {
		return err
	}
	quota := limits.effective(d.s.cfg.DefaultQuota)
	out["org_id"], out["projects"], out["quota"] = a.orgID, members, &quota
	admin := false
	for _, member := range members {
		if member.ProjectID == d.s.cfg.Project && member.Role == "owner" {
			admin = true
		}
	}
	allowed, err := d.canCreateTeam(q, a.subject, admin)
	if err != nil {
		return err
	}
	out["workspaces"], out["can_create_team"] = workspaces, allowed
	return saveUserProfile(q, a)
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
	if d.startErr != nil {
		return databaseUnavailable()
	}
	if !validTenantSubject(a.subject) {
		return tenantDenied()
	}
	// Acceptance authorizes the verified subject using the invite itself.
	// No current membership (or selected project) is required.
	if r.URL.Path == "/v1/invites/accept" || r.URL.Path == "/v1/invites/redeem" {
		if r.Method != "POST" {
			return tenantMethod()
		}
		return d.acceptInvite(w, r, a)
	}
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
	case "workspaces":
		if len(path) != 1 {
			return tenantMissing()
		}
		if r.Method != "POST" {
			return tenantMethod()
		}
		return d.createWorkspace(w, r, a)
	case "quotas":
		if len(path) == 1 {
			return d.quotas(w, r, a)
		}
	case "projects", "orgs":
		if len(path) >= 3 && path[0] == "projects" && path[2] == "invites" {
			if path[1] != a.project || requested != a.project {
				return tenantDenied()
			}
			return d.invites(w, r, a, path[3:])
		}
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

// Organizational authority belongs to the creator, or to root owners for
// the compatibility organization. A platform admin explicitly admitted as
// an owner of a personal project may also disable its organization.
// A creator can also manage an organization with no active projects.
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
	var personal bool
	err := q.QueryRow("SELECT created_by,personal,(SELECT COUNT(*) FROM projects WHERE org_id=$1 AND disabled=0) FROM organizations WHERE org_id=$1 AND disabled=0", org).Scan(&creator, &personal, &projects)
	if errors.Is(err, sql.ErrNoRows) {
		return tenantMissing()
	}
	if err != nil {
		return databaseUnavailable()
	}
	if personal && creator != a.subject && a.orgID == org {
		admin, err := d.platformAdmin(q, a)
		if err != nil {
			return err
		}
		if admin {
			return nil
		}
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
 (SELECT 1 FROM projects WHERE projects.org_id=organizations.org_id AND projects.disabled=0)))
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
			var admin bool
			admin, err = d.platformAdmin(tx, a)
			if err != nil {
				return err
			}
			if !admin {
				return platformDenied()
			}
			err = tx.QueryRow("SELECT 1 FROM organizations WHERE slug=$1", req.Slug).Scan(&exists)
		} else {
			if err = d.orgAdmin(tx, a, req.OrgID); err != nil {
				return err
			}
			// Personal projects are provisioned only by register, including
			// when the previous project has since been disabled.
			var personal bool
			if err = tx.QueryRow("SELECT personal FROM organizations WHERE org_id=$1", req.OrgID).Scan(&personal); err != nil {
				return err
			}
			if personal {
				return fail(403, "forbidden", "personal organizations have a single project")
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
