package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	setQuotaSQL = `INSERT INTO quota_limits(scope_kind,scope_id,max_active_sandboxes,max_active_vcpu,max_active_memory_mib,max_disk_gib)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(scope_kind,scope_id) DO UPDATE SET
 max_active_sandboxes=excluded.max_active_sandboxes,max_active_vcpu=excluded.max_active_vcpu,
 max_active_memory_mib=excluded.max_active_memory_mib,max_disk_gib=excluded.max_disk_gib`
	quotaLimitsSQL = `SELECT scope_kind,max_active_sandboxes,max_active_vcpu,max_active_memory_mib,max_disk_gib
 FROM quota_limits WHERE (scope_kind='user' AND scope_id=$1) OR (scope_kind='project' AND scope_id=$2)
 OR (scope_kind='org' AND scope_id=$3)`
	reserveSQL = `INSERT INTO quota_reservations(sandbox_id,org_id,project_id,owner_subject,state,vcpu,memory_mib,disk_gib,updated_at)
 VALUES($1,$2,$3,$4,'active',$5,$6,$7,$8) ON CONFLICT(sandbox_id) DO UPDATE SET
 state='active',vcpu=excluded.vcpu,memory_mib=excluded.memory_mib,disk_gib=excluded.disk_gib,updated_at=excluded.updated_at`
	releaseSQL = "UPDATE quota_reservations SET state='released',updated_at=$1 WHERE sandbox_id=$2 AND state='active'"
)

// User limits belong to one project. Never give a project owner authority
// over the same OIDC subject elsewhere. Hashing bounds the binary SQL key.
func userQuotaID(project, sub string) string { return project + "/" + hash(sub) }

func setQuota(tx *storeTx, kind, id string, v protocol.QuotaSpec) error {
	if err := v.Validate(); err != nil {
		return fail(400, "invalid_quota", err.Error())
	}
	_, err := tx.Exec(setQuotaSQL, kind, id, v.MaxActiveSandboxes, v.MaxActiveVCPU, v.MaxActiveMemoryMiB, v.MaxDiskGiB)
	return err
}

type quotaLimits map[string]protocol.QuotaSpec

func readLimits(q querier, org, project, owner string) (quotaLimits, error) {
	rows, err := q.Query(quotaLimitsSQL, userQuotaID(project, owner), project, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := quotaLimits{}
	for rows.Next() {
		var kind string
		var v protocol.QuotaSpec
		if err := rows.Scan(&kind, &v.MaxActiveSandboxes, &v.MaxActiveVCPU, &v.MaxActiveMemoryMiB, &v.MaxDiskGiB); err != nil {
			return nil, err
		}
		if err := v.Validate(); err != nil {
			return nil, err
		}
		out[kind] = v
	}
	return out, rows.Err()
}

func (l quotaLimits) user(defaults protocol.QuotaSpec) protocol.QuotaSpec {
	v := l["user"]
	if v.MaxActiveSandboxes == 0 {
		v.MaxActiveSandboxes = defaults.MaxActiveSandboxes
	}
	if v.MaxActiveVCPU == 0 {
		v.MaxActiveVCPU = defaults.MaxActiveVCPU
	}
	if v.MaxActiveMemoryMiB == 0 {
		v.MaxActiveMemoryMiB = defaults.MaxActiveMemoryMiB
	}
	if v.MaxDiskGiB == 0 {
		v.MaxDiskGiB = defaults.MaxDiskGiB
	}
	return v
}

// Identity advertises the most restrictive ceiling on each dimension.
// Admission additionally checks shared consumption against each ancestor.
func (l quotaLimits) effective(defaults protocol.QuotaSpec) protocol.QuotaSpec {
	v := l.user(defaults)
	capAt := func(current, limit int) int {
		if limit > 0 && (current == 0 || limit < current) {
			return limit
		}
		return current
	}
	for _, kind := range []string{"project", "org"} {
		p := l[kind]
		v.MaxActiveSandboxes = capAt(v.MaxActiveSandboxes, p.MaxActiveSandboxes)
		v.MaxActiveVCPU = capAt(v.MaxActiveVCPU, p.MaxActiveVCPU)
		v.MaxActiveMemoryMiB = capAt(v.MaxActiveMemoryMiB, p.MaxActiveMemoryMiB)
		v.MaxDiskGiB = capAt(v.MaxDiskGiB, p.MaxDiskGiB)
	}
	return v
}

type quotaScope struct {
	kind, org, project, owner string
}

func (c quotaScope) filter() (string, []any) {
	switch c.kind {
	case "org":
		return "r.org_id=$1", []any{c.org}
	case "project":
		return "r.project_id=$1", []any{c.project}
	default:
		return "r.project_id=$1 AND r.owner_subject=$2", []any{c.project, c.owner}
	}
}

const sumReservationsSQL = `SELECT COUNT(*),COALESCE(SUM(r.vcpu),0),COALESCE(SUM(r.memory_mib),0),COALESCE(SUM(r.disk_gib),0)
 FROM quota_reservations r WHERE r.state='active' AND `

func (c quotaScope) check(tx *storeTx, v protocol.QuotaSpec, r protocol.Resources) error {
	if v == (protocol.QuotaSpec{}) {
		return nil
	}
	filter, args := c.filter()
	var count, cpu, memory, disk int
	if err := tx.QueryRow(sumReservationsSQL+filter, args...).Scan(&count, &cpu, &memory, &disk); err != nil {
		return err
	}
	exceeds := func(limit, used, delta int) bool {
		return used < 0 || limit > 0 && (used > limit || delta > limit-used)
	}
	if exceeds(v.MaxActiveSandboxes, count, 1) || exceeds(v.MaxActiveVCPU, cpu, r.VCPU) ||
		exceeds(v.MaxActiveMemoryMiB, memory, r.MemoryMiB) || exceeds(v.MaxDiskGiB, disk, r.DiskGiB) {
		return fail(409, "quota_exceeded", "quota exceeded")
	}
	return nil
}

// The store serializes writes on one SQLite connection or a pinned cloud
// writer. All reads and the final mutation use the caller's transaction.
// Deferred dispatch may commit a cancellation on any 4xx, so admission
// never writes before all three scopes have passed.
func (d *tenantDirectory) ReserveQuota(tx *storeTx, a actor, b protocol.Sandbox) error {
	if d.startErr != nil {
		return databaseUnavailable()
	}
	project := d.s.projectOf(b.Project)
	if project != a.project || !validTenantSubject(b.Owner) || b.ID == "" {
		return tenantDenied()
	}
	var org string
	err := tx.QueryRow("SELECT p.org_id"+activeProjectsSQL+" AND p.project_id=$1", project).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return tenantDenied()
	}
	if err != nil {
		return err
	}
	if (a.orgID != "" && org != a.orgID) || (b.OrgID != "" && org != b.OrgID) {
		return tenantDenied()
	}
	r := b.Resources
	if r.VCPU < 0 || r.MemoryMiB < 0 || r.DiskGiB < 0 {
		return tenantInvalid()
	}
	var oldOrg, oldProject, owner, state string
	var old protocol.Resources
	err = tx.QueryRow("SELECT org_id,project_id,owner_subject,state,vcpu,memory_mib,disk_gib FROM quota_reservations WHERE sandbox_id=$1", b.ID).
		Scan(&oldOrg, &oldProject, &owner, &state, &old.VCPU, &old.MemoryMiB, &old.DiskGiB)
	switch {
	case err == nil:
		if oldOrg != org || oldProject != project || owner != b.Owner {
			return tenantDenied()
		}
		if state == "active" && old.VCPU == r.VCPU && old.MemoryMiB == r.MemoryMiB && old.DiskGiB == r.DiskGiB {
			return nil
		}
		if state != "released" {
			return fail(409, "quota_conflict", "sandbox already reserved")
		}
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	limits, err := readLimits(tx, org, project, b.Owner)
	if err != nil {
		return err
	}
	limits["user"] = limits.user(d.s.cfg.DefaultQuota)
	for _, kind := range []string{"user", "project", "org"} {
		scope := quotaScope{kind, org, project, b.Owner}
		if err := scope.check(tx, limits[kind], r); err != nil {
			return err
		}
	}
	_, err = tx.Exec(reserveSQL, b.ID, org, project, b.Owner, r.VCPU, r.MemoryMiB, r.DiskGiB, d.s.now().UnixMilli())
	return err
}

func (d *tenantDirectory) ReleaseQuota(tx *storeTx, id, reason string) error {
	_, err := tx.Exec(releaseSQL, d.s.now().UnixMilli(), id)
	return err
}

// On upgrade, account for legacy work already in flight, even if it exceeds
// the new ceiling. A recorded release must never be undone by a restart.
func (d *tenantDirectory) seedReservations(tx *storeTx) error {
	rows, err := tx.Query(`SELECT b.data FROM objects b LEFT JOIN quota_reservations r ON r.sandbox_id=b.id
 WHERE b.kind='sandbox' AND r.sandbox_id IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var pending []protocol.Sandbox
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return err
		}
		var b protocol.Sandbox
		if err := json.Unmarshal(data, &b); err != nil {
			return err
		}
		if b.AccessRevoked || d.s.projectOf(b.Project) != d.s.cfg.Project {
			continue
		}
		switch b.Observed {
		case "running", "provisioning", "starting", "unknown", "stopping", "deleting":
			pending = append(pending, b)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, b := range pending {
		r := b.Resources
		if _, err := tx.Exec(reserveSQL, b.ID, d.s.cfg.Project, d.s.cfg.Project, b.Owner, r.VCPU, r.MemoryMiB, r.DiskGiB, d.s.now().UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

// Active and reserved are disjoint: pending starts occupy a reservation
// immediately and move to active only after the node reports running.
const quotaUsageSQL = `SELECT r.vcpu,r.memory_mib,r.disk_gib,b.data FROM quota_reservations r
 LEFT JOIN objects b ON b.kind='sandbox' AND b.id=r.sandbox_id WHERE r.state='active' AND `

func (c quotaScope) usage(q querier) (protocol.QuotaUsage, error) {
	var u protocol.QuotaUsage
	filter, args := c.filter()
	rows, err := q.Query(quotaUsageSQL+filter, args...)
	if err != nil {
		return u, err
	}
	defer rows.Close()
	for rows.Next() {
		var cpu, memory, disk int
		var raw []byte
		if err := rows.Scan(&cpu, &memory, &disk, &raw); err != nil {
			return u, err
		}
		var b protocol.Sandbox
		if raw != nil {
			if err := json.Unmarshal(raw, &b); err != nil {
				return u, err
			}
		}
		if b.Observed == "running" {
			u.ActiveSandboxes++
			u.ActiveVCPU += cpu
			u.ActiveMemoryMiB += memory
		} else {
			u.ReservedSandboxes++
			u.ReservedVCPU += cpu
			u.ReservedMemoryMiB += memory
		}
		u.CommittedDiskGiB += disk
	}
	return u, rows.Err()
}

// Disabled projects can no longer report terminal observations. Close
// their active runs in the disabling transaction, like a node revocation.
func (d *tenantDirectory) closeDisabledReservations(tx *storeTx, isOrg bool, id string) error {
	filter := "project_id=$1"
	if isOrg {
		filter = "org_id=$1"
	}
	rows, err := tx.Query("SELECT sandbox_id FROM quota_reservations WHERE state='active' AND "+filter, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return err
		}
		ids = append(ids, sid)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	now := d.s.now()
	for _, sid := range ids {
		b, err := get[protocol.Sandbox](tx, "sandbox", sid)
		if errors.Is(err, sql.ErrNoRows) {
			if err := d.ReleaseQuota(tx, sid, "TenantDisabled"); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if b.ID != sid {
			return databaseUnavailable()
		}
		if err := d.s.closeRun(tx, b, "TenantDisabled", now); err != nil {
			return err
		}
	}
	return nil
}

type quotaRequest struct {
	protocol.QuotaSpec
	Kind, ID string
}

// Null must not silently reset an integer limit to zero. Replacing a
// policy requires an explicit value for at least one quota dimension.
func (req *quotaRequest) readLimits(r *http.Request) error {
	var fields map[string]json.RawMessage
	if err := read(r, &fields); err != nil {
		return err
	}
	hasLimit := false
	for name, raw := range fields {
		var target any
		switch name {
		case "scope_kind":
			target = &req.Kind
		case "scope_id":
			target = &req.ID
		case "max_active_sandboxes":
			target = &req.MaxActiveSandboxes
		case "max_active_vcpu":
			target = &req.MaxActiveVCPU
		case "max_active_memory_mib":
			target = &req.MaxActiveMemoryMiB
		case "max_disk_gib":
			target = &req.MaxDiskGiB
		default:
			return tenantInvalid()
		}
		if string(raw) == "null" || json.Unmarshal(raw, target) != nil {
			return tenantInvalid()
		}
		if _, ok := target.(*int); ok {
			hasLimit = true
		}
	}
	if !hasLimit {
		return tenantInvalid()
	}
	if err := req.Validate(); err != nil {
		return fail(400, "invalid_quota", err.Error())
	}
	return nil
}

func (d *tenantDirectory) quotas(w http.ResponseWriter, r *http.Request, a actor) error {
	var req quotaRequest
	if r.Method == "PUT" {
		if err := requireOwner(a); err != nil {
			return err
		}
		if err := req.readLimits(r); err != nil {
			return err
		}
	} else if r.Method != "GET" {
		return tenantMethod()
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return tenantInvalid()
	}
	for k, values := range query {
		if len(values) != 1 || values[0] == "" {
			return tenantInvalid()
		}
		var field *string
		switch k {
		case "scope_kind":
			field = &req.Kind
		case "scope_id":
			field = &req.ID
		default:
			return tenantInvalid()
		}
		if *field != "" && *field != values[0] {
			return tenantInvalid()
		}
		*field = values[0]
	}
	if req.Kind == "" {
		req.Kind = "user"
	}
	q := d.s.store.db
	scope := quotaScope{req.Kind, a.orgID, a.project, a.subject}
	var key string
	switch req.Kind {
	case "org":
		if req.ID != "" && req.ID != a.orgID {
			return tenantMissing()
		}
		if err := d.orgAdmin(q, a, a.orgID); err != nil {
			return err
		}
		req.ID, key = a.orgID, a.orgID
	case "project":
		if req.ID != "" && req.ID != a.project {
			return tenantMissing()
		}
		req.ID, key = a.project, a.project
	case "user":
		if req.ID == "" {
			req.ID = a.subject
		}
		if req.ID != a.subject {
			if err := requireOwner(a); err != nil {
				return err
			}
			role, err := d.MemberRole(q, a.project, req.ID)
			if err != nil {
				return err
			}
			if role == "" {
				return tenantMissing()
			}
		}
		scope.owner = req.ID
		key = userQuotaID(a.project, req.ID)
	default:
		return tenantInvalid()
	}
	if r.Method == "PUT" {
		if err := d.s.tx(func(tx *storeTx) error {
			if err := setQuota(tx, req.Kind, key, req.QuotaSpec); err != nil {
				return err
			}
			return d.s.audit(tx, a.subject, "quota.set", req.Kind+"/"+key)
		}); err != nil {
			return err
		}
	}
	limits, err := readLimits(q, a.orgID, a.project, scope.owner)
	if err != nil {
		return err
	}
	effective := limits[req.Kind]
	if req.Kind == "user" {
		effective = limits.effective(d.s.cfg.DefaultQuota)
	}
	usage, err := scope.usage(q)
	if err != nil {
		return err
	}
	write(w, 200, map[string]any{"scope_kind": req.Kind, "scope_id": req.ID, "quota": effective, "limits": limits[req.Kind], "usage": usage})
	return nil
}
