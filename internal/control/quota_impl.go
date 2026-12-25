package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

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

// Pre-upgrade personal owners could raise or remove even their own org
// ceiling. Cap those rows once, preserving tighter values. A marker stored
// in the same transaction protects subsequent platform-admin adjustments.
func (d *tenantDirectory) upgradePersonalLimits(tx *storeTx) error {
	var marker string
	err := tx.QueryRow("SELECT value FROM settings WHERE key='personal_quota_v1'").Scan(&marker)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := tx.Query("SELECT org_id FROM organizations WHERE personal=1")
	if err != nil {
		return err
	}
	defer rows.Close()
	var orgs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		orgs = append(orgs, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, org := range orgs {
		limits, err := readLimits(tx, org, "", "")
		if err != nil {
			return err
		}
		cap := quotaLimits{"org": limits["org"]}.effective(d.s.cfg.DefaultQuota)
		if err := setQuota(tx, "org", org, cap); err != nil {
			return err
		}
	}
	_, err = tx.Exec("INSERT INTO settings(key,value) VALUES('personal_quota_v1','1')")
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
	return capQuota(l.user(defaults), capQuota(l["project"], l["org"]))
}

// A zero limit leaves the other scope's limit in force for that dimension.
func capQuota(v, p protocol.QuotaSpec) protocol.QuotaSpec {
	capAt := func(current, limit int) int {
		if limit > 0 && (current == 0 || limit < current) {
			return limit
		}
		return current
	}
	v.MaxActiveSandboxes = capAt(v.MaxActiveSandboxes, p.MaxActiveSandboxes)
	v.MaxActiveVCPU = capAt(v.MaxActiveVCPU, p.MaxActiveVCPU)
	v.MaxActiveMemoryMiB = capAt(v.MaxActiveMemoryMiB, p.MaxActiveMemoryMiB)
	v.MaxDiskGiB = capAt(v.MaxDiskGiB, p.MaxDiskGiB)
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

// Server.mu serializes admission inside the process and the store's writer
// lock excludes other controllers. PostgreSQL pins one *sql.Conn:
// callers must never run concurrent s.tx calls on it without Server.mu.
// Multiple writers would need SELECT ... FOR UPDATE on organizations and
// projects anchor rows (in a consistent order) before reading usage.
// All reads and the final mutation use the caller's transaction.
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

type quotaReservationSnapshot struct {
	orgID, projectID, owner, state string
	vcpu, memoryMiB, diskGiB       int
}

// Shared eligibility rule used by both heartbeat reconciliation and startup
// seeding when restoring an active reservation for a running sandbox.
func canReconcileRunningQuota(b protocol.Sandbox, revokedNodes map[string]bool) bool {
	return !b.AccessRevoked &&
		b.ID != "" &&
		validTenantSubject(b.Owner) &&
		b.Desired == "running" &&
		b.Observed == "running" &&
		!revokedNodes[b.NodeID] &&
		b.Resources.VCPU >= 0 &&
		b.Resources.MemoryMiB >= 0 &&
		b.Resources.DiskGiB >= 0
}

type reportQuotaCache struct {
	d            *tenantDirectory
	projectID    string
	sandboxIDs   []string
	prefetched   map[string]struct{}
	loaded       bool
	active       bool
	orgID        string
	reservations map[string]quotaReservationSnapshot
}

func (d *tenantDirectory) BeginReportQuota(projectID string, sandboxIDs []string) reportQuotaBatch {
	prefetched := make(map[string]struct{}, len(sandboxIDs))
	unique := make([]string, 0, len(sandboxIDs))
	for _, id := range sandboxIDs {
		if id == "" {
			continue
		}
		if _, ok := prefetched[id]; !ok {
			prefetched[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	return &reportQuotaCache{d: d, projectID: projectID, sandboxIDs: unique, prefetched: prefetched}
}

func (c *reportQuotaCache) load(tx *storeTx) error {
	c.loaded = true
	if c.d.quotaQueryHook != nil {
		c.d.quotaQueryHook()
	}
	err := tx.QueryRow("SELECT p.org_id"+activeProjectsSQL+" AND p.project_id=$1", c.projectID).Scan(&c.orgID)
	if errors.Is(err, sql.ErrNoRows) {
		c.active = false
		return nil
	}
	if err != nil {
		return err
	}
	c.active = true
	c.reservations = make(map[string]quotaReservationSnapshot, len(c.sandboxIDs))
	if len(c.sandboxIDs) == 0 {
		return nil
	}
	// Query only the sandboxes present in this report by primary key so large
	// historical released rows in the project are never scanned.
	const chunkSize = 250
	for start := 0; start < len(c.sandboxIDs); start += chunkSize {
		end := start + chunkSize
		if end > len(c.sandboxIDs) {
			end = len(c.sandboxIDs)
		}
		chunk := c.sandboxIDs[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			args[i] = id
		}
		if c.d.quotaQueryHook != nil {
			c.d.quotaQueryHook()
		}
		rows, err := tx.Query(
			"SELECT sandbox_id,org_id,project_id,owner_subject,state,vcpu,memory_mib,disk_gib FROM quota_reservations WHERE sandbox_id IN ("+strings.Join(placeholders, ",")+")",
			args...,
		)
		if err != nil {
			return err
		}
		scanned := 0
		for rows.Next() {
			var id string
			var snap quotaReservationSnapshot
			if err := rows.Scan(&id, &snap.orgID, &snap.projectID, &snap.owner, &snap.state, &snap.vcpu, &snap.memoryMiB, &snap.diskGiB); err != nil {
				rows.Close()
				return err
			}
			c.reservations[id] = snap
			scanned++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if c.d.quotaRowsHook != nil {
			c.d.quotaRowsHook(scanned)
		}
	}
	return nil
}

func (c *reportQuotaCache) MarkReleased(sandboxID string) {
	if !c.loaded || c.reservations == nil {
		return
	}
	if snap, ok := c.reservations[sandboxID]; ok {
		snap.state = "released"
		c.reservations[sandboxID] = snap
	}
}

func (c *reportQuotaCache) EnsureActiveQuota(tx *storeTx, b protocol.Sandbox) error {
	if c.d.startErr != nil || !canReconcileRunningQuota(b, nil) {
		return nil
	}
	if c.d.s.projectOf(b.Project) != c.projectID {
		return c.d.EnsureActiveQuota(tx, b)
	}
	if _, ok := c.prefetched[b.ID]; !ok {
		return c.d.EnsureActiveQuota(tx, b)
	}
	if !c.loaded {
		if err := c.load(tx); err != nil {
			return err
		}
	}
	if !c.active {
		return nil
	}
	r := b.Resources
	if snap, exists := c.reservations[b.ID]; exists {
		if snap.orgID != c.orgID || snap.projectID != c.projectID || snap.owner != b.Owner {
			return nil
		}
		if snap.state == "active" && snap.vcpu == r.VCPU && snap.memoryMiB == r.MemoryMiB && snap.diskGiB == r.DiskGiB {
			return nil
		}
	}
	if c.d.quotaQueryHook != nil {
		c.d.quotaQueryHook()
	}
	if _, err := tx.Exec(reserveSQL, b.ID, c.orgID, c.projectID, b.Owner, r.VCPU, r.MemoryMiB, r.DiskGiB, c.d.s.now().UnixMilli()); err != nil {
		return err
	}
	c.reservations[b.ID] = quotaReservationSnapshot{
		orgID: c.orgID, projectID: c.projectID, owner: b.Owner, state: "active",
		vcpu: r.VCPU, memoryMiB: r.MemoryMiB, diskGiB: r.DiskGiB,
	}
	return nil
}

// EnsureActiveQuota reconciles a running, non-revoked sandbox's active
// reservation in an active project on a non-revoked node.
func (d *tenantDirectory) EnsureActiveQuota(tx *storeTx, b protocol.Sandbox) error {
	if d.startErr != nil || !canReconcileRunningQuota(b, nil) {
		return nil
	}
	if b.NodeID != "" {
		n, err := get[protocol.Node](tx, "node", b.NodeID)
		if err == nil && n.Revoked {
			return nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	project := d.s.projectOf(b.Project)
	var org string
	err := tx.QueryRow("SELECT p.org_id"+activeProjectsSQL+" AND p.project_id=$1", project).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	r := b.Resources
	var oldOrg, oldProject, oldOwner, state string
	var oldVCPU, oldMem, oldDisk int
	err = tx.QueryRow("SELECT org_id,project_id,owner_subject,state,vcpu,memory_mib,disk_gib FROM quota_reservations WHERE sandbox_id=$1", b.ID).
		Scan(&oldOrg, &oldProject, &oldOwner, &state, &oldVCPU, &oldMem, &oldDisk)
	if err == nil {
		if oldOrg != org || oldProject != project || oldOwner != b.Owner {
			return nil
		}
		if state == "active" && oldVCPU == r.VCPU && oldMem == r.MemoryMiB && oldDisk == r.DiskGiB {
			return nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.Exec(reserveSQL, b.ID, org, project, b.Owner, r.VCPU, r.MemoryMiB, r.DiskGiB, d.s.now().UnixMilli())
	return err
}

// On upgrade or restart, account for legacy root-project work already in flight
// and running desired-running sandboxes in active projects whose reservation
// was missing or prematurely released. Disabled projects, revoked sandboxes,
// and sandboxes on revoked nodes remain strictly excluded.
func (d *tenantDirectory) seedReservations(tx *storeTx) error {
	activeOrgs := map[string]string{}
	pRows, err := tx.Query("SELECT p.project_id,p.org_id" + activeProjectsSQL)
	if err != nil {
		return err
	}
	for pRows.Next() {
		var projectID, orgID string
		if err := pRows.Scan(&projectID, &orgID); err != nil {
			pRows.Close()
			return err
		}
		activeOrgs[projectID] = orgID
	}
	if err := pRows.Err(); err != nil {
		pRows.Close()
		return err
	}
	pRows.Close()
	if len(activeOrgs) == 0 {
		return nil
	}
	nodes, err := list[protocol.Node](tx, "node")
	if err != nil {
		return err
	}
	revokedNodes := map[string]bool{}
	for _, n := range nodes {
		if n.Revoked {
			revokedNodes[n.ID] = true
		}
	}
	rows, err := tx.Query(`SELECT b.data,COALESCE(r.state,''),COALESCE(r.org_id,''),COALESCE(r.project_id,''),COALESCE(r.owner_subject,'') FROM objects b LEFT JOIN quota_reservations r ON r.sandbox_id=b.id
 WHERE b.kind='sandbox' AND (r.sandbox_id IS NULL OR r.state<>'active')`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type seedEntry struct {
		b       protocol.Sandbox
		org     string
		project string
	}
	var pending []seedEntry
	for rows.Next() {
		var data []byte
		var existingState, oldOrg, oldProject, oldOwner string
		if err := rows.Scan(&data, &existingState, &oldOrg, &oldProject, &oldOwner); err != nil {
			return err
		}
		var b protocol.Sandbox
		if err := json.Unmarshal(data, &b); err != nil {
			return err
		}
		if b.AccessRevoked || !validTenantSubject(b.Owner) || revokedNodes[b.NodeID] ||
			b.Resources.VCPU < 0 || b.Resources.MemoryMiB < 0 || b.Resources.DiskGiB < 0 {
			continue
		}
		project := d.s.projectOf(b.Project)
		org, ok := activeOrgs[project]
		if !ok {
			continue
		}
		if existingState == "" {
			if project == d.s.cfg.Project {
				// Root-project legacy upgrade compatibility: account for in-flight
				// pre-directory sandboxes that never had a reservation row.
				switch b.Observed {
				case "running", "provisioning", "starting", "unknown", "stopping", "deleting":
					pending = append(pending, seedEntry{b: b, org: org, project: project})
				}
			} else if canReconcileRunningQuota(b, revokedNodes) {
				pending = append(pending, seedEntry{b: b, org: org, project: project})
			}
		} else if canReconcileRunningQuota(b, revokedNodes) && oldOrg == org && oldProject == project && oldOwner == b.Owner {
			pending = append(pending, seedEntry{b: b, org: org, project: project})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, entry := range pending {
		r := entry.b.Resources
		if _, err := tx.Exec(reserveSQL, entry.b.ID, entry.org, entry.project, entry.b.Owner, r.VCPU, r.MemoryMiB, r.DiskGiB, d.s.now().UnixMilli()); err != nil {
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

// A disabled tenant can no longer report terminal observations. Select
// by project identity, including legacy objects, because a credential or
// managed process can outlive a sandbox's reservation.
func (d *tenantDirectory) closeDisabledReservations(tx *storeTx, isOrg bool, id string) error {
	projects := map[string]bool{}
	filter := "project_id=$2"
	if isOrg {
		filter = "org_id=$2"
		rows, err := tx.Query("SELECT project_id FROM projects WHERE org_id=$1", id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var project string
			if err := rows.Scan(&project); err != nil {
				return err
			}
			projects[project] = true
		}
		if err := rows.Err(); err != nil {
			return err
		}
	} else {
		projects[id] = true
	}
	if err := d.s.cancelActiveOperations(tx, "tenant disabled", func(op protocol.Operation) bool {
		return projects[d.s.projectOf(op.Project)]
	}); err != nil {
		return err
	}
	for project := range projects {
		if err := d.s.snapshots.OnProjectDisabled(tx, project); err != nil {
			return err
		}
	}
	boxes, err := list[protocol.Sandbox](tx, "sandbox")
	if err != nil {
		return err
	}
	now := d.s.now()
	for _, b := range boxes {
		if !projects[d.s.projectOf(b.Project)] {
			continue
		}
		if err := d.s.closeRun(tx, b, "TenantDisabled", now); err != nil {
			return err
		}
		if err := d.s.revokeWorkload(tx, b.ID, ""); err != nil {
			return err
		}
		if err := d.s.updateSandboxProcesses(tx, b.ID, "unknown", "TenantDisabled"); err != nil {
			return err
		}
	}
	// Catch orphaned reservations whose sandbox row is no longer present.
	if _, err := tx.Exec("UPDATE quota_reservations SET state='released',updated_at=$1 WHERE state='active' AND "+filter, now.UnixMilli(), id); err != nil {
		return err
	}
	return d.revokeGrants(tx, projects, "")
}

type quotaRequest struct {
	protocol.QuotaSpec
	Kind, ID, ProjectID string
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
		case "project_id":
			target = &req.ProjectID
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
		case "project_id":
			field = &req.ProjectID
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
	if req.ProjectID != "" && !protocol.ValidID(req.ProjectID) {
		return tenantInvalid()
	}
	var scope quotaScope
	if r.Method == "PUT" {
		err = d.s.tx(func(tx *storeTx) error {
			var err error
			scope, err = d.quotaTarget(tx, a, req, true)
			if err != nil {
				return err
			}
			key := scope.id()
			if scope.kind == "user" {
				key = userQuotaID(scope.project, scope.owner)
			}
			if err := setQuota(tx, scope.kind, key, req.QuotaSpec); err != nil {
				return err
			}
			return d.s.audit(tx, a.subject, "quota.set", scope.kind+"/"+key)
		})
	} else {
		scope, err = d.quotaTarget(d.s.store.db, a, req, false)
	}
	if err != nil {
		return err
	}
	q := d.s.store.db
	limits, err := readLimits(q, scope.org, scope.project, scope.owner)
	if err != nil {
		return err
	}
	effective := limits[scope.kind]
	switch scope.kind {
	case "user":
		effective = limits.effective(d.s.cfg.DefaultQuota)
	case "project":
		effective = capQuota(effective, limits["org"])
	}
	usage, err := scope.usage(q)
	if err != nil {
		return err
	}
	write(w, 200, map[string]any{"scope_kind": scope.kind, "scope_id": scope.id(), "project_id": scope.project, "quota": effective, "limits": limits[scope.kind], "usage": usage})
	return nil
}

func (c quotaScope) id() string {
	switch c.kind {
	case "org":
		return c.org
	case "project":
		return c.project
	default:
		return c.owner
	}
}

// Only a platform administrator acting from the root may explicitly target
// another project's quotas. The request's project binding and membership
// checks remain unchanged for all other resources.
func (d *tenantDirectory) quotaTarget(q querier, a actor, req quotaRequest, write bool) (quotaScope, error) {
	c := quotaScope{req.Kind, a.orgID, a.project, a.subject}
	var admin bool
	var err error
	if write || req.ProjectID != "" {
		admin, err = d.platformAdmin(q, a)
		if err != nil {
			return c, err
		}
	}
	if req.ProjectID != "" && req.ProjectID != a.project {
		if !admin || a.project != d.s.cfg.Project {
			return c, platformDenied()
		}
		c.project = req.ProjectID
		err = q.QueryRow("SELECT p.org_id"+activeProjectsSQL+" AND p.project_id=$1", c.project).Scan(&c.org)
		if errors.Is(err, sql.ErrNoRows) {
			return c, tenantMissing()
		}
		if err != nil {
			return c, err
		}
	}
	switch req.Kind {
	case "org", "project":
		if req.ID != "" && req.ID != c.id() {
			return c, tenantMissing()
		}
		if write && !admin {
			return c, platformDenied()
		}
		// The compatibility organization's policy belongs to the root
		// project, never to one of its siblings.
		if req.Kind == "org" && (!admin || c.org == d.s.cfg.Project) {
			if err := d.orgAdmin(q, a, c.org); err != nil {
				return c, err
			}
		}
	case "user":
		if req.ID != "" {
			c.owner = req.ID
		}
		if c.owner != a.subject || c.project != a.project {
			if !admin && a.role != "owner" {
				return c, tenantDenied()
			}
			role, err := d.MemberRole(q, c.project, c.owner)
			if err != nil {
				return c, err
			}
			if role == "" {
				return c, tenantMissing()
			}
		}
		if write && !admin {
			if a.role != "owner" || c.owner == a.subject {
				return c, platformDenied()
			}
			var personal bool
			if err := q.QueryRow("SELECT personal FROM organizations WHERE org_id=$1", c.org).Scan(&personal); err != nil {
				return c, err
			}
			if personal {
				return c, platformDenied()
			}
			current, err := readLimits(q, c.org, c.project, c.owner)
			if err != nil {
				return c, err
			}
			if !current.permitsReduction(req.QuotaSpec, d.s.cfg.DefaultQuota) {
				return c, fail(403, "forbidden", "project owners may only tighten member quotas")
			}
		}
	default:
		return c, tenantInvalid()
	}
	return c, nil
}

func (l quotaLimits) permitsReduction(next, defaults protocol.QuotaSpec) bool {
	old, ceiling := l["user"], l.effective(defaults)
	// An inherited zero may stay inherited. Clearing an explicit ceiling
	// (including by omitting a field on replacement) is never a reduction.
	allowed := func(n, previous, cap, policy int) bool {
		if n == 0 {
			return previous == 0
		}
		return (cap == 0 || n <= cap) && (policy == 0 || n <= policy)
	}
	return next != (protocol.QuotaSpec{}) &&
		allowed(next.MaxActiveSandboxes, old.MaxActiveSandboxes, ceiling.MaxActiveSandboxes, defaults.MaxActiveSandboxes) &&
		allowed(next.MaxActiveVCPU, old.MaxActiveVCPU, ceiling.MaxActiveVCPU, defaults.MaxActiveVCPU) &&
		allowed(next.MaxActiveMemoryMiB, old.MaxActiveMemoryMiB, ceiling.MaxActiveMemoryMiB, defaults.MaxActiveMemoryMiB) &&
		allowed(next.MaxDiskGiB, old.MaxDiskGiB, ceiling.MaxDiskGiB, defaults.MaxDiskGiB)
}
