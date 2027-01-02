package control

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (s *Server) createEnrollment(w http.ResponseWriter, r *http.Request, a actor) error {
	if e := requireOwner(a); e != nil {
		return e
	}
	var req struct {
		Project    string `json:"project"`
		TTLSeconds int    `json:"ttl_seconds"`
		Owner      string `json:"owner,omitempty"`
	}
	if e := read(r, &req); e != nil {
		return e
	}
	if req.Project != "" && req.Project != a.project {
		return fail(403, "forbidden", "wrong project")
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 600
	}
	if req.TTLSeconds < 1 || req.TTLSeconds > 3600 {
		return fail(400, "invalid_request", "enrollment TTL must be between 1 and 3600 seconds")
	}
	if req.Owner == "" {
		req.Owner = a.subject
	}
	role, e := s.tenant.MemberRole(s.store.db, a.project, req.Owner)
	if e != nil {
		return e
	}
	if role == "" {
		return fail(400, "invalid_request", "enrollment owner must be a current project member")
	}
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return e
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	expires := s.now().Add(time.Duration(req.TTLSeconds) * time.Second)
	e = s.tx(func(tx *storeTx) error {
		if _, e := tx.Exec("INSERT INTO enrollments(hash,owner,expires) VALUES($1,$2,$3)", hash(token), req.Owner, expires.Unix()); e != nil {
			return e
		}
		if a.project != s.cfg.Project {
			if err := put(tx, "enrollment-project", hash(token), a.project); err != nil {
				return err
			}
		}
		return s.audit(tx, a.subject, "enrollment.issue", req.Owner)
	})
	if e != nil {
		return e
	}
	write(w, 201, map[string]any{"token": token, "expires_at": expires, "project": a.project})
	return nil
}
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) error {
	var req protocol.EnrollmentRequest
	if e := read(r, &req); e != nil {
		return e
	}
	if !protocol.ValidID(req.Name) || len(req.Token) < 32 {
		return fail(400, "invalid_request", "valid node name and enrollment required")
	}
	var owner string
	var expires int64
	var used int
	e := s.store.db.QueryRow("SELECT owner,expires,used FROM enrollments WHERE hash=$1", hash(req.Token)).Scan(&owner, &expires, &used)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if e != nil || used != 0 || s.now().Unix() >= expires {
		return fail(403, "invalid_enrollment", "enrollment expired or unavailable")
	}
	targetProject, e := get[string](s.store.db, "enrollment-project", hash(req.Token))
	if errors.Is(e, sql.ErrNoRows) {
		targetProject = s.cfg.Project
	} else if e != nil {
		return databaseUnavailable()
	}
	active, e := s.tenant.ProjectActive(s.store.db, targetProject)
	if e != nil {
		return e
	}
	if !active {
		return fail(403, "invalid_enrollment", "enrollment expired or unavailable")
	}
	role, e := s.tenant.MemberRole(s.store.db, targetProject, owner)
	if e != nil {
		return e
	}
	if role == "" {
		return fail(403, "invalid_enrollment", "enrollment expired or unavailable")
	}
	id := protocol.NewID("node")
	cert, e := s.issueDevice(req.CSR, id)
	if e != nil {
		return fail(400, "invalid_request", "valid Ed25519 CSR required")
	}
	n := protocol.Node{ID: id, Name: req.Name, Owner: owner, Project: targetProject, LastSeen: s.now()}
	e = s.tx(func(tx *storeTx) error {
		res, e := tx.Exec("UPDATE enrollments SET used=1 WHERE hash=$1 AND used=0 AND expires>$2", hash(req.Token), s.now().Unix())
		if e != nil {
			return e
		}
		count, e := res.RowsAffected()
		if e != nil {
			return e
		}
		if count != 1 {
			return fail(403, "invalid_enrollment", "enrollment unavailable")
		}
		if e = put(tx, "node", n.ID, n); e != nil {
			return e
		}
		return s.audit(tx, n.ID, "node.enroll", n.ID)
	})
	if e != nil {
		return e
	}
	write(w, 201, protocol.EnrollmentResponse{Node: n, Certificate: cert, CA: string(s.caPEM), GrantPublicKey: s.publicKey()})
	return nil
}
func idempotencyKey(r *http.Request) (string, error) {
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n") {
		return "", fail(400, "invalid_request", "Idempotency-Key of 8–128 bytes required")
	}
	return key, nil
}

func idempotencyResult(q querier, a actor, scope, key, digest string) (string, error) {
	var prev, id string
	err := q.QueryRow("SELECT request_hash,operation_id FROM idempotency WHERE actor=$1 AND scope=$2 AND key=$3", a.subject, scope, key).Scan(&prev, &id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if prev != digest {
		return "", fail(409, "idempotency_conflict", "idempotency key was used for a different request")
	}
	return id, nil
}

func saveIdempotency(q querier, a actor, scope, key, digest, id string) error {
	_, err := q.Exec("INSERT INTO idempotency(actor,scope,key,request_hash,operation_id) VALUES($1,$2,$3,$4,$5)", a.subject, scope, key, digest, id)
	return err
}

func (s *Server) idempotency(a actor, r *http.Request, scope string, payload any) (string, string, *protocol.Operation, error) {
	key, e := idempotencyKey(r)
	if e != nil {
		return "", "", nil, e
	}
	b, e := json.Marshal(payload)
	if e != nil {
		return "", "", nil, e
	}
	digest := hash(string(b))
	opID, e := idempotencyResult(s.store.db, a, scope, key, digest)
	if e != nil {
		return "", "", nil, e
	}
	if opID == "" {
		return key, digest, nil, nil
	}
	op, e := get[protocol.Operation](s.store.db, "operation", opID)
	if e == nil && !s.inProject(a, op.Project) {
		return "", "", nil, fail(404, "not_found", "operation not found")
	}
	return key, digest, &op, e
}
func (s *Server) saveOperation(a actor, scope, key, digest string, b protocol.Sandbox, op protocol.Operation) error {
	deferred := !canWrite(a, b.Owner)
	err := s.tx(func(tx *storeTx) error {
		if op.Action == "create" && b.LeaseEvidence() {
			f, err := lockFence(tx)
			if err != nil {
				return fail(409, "state_unreadable", "cannot verify lease admission")
			}
			if f.Mode == "frozen" {
				return fail(409, "ephemeral_admission_frozen", "ephemeral admission is frozen")
			}
		}
		if op.Action == "create" && b.FromSnapshotID != "" {
			if err := s.snapshots.ReserveRestore(tx, a, b, op); err != nil {
				return err
			}
		}
		if !deferred && (op.Action == "create" || op.Action == "start") {
			if err := s.reserveRun(tx, a, &b); err != nil {
				return err
			}
		}
		if !deferred {
			if e := put(tx, "sandbox", b.ID, b); e != nil {
				return e
			}
		}
		if e := put(tx, "operation", op.ID, queuedOperation{Operation: op, Deferred: deferred}); e != nil {
			return e
		}
		if e := saveIdempotency(tx, a, scope, key, digest, op.ID); e != nil {
			return e
		}
		if !deferred {
			if err := s.lifecycleEffects(tx, b, op.Action); err != nil {
				return err
			}
		}
		return s.audit(tx, a.subject, "sandbox."+op.Action, b.ID)
	})
	if err == nil && !deferred {
		delete(s.sshReports, b.ID)
	}
	return err
}
func operationResponse(w http.ResponseWriter, o protocol.Operation) {
	w.Header().Set("Location", "/v1/operations/"+o.ID)
	write(w, http.StatusAccepted, o)
}
func (s *Server) createSandbox(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.role != "owner" && a.role != "operator" {
		return fail(403, "forbidden", "write role required")
	}
	// The caller has already authorized membership under the writer lock.
	if err := s.admitCreate(a.subject); err != nil {
		return err
	}
	defer s.releaseCreate(a.subject)
	var b protocol.CreateSandboxRequest
	if s.cfg.MaxInflightSandboxCreates > 0 || s.cfg.MaxInflightSandboxCreatesPerUser > 0 {
		// Slow request bodies must not monopolize the writer or hide
		// concurrent requests. Restore the caller's lock even on panic.
		err := func() error {
			s.mu.Unlock()
			defer s.mu.Lock()
			return read(r, &b)
		}()
		if err != nil {
			return err
		}
		if err := r.Context().Err(); err != nil {
			return err
		}
		// Never switch to a fallback project on revocation or demotion.
		if err := s.authorizeIdentity(r, &a, a.project); err != nil {
			return err
		}
		if a.role != "owner" && a.role != "operator" {
			return fail(403, "forbidden", "write role required")
		}
	} else if err := read(r, &b); err != nil {
		return err
	}
	if err := validateWorkDiskRequest(b); err != nil {
		return err
	}
	for _, m := range b.Mounts {
		if m.Driver == protocol.StorageDriverNervaFS {
			return previewDriver()
		}
	}
	if b.SecurityTier != "" && b.SecurityTier != "s0" && b.SecurityTier != "s1" && b.SecurityTier != "s2" {
		return fail(400, "invalid_security_tier", "choose s0, s1 or s2")
	}
	if b.Capsule != nil {
		return volumeConflict()
	}
	scope := "create"
	if a.project != s.cfg.Project {
		scope += "/" + a.project
	}
	if err := s.requireChoice(w, a, b); err != nil {
		// A byte-identical historical retry may only recover its receipt.
		// No new operation or policy can be created on this branch.
		if b.NetworkPolicy == nil || b.NetworkPolicy.EgressMode == "" {
			if _, _, receipt, lookup := s.idempotency(a, r, scope, b); lookup == nil && receipt != nil {
				return s.createResponse(w, *receipt, b)
			}
		}
		return err
	}
	key, digest, old, e := s.idempotency(a, r, scope, b)
	if e != nil {
		return e
	}
	if old != nil {
		return s.createResponse(w, *old, b)
	}
	if b.Project != "" && b.Project != a.project {
		return fail(403, "forbidden", "wrong project")
	}
	if b.VolumeWriterEpoch != 0 || b.VolumeDurability != "" || b.OrgID != "" || b.ID != "" || b.WorkDiskID != "" || b.Owner != "" || b.Revision != 0 || b.Generation != 0 || b.BootID != "" || b.Desired != "" || b.Observed != "" || b.Readiness != "" || b.AccessRevoked || b.Access != nil {
		return fail(400, "invalid_request", "server-managed sandbox fields must be omitted")
	}
	n, e := get[protocol.Node](s.store.db, "node", b.NodeID)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if e != nil || n.Revoked || !s.inProject(a, n.Project) || n.Role == protocol.NodeRoleEgressOnly || (creatorPolicy{s}).managed(n) {
		return fail(400, "invalid_node", "node unavailable")
	}
	if b.WorkDiskPolicy == protocol.Ephemeral && !supportsWorkDiskLease(n, b) {
		return fail(409, "ephemeral_work_disk_unsupported", "node does not advertise ephemeral work disk support")
	}
	if e := s.nodeEligible(n); e != nil {
		return e
	}
	if e := s.nodeAdmissionReady(n); e != nil {
		return e
	}
	if n.OwnerKind == "project" {
		approved := false
		for _, env := range n.Status.Environments {
			if env.ID == b.Environment.ID && env.Arch == b.Environment.Arch && env.Image == b.Environment.Image && env.ImageSHA256 == b.Environment.ImageSHA256 && publicRecipe(env).Kernel == b.Environment.Kernel && env.KernelSHA256 == b.Environment.KernelSHA256 && b.Environment.HelperPath == "" {
				approved = true
			}
		}
		if !approved {
			return fail(409, "environment_mismatch", "target node does not advertise this approved environment")
		}
		if b.Resources.VCPU > n.Limits.MaxVCPU || b.Resources.MemoryMiB > n.Limits.MaxMemoryMiB || b.Resources.DiskGiB > n.Limits.MaxDiskGiB || !n.Limits.VMLimits.Allows(b.Resources) {
			return fail(409, "node_capacity", "request exceeds target node hard limits")
		}
	}
	if err := s.checkSandboxFeatures(n, b); err != nil {
		return err
	}
	custom := (b.Runtime == "mac-vz" || b.Runtime == "linux-firecracker") && !b.Resources.Sizing().IsDefault()
	if custom {
		if err := b.Resources.Sizing().Validate(b.Runtime); err != nil {
			return fail(400, "invalid_resources", err.Error())
		}
		if n.OwnerKind != "project" && !canWrite(a, n.Owner) {
			return fail(403, "forbidden", "custom sizing requires a node owned by the requester or shared with the project")
		}
	}
	valid := false
	for _, c := range n.Capabilities {
		if c.Runtime == b.Runtime && c.Arch == b.Environment.Arch && c.Available && (c.NetworkIsolation || (s.cfg.TrustedLab && b.TrustedLab)) {
			valid = true
		}
	}
	if !valid {
		return fail(409, "capability_mismatch", "node cannot satisfy runtime, architecture or network isolation")
	}
	if b.TrustedLab && !s.cfg.TrustedLab {
		return fail(403, "forbidden", "trusted lab is not enabled by control")
	}
	all, e := list[protocol.Sandbox](s.store.db, "sandbox")
	if e != nil {
		return e
	}
	if custom || sizingCapability(n, b) != nil {
		if err := s.checkSizing(n, b, all); err != nil {
			return err
		}
	}
	for _, v := range all {
		if s.inProject(a, v.Project) && v.Name == b.Name && v.Owner == a.subject && v.Desired != "deleted" {
			return fail(409, "name_conflict", "sandbox name already exists")
		}
	}
	b.ID = protocol.NewID("sbx")
	b.WorkDiskID = protocol.NewID("disk")
	b.Project, b.OrgID = a.project, a.orgID
	b.Owner = a.subject
	b.Desired = "running"
	b.Observed = "provisioning"
	b.Readiness = "notready"
	b.Revision = 1
	b.Generation = 1
	b.UpdatedAt = s.now()
	if b.WorkDiskPolicy == protocol.Ephemeral {
		b.LeaseID, b.LeaseEpoch = protocol.NewID("lease"), 1
		b.LeaseExpiresAt = b.UpdatedAt.UTC().Add(leaseTTL(b.LeaseTTLSeconds))
		b.LeaseTTLSeconds = 0
		b.LeasePhase, b.WorkDiskState = protocol.LeaseActive, protocol.DiskProvisioning
		if !b.HasWorkDiskLease() {
			return fail(400, "invalid_lease", "incomplete work disk binding")
		}
	}
	if e = b.Validate(); e != nil {
		return fail(400, "invalid_request", e.Error())
	}
	if b.Environment.ID == "" || b.Environment.Image == "" || !validDigest(b.Environment.ImageSHA256) {
		return fail(400, "invalid_environment", "environment ID, image and SHA256 are required")
	}
	if (b.Runtime == "linux-firecracker" || b.Runtime == "linux-gpu") && (b.Environment.Kernel == "" || !validDigest(b.Environment.KernelSHA256)) {
		return fail(400, "invalid_environment", "Firecracker kernel and SHA256 required")
	}
	mountTargets := map[string]bool{}
	for _, m := range b.Mounts {
		if !validMount(m.Target) || mountTargets[m.Target] {
			return fail(400, "invalid_mount", "mount target must be a unique directory named /data/<mount_name>")
		}
		mountTargets[m.Target] = true
	}
	op := protocol.Operation{ID: protocol.NewID("op"), IdempotencyKey: key, Actor: a.subject, Project: b.Project, OrgID: b.OrgID, NodeID: n.ID, SandboxID: b.ID, Action: "create", ExpectedRevision: 1, State: "pending", CreatedAt: s.now(), UpdatedAt: s.now()}
	if e = s.saveOperation(a, scope, key, digest, b, op); e != nil {
		return e
	}
	delete(s.listeningPorts, b.ID)
	if b.WorkDiskPolicy == protocol.Ephemeral {
		s.wakeLeaseSweep()
	}
	return s.createResponse(w, op, b)
}
func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func validMount(p string) bool {
	return protocol.ValidateStorageMountTarget(p) == nil
}
func (s *Server) action(w http.ResponseWriter, r *http.Request, a actor, id string) error {
	b, e := get[protocol.Sandbox](s.store.db, "sandbox", id)
	if errors.Is(e, sql.ErrNoRows) {
		return fail(404, "not_found", "sandbox not found")
	}
	if e != nil {
		return databaseUnavailable()
	}
	allowed, err := s.allowsProject(a, b.Project)
	if err != nil {
		return err
	}
	if !allowed {
		return fail(404, "not_found", "sandbox not found")
	}
	access, e := s.sandboxAccess(s.store.db, a, b)
	if e != nil {
		return e
	}
	if !access.View {
		return fail(404, "not_found", "sandbox not found")
	}
	if !access.Manage {
		return fail(403, "forbidden", "sandbox management permission required")
	}
	if b.WorkDiskPolicy == protocol.Ephemeral {
		return fail(409, "lease_managed", "use the lease API for ephemeral sandboxes")
	}
	var req protocol.ActionRequest
	if e = read(r, &req); e != nil {
		return e
	}
	if req.Action == "delete-compute" && !access.Delete {
		return fail(403, "forbidden", "sandbox owner or project owner required")
	}
	if req.Action == "resize" && !access.Delete {
		return fail(403, "forbidden", "resize requires the sandbox owner or project owner")
	}
	if (req.Action == "resize") != (req.Resize != nil) {
		return fail(400, "invalid_resources", "resize requires vCPU and RAM; other actions must omit sizing")
	}
	scope := "action/" + id
	key, digest, old, e := s.idempotency(a, r, scope, req)
	if e != nil {
		return e
	}
	if old != nil {
		operationResponse(w, *old)
		return nil
	}
	if req.ExpectedRevision != b.Revision {
		return fail(409, "revision_conflict", "sandbox revision changed")
	}
	if b.Desired == "deleted" {
		return fail(409, "invalid_state", "sandbox compute is deleted")
	}
	ops, e := list[protocol.Operation](s.store.db, "operation")
	if e != nil {
		return e
	}
	for _, op := range ops {
		if op.SandboxID == id && operationOutstanding(op.State) {
			return fail(409, "operation_pending", "reconcile outstanding operation before another action")
		}
	}
	switch req.Action {
	case "resize":
		return s.queueResize(w, a, b, *req.Resize, scope, key, digest)
	case "start":
		if ok, err := restoreConfirmed(s.store.db, b); err != nil {
			return err
		} else if !ok {
			return fail(409, "state_conflict", "snapshot restore incomplete")
		}
		if b.AccessRevoked {
			return fail(403, "access_revoked", "sandbox access is revoked; only cleanup is permitted")
		}
		if b.Observed != "stopped" {
			return fail(409, "invalid_state", "start requires observed stopped compute")
		}
		n, err := get[protocol.Node](s.store.db, "node", b.NodeID)
		if err != nil {
			return databaseUnavailable()
		}
		if !s.inProject(a, n.Project) || n.Role == protocol.NodeRoleEgressOnly {
			return fail(404, "not_found", "node not found")
		}
		if err := s.validateStoragePlacement(s.store.db, &b); err != nil {
			return err
		}
		if err := s.nodeEligible(n); err != nil {
			return err
		}
		if err := s.nodeAdmissionReady(n); err != nil {
			return err
		}
		if sizingCapability(n, b) != nil {
			boxes, err := list[protocol.Sandbox](s.store.db, "sandbox")
			if err != nil {
				return err
			}
			if err := s.checkSizing(n, b, boxes); err != nil {
				return err
			}
		}
	case "stop", "force-stop", "delete-compute":
	default:
		return fail(400, "invalid_action", "unsupported lifecycle action")
	}
	s.applyLifecycleAction(&b, req.Action)
	op := protocol.Operation{ID: protocol.NewID("op"), IdempotencyKey: key, Actor: a.subject, Project: b.Project, OrgID: b.OrgID, NodeID: b.NodeID, SandboxID: b.ID, Action: req.Action, ExpectedRevision: b.Revision, State: "pending", CreatedAt: s.now(), UpdatedAt: s.now()}
	if e = s.saveOperation(a, scope, key, digest, b, op); e != nil {
		return e
	}
	delete(s.listeningPorts, b.ID)
	operationResponse(w, op)
	return nil
}

// A delegated request is durable, but cannot change VM state or invalidate
// credentials until the node fetches it and the current share is rechecked.
// The marker is private to the store. The wire format stays Operation.
type queuedOperation struct {
	protocol.Operation
	Deferred bool `json:"deferred,omitempty"`
}

func (op queuedOperation) hasPendingQuota() bool {
	return op.State == "pending" && !op.Deferred && (op.Action == "create" || op.Action == "start")
}

func (s *Server) lifecycleEffects(tx *storeTx, b protocol.Sandbox, action string) error {
	if action == "delete-compute" {
		if err := s.disableSSH(tx, b, ""); err != nil {
			return err
		}
	}
	switch action {
	case "resize":
		return nil // No running guest, links or credentials to change.
	case "create", "start":
		if b.WorkloadIdentity != nil {
			if _, err := s.issueWorkload(tx, b, 0); err != nil {
				return err
			}
		}
	case "stop", "force-stop", "delete-compute":
		if err := s.revokeWorkload(tx, b.ID, ""); err != nil {
			return err
		}
		if err := s.updateSandboxProcesses(tx, b.ID, "", ""); err != nil {
			return err
		}
	}
	if action != "create" {
		grants, err := list[protocol.Grant](tx, "grant")
		if err != nil {
			return err
		}
		for _, grant := range grants {
			if s.projectOf(grant.Project) == s.projectOf(b.Project) && (grant.SourceSandboxID == b.ID || grant.TargetSandboxID == b.ID) && s.now().Before(grant.ExpiresAt) {
				if err := s.revokeGrant(tx, grant.ID); err != nil {
					return err
				}
			}
		}
		if err := bumpPolicy(tx); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) applyLifecycleAction(b *protocol.Sandbox, action string) {
	switch action {
	case "start":
		b.Desired = "running"
		b.Generation++
		b.Readiness = "notready"
		b.Observed = "starting"
	case "stop", "force-stop":
		b.Desired = "stopped"
		b.Readiness = "notready"
		b.Observed = "stopping"
	case "delete-compute":
		b.Desired = "deleted"
		b.Readiness = "notready"
		b.Observed = "deleting"
	}
	b.Revision++
	b.UpdatedAt = s.now()
	b.Reason = ""
}

func operationOutstanding(state string) bool {
	return state == "pending" || state == "running" || state == "unknown"
}
