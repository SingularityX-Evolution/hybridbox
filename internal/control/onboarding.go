package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const enrollmentKind = "enrollment-session"

type enrollmentClaim struct {
	Summary   protocol.EnrollmentClaimSummary `json:"summary"`
	CSR       string                          `json:"csr"`
	Challenge string                          `json:"challenge"`
}

type enrollmentRecord struct {
	Session       protocol.EnrollmentSession   `json:"session"`
	Claims        []enrollmentClaim            `json:"claims"`
	ApprovedBy    string                       `json:"approved_by,omitempty"`
	RecoveryUntil time.Time                    `json:"recovery_until,omitempty"`
	Enrollment    *protocol.EnrollmentResponse `json:"enrollment,omitempty"`
}

// Only these exact, bounded paths may run without a user/device identity. A
// session ID identifies the pairing; neither path grants rights without an
// administrator's exact-key approval and proof of possession of that key.
func publicEnrollmentPath(path, method string) bool {
	_, action, ok := enrollmentPath(path)
	return ok && method == http.MethodPost && (action == "claims" || action == "exchange")
}

func publicBootstrapPath(path, method string) bool {
	return publicEnrollmentPath(path, method) || (path == "/v1/relay-admission" && method == http.MethodPost)
}

func enrollmentPath(path string) (id, action string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/v1/enrollment-sessions/"), "/")
	if !strings.HasPrefix(path, "/v1/enrollment-sessions/") || len(parts) < 1 || len(parts) > 2 || !protocol.ValidID(parts[0]) || !strings.HasPrefix(parts[0], "pair-") {
		return "", "", false
	}
	if len(parts) == 2 {
		action = parts[1]
	}
	return parts[0], action, true
}

func cleanLabel(v string, max int) bool {
	return len(v) <= max && strings.IndexFunc(v, unicode.IsControl) < 0
}

func csrPublicKey(raw string) (ed25519.PublicKey, error) {
	if len(raw) > 8192 {
		return nil, errors.New("CSR too large")
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("valid CSR required")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("valid signed CSR required")
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("Ed25519 CSR required")
	}
	return pub, nil
}

func keyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func (s *Server) createEnrollmentSession(w http.ResponseWriter, r *http.Request, a actor) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	var req protocol.EnrollmentSessionRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if req.Project != "" && req.Project != a.project {
		return fail(403, "forbidden", "wrong project")
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 600
	}
	if req.TTLSeconds < 60 || req.TTLSeconds > 3600 {
		return fail(400, "invalid_request", "pairing lifetime must be 60..3600 seconds")
	}
	records, err := list[enrollmentRecord](s.store.db, enrollmentKind)
	if err != nil {
		return err
	}
	// Preserve the single-project allowance when self-registration is disabled.
	selfRegistration := s.cfg.RegistrationMode != protocol.RegistrationClosed
	projectLimit := 32
	if selfRegistration {
		projectLimit = 8
	}
	now := s.now()
	active, projectActive := 0, 0
	for _, rec := range records {
		deadline := rec.Session.ExpiresAt
		// Approved devices may still finish pairing during the recovery window.
		if selfRegistration && rec.Session.ApprovedAttemptID != "" {
			deadline = rec.RecoveryUntil
		}
		if rec.Session.State == "cancelled" || rec.Enrollment != nil || !now.Before(deadline) {
			continue
		}
		active++
		if rec.Session.Project == a.project {
			projectActive++
		}
	}
	if active >= 256 || projectActive >= projectLimit {
		return fail(429, "too_many_sessions", "cancel or wait for existing pairing sessions")
	}
	rec := enrollmentRecord{Session: protocol.EnrollmentSession{ID: protocol.NewID("pair"), Project: a.project, CreatedBy: a.subject, State: "waiting", CreatedAt: now, ExpiresAt: now.Add(time.Duration(req.TTLSeconds) * time.Second), Claims: []protocol.EnrollmentClaimSummary{}, Limits: protocol.DefaultNodeLimits()}, Claims: []enrollmentClaim{}}
	if err := s.tx(func(tx *storeTx) error {
		if err := put(tx, enrollmentKind, rec.Session.ID, rec); err != nil {
			return err
		}
		return s.audit(tx, a.subject, "node.pair.create", rec.Session.ID)
	}); err != nil {
		return err
	}
	write(w, http.StatusCreated, rec.Session)
	return nil
}

func (s *Server) loadEnrollment(id string) (enrollmentRecord, error) {
	rec, err := get[enrollmentRecord](s.store.db, enrollmentKind, id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return rec, databaseUnavailable()
	}
	if err != nil || !protocol.ValidID(rec.Session.Project) {
		return rec, fail(404, "not_found", "pairing session not found")
	}
	return rec, nil
}

func (s *Server) enrollmentActive(rec enrollmentRecord) error {
	if rec.Session.State == "cancelled" {
		return fail(410, "pairing_cancelled", "pairing session was cancelled")
	}
	deadline := rec.Session.ExpiresAt
	if rec.Session.ApprovedAttemptID != "" {
		deadline = rec.RecoveryUntil
	}
	if !s.now().Before(deadline) {
		return fail(410, "pairing_expired", "pairing session expired; start a new approved pairing")
	}
	approver := rec.Session.CreatedBy
	if rec.ApprovedBy != "" {
		approver = rec.ApprovedBy
	}
	active, err := s.tenant.ProjectActive(s.store.db, rec.Session.Project)
	if err != nil {
		return err
	}
	if !active {
		return fail(403, "approval_unavailable", "project unavailable")
	}
	role, err := s.tenant.MemberRole(s.store.db, rec.Session.Project, approver)
	if err != nil {
		return err
	}
	if role != "owner" {
		return fail(403, "approval_unavailable", "pairing approval is no longer authorized")
	}
	return nil
}

func (s *Server) enrollmentSession(w http.ResponseWriter, r *http.Request, a actor, id, action string) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	rec, err := s.loadEnrollment(id)
	if err != nil {
		return err
	}
	if rec.Session.Project != a.project {
		return fail(404, "not_found", "pairing session not found")
	}
	if action == "" && r.Method == http.MethodGet {
		out := rec.Session
		if err := s.enrollmentActive(rec); err != nil && rec.Session.State != "enrolled" && rec.Session.State != "cancelled" {
			if api, ok := err.(*apiError); !ok || api.status == 503 {
				return err
			}
			out.State = "expired"
		}
		if out.NodeID != "" {
			n, err := get[protocol.Node](s.store.db, "node", out.NodeID)
			if err != nil {
				return err
			}
			if n.Project != a.project {
				return fail(404, "not_found", "node not found")
			}
			n = publicNode(n)
			out.Node = &n
		}
		write(w, 200, out)
		return nil
	}
	if r.Method != http.MethodPost || (action != "approve" && action != "cancel") {
		return fail(404, "not_found", "endpoint not found")
	}
	if action == "cancel" {
		var req struct{}
		if err := read(r, &req); err != nil {
			return err
		}
		if rec.Enrollment != nil {
			return fail(409, "already_enrolled", "device already enrolled; use explicit node revocation")
		}
		rec.Session.State = "cancelled"
	} else {
		var req protocol.EnrollmentApproveRequest
		if err := read(r, &req); err != nil {
			return err
		}
		if err := req.Limits.Validate(); err != nil {
			return fail(400, "invalid_limits", err.Error())
		}
		if err := s.enrollmentActive(rec); err != nil {
			return err
		}
		if rec.Session.ApprovedAttemptID != "" {
			if rec.Session.ApprovedAttemptID != req.AttemptID || rec.Session.Limits != req.Limits {
				return fail(409, "approval_conflict", "pairing already approved for a specific device and limits")
			}
		}
		matched := false
		for _, claim := range rec.Claims {
			if claim.Summary.AttemptID == req.AttemptID && subtle.ConstantTimeCompare([]byte(claim.Summary.Fingerprint), []byte(req.Fingerprint)) == 1 {
				matched = true
			}
		}
		if !matched {
			return fail(400, "device_mismatch", "confirm the exact candidate public key fingerprint")
		}
		if rec.Enrollment != nil {
			if err := s.enrollmentResultEligible(rec); err != nil {
				return err
			}
			write(w, 200, rec.Session)
			return nil
		}
		if rec.Session.ApprovedAttemptID == "" {
			rec.RecoveryUntil = s.now().Add(24 * time.Hour)
		}
		rec.Session.State = "approved"
		rec.Session.ApprovedAttemptID = req.AttemptID
		rec.Session.Limits = req.Limits
		rec.ApprovedBy = a.subject
	}
	if err := s.tx(func(tx *storeTx) error {
		if err := put(tx, enrollmentKind, id, rec); err != nil {
			return err
		}
		return s.audit(tx, a.subject, "node.pair."+action, id)
	}); err != nil {
		return err
	}
	write(w, 200, rec.Session)
	return nil
}

func (s *Server) claimEnrollment(w http.ResponseWriter, r *http.Request, id string) error {
	var req protocol.EnrollmentClaimRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if !protocol.ValidID(req.AttemptID) || !protocol.ValidID(req.Name) || !cleanLabel(req.Hostname, 253) || !onboarding.SupportedTarget(req.OS, req.Arch) {
		return fail(400, "invalid_device", "valid attempt, node name and supported Mac or Linux machine required")
	}
	pub, err := csrPublicKey(req.CSR)
	if err != nil {
		return fail(400, "invalid_csr", err.Error())
	}
	rec, err := s.loadEnrollment(id)
	if err != nil {
		return err
	}
	if err := s.enrollmentActive(rec); err != nil {
		return err
	}
	for _, c := range rec.Claims {
		if c.Summary.AttemptID == req.AttemptID {
			if c.CSR != req.CSR || c.Summary.Name != req.Name || c.Summary.OS != req.OS || c.Summary.Arch != req.Arch || c.Summary.Hostname != req.Hostname {
				return fail(409, "attempt_conflict", "attempt already belongs to a different device request")
			}
			return s.writeEnrollmentChallenge(w, rec, c)
		}
	}
	if rec.Session.ApprovedAttemptID != "" {
		return fail(409, "already_approved", "pairing already approved")
	}
	if len(rec.Claims) >= 5 {
		return fail(429, "too_many_candidates", "pairing candidate limit reached; start a new session")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	fingerprint := keyFingerprint(pub)
	code := strings.ToUpper(fingerprint[:4] + "-" + fingerprint[4:8])
	c := enrollmentClaim{Summary: protocol.EnrollmentClaimSummary{AttemptID: req.AttemptID, Name: req.Name, OS: req.OS, Arch: req.Arch, Hostname: req.Hostname, Fingerprint: fingerprint, VerificationCode: code, CreatedAt: s.now()}, CSR: req.CSR, Challenge: base64.RawURLEncoding.EncodeToString(nonce[:])}
	rec.Claims = append(rec.Claims, c)
	rec.Session.Claims = append(rec.Session.Claims, c.Summary)
	rec.Session.State = "claimed"
	if err := s.tx(func(tx *storeTx) error { return put(tx, enrollmentKind, id, rec) }); err != nil {
		return err
	}
	return s.writeEnrollmentChallenge(w, rec, c)
}

func (s *Server) writeEnrollmentChallenge(w http.ResponseWriter, rec enrollmentRecord, c enrollmentClaim) error {
	deadline := rec.Session.ExpiresAt
	if rec.Session.ApprovedAttemptID != "" {
		deadline = rec.RecoveryUntil
	}
	write(w, 200, protocol.EnrollmentChallenge{SessionID: rec.Session.ID, AttemptID: c.Summary.AttemptID, Challenge: c.Challenge, Fingerprint: c.Summary.Fingerprint, VerificationCode: c.Summary.VerificationCode, ExpiresAt: deadline, State: rec.Session.State})
	return nil
}

func (s *Server) enrollmentResultEligible(rec enrollmentRecord) error {
	if rec.Enrollment == nil {
		return fail(409, "not_enrolled", "device is not enrolled")
	}
	n, err := get[protocol.Node](s.store.db, "node", rec.Enrollment.Node.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fail(403, "device_unavailable", "enrolled device is unavailable")
		}
		return databaseUnavailable()
	}
	if n.Project != rec.Session.Project || rec.Enrollment.Node.Project != n.Project {
		return fail(403, "device_unavailable", "enrolled device is unavailable")
	}
	return s.nodeEligible(n)
}

func (s *Server) exchangeEnrollment(w http.ResponseWriter, r *http.Request, id string) error {
	var req protocol.EnrollmentExchangeRequest
	if err := read(r, &req); err != nil {
		return err
	}
	rec, err := s.loadEnrollment(id)
	if err != nil {
		return err
	}
	if err := s.enrollmentActive(rec); err != nil {
		return err
	}
	var claim *enrollmentClaim
	for i := range rec.Claims {
		if rec.Claims[i].Summary.AttemptID == req.AttemptID {
			claim = &rec.Claims[i]
			break
		}
	}
	if claim == nil || len(req.Signature) > 128 || subtle.ConstantTimeCompare([]byte(req.Challenge), []byte(claim.Challenge)) != 1 {
		return fail(403, "invalid_proof", "valid device key proof required")
	}
	pub, err := csrPublicKey(claim.CSR)
	if err != nil {
		return fail(403, "invalid_proof", "valid device key proof required")
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || !ed25519.Verify(pub, protocol.EnrollmentProof(id, req.AttemptID, req.Challenge), sig) {
		return fail(403, "invalid_proof", "valid device key proof required")
	}
	if rec.Session.ApprovedAttemptID == "" {
		write(w, 202, protocol.EnrollmentExchangeResponse{State: "waiting_approval", Limits: rec.Session.Limits})
		return nil
	}
	if rec.Session.ApprovedAttemptID != req.AttemptID {
		return fail(403, "device_not_approved", "this public key was not approved")
	}
	if rec.Enrollment != nil {
		if err := s.enrollmentResultEligible(rec); err != nil {
			return err
		}
		write(w, 200, protocol.EnrollmentExchangeResponse{State: "enrolled", Enrollment: rec.Enrollment, Limits: rec.Session.Limits})
		return nil
	}
	n := protocol.Node{ID: protocol.NewID("node"), Name: claim.Summary.Name, Project: rec.Session.Project, Owner: rec.Session.Project, OwnerKind: "project", EnrolledBy: rec.ApprovedBy, Limits: &rec.Session.Limits}
	// A key can only identify one project node. A fresh approved pairing with
	// the original key recovers that identity instead of silently duplicating it.
	oldID, err := get[string](s.store.db, "node-key", claim.Summary.Fingerprint)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if err == nil {
		old, err := get[protocol.Node](s.store.db, "node", oldID)
		if err != nil {
			return databaseUnavailable()
		}
		if old.Project != rec.Session.Project {
			return fail(409, "existing_identity", "device key already registered")
		}
		if err := s.nodeEligible(old); err != nil {
			return err
		}
		if old.OwnerKind != "project" || old.Limits == nil || *old.Limits != rec.Session.Limits {
			return fail(409, "existing_identity", "existing identity must retain its approved node limits")
		}
		n = old
	}
	cert, err := s.issueDevice(claim.CSR, n.ID)
	if err != nil {
		return err
	}
	rec.Enrollment = &protocol.EnrollmentResponse{Node: publicNode(n), Certificate: cert, CA: string(s.caPEM), GrantPublicKey: s.publicKey()}
	rec.Session.NodeID, rec.Session.State = n.ID, "enrolled"
	if err := s.tx(func(tx *storeTx) error {
		if err := put(tx, "node", n.ID, n); err != nil {
			return err
		}
		if err := put(tx, "node-key", claim.Summary.Fingerprint, n.ID); err != nil {
			return err
		}
		if err := put(tx, enrollmentKind, id, rec); err != nil {
			return err
		}
		return s.audit(tx, rec.ApprovedBy, "node.pair.enroll", n.ID)
	}); err != nil {
		return err
	}
	write(w, 200, protocol.EnrollmentExchangeResponse{State: "enrolled", Enrollment: rec.Enrollment, Limits: rec.Session.Limits})
	return nil
}

func (s *Server) nodeEligible(n protocol.Node) error {
	if n.Revoked {
		return fail(403, "forbidden", "device unavailable")
	}
	project := s.projectOf(n.Project)
	active, err := s.tenant.ProjectActive(s.store.db, project)
	if err != nil {
		return err
	}
	if !active {
		return fail(403, "forbidden", "device unavailable")
	}
	if n.OwnerKind == "project" && n.Owner == project {
		return nil
	}
	if n.OwnerKind != "" && n.OwnerKind != "legacy_member" {
		return fail(403, "forbidden", "device ownership unavailable")
	}
	role, err := s.tenant.MemberRole(s.store.db, project, n.Owner)
	if err != nil {
		return err
	}
	if role == "" {
		return fail(403, "forbidden", "device owner unavailable")
	}
	return nil
}

// The paired Linux Agent compares the kernel literally in both local and
// published recipes. Translate only the fixed path for this release format.
func publicRecipe(env protocol.Environment) protocol.Environment {
	if env.Kernel == onboarding.LinuxKernelPath {
		env.Kernel = onboarding.LinuxKernelURL(env.Image, env.Arch)
	}
	return env
}

func bindAgentKernels(node protocol.Node, out *protocol.Desired) {
	if node.OwnerKind != "project" || node.Status == nil || node.Status.Platform != "linux" {
		return
	}
	kernels := map[protocol.Environment]string{}
	for _, env := range node.Status.Environments {
		public := publicRecipe(env)
		if env.Kernel == onboarding.LinuxKernelPath && public.Kernel != "" {
			kernels[public] = env.Kernel
		}
	}
	bind := func(b *protocol.Sandbox) {
		if local, ok := kernels[b.Environment]; ok && b.Runtime == "linux-firecracker" {
			b.Environment.Kernel = local
		}
	}
	for i := range out.Sandboxes {
		bind(&out.Sandboxes[i])
	}
	for i := range out.Commands {
		bind(&out.Commands[i].Sandbox)
	}
}

func publicNode(n protocol.Node) protocol.Node {
	n.VersionSummary = nil
	n.Address, n.PeerKey = "", ""
	if n.Status != nil {
		status := *n.Status
		status.AgentVersion = component.Version(status.AgentVersion)
		status.WarmPool = nil
		status.Environments = append([]protocol.Environment{}, status.Environments...)
		for i := range status.Environments {
			env := &status.Environments[i]
			*env = publicRecipe(*env)
			env.HelperPath = ""
			for _, value := range []*string{&env.Image, &env.Kernel} {
				u, err := url.Parse(*value)
				if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
					*value = ""
				}
			}
		}
		n.Status = &status
	}
	return n
}

func (s *Server) renewDevice(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.DeviceRenewRequest
	if err := read(r, &req); err != nil {
		return err
	}
	pub, err := csrPublicKey(req.CSR)
	if err != nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return fail(400, "invalid_csr", "matching device CSR required")
	}
	current, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || !current.Equal(pub) {
		return fail(403, "key_mismatch", "renewal must preserve the device public key")
	}
	cert, err := s.issueDevice(req.CSR, a.node.ID)
	if err != nil {
		return err
	}
	if err := s.tx(func(tx *storeTx) error { return s.audit(tx, a.node.ID, "node.certificate.renew", a.node.ID) }); err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(cert))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	write(w, 200, protocol.DeviceRenewResponse{Certificate: cert, ExpiresAt: leaf.NotAfter})
	return nil
}

func (s *Server) nodeSetup(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.NodeSetupStatus
	if err := read(r, &req); err != nil {
		return err
	}
	if req.Stage != "download" && req.Stage != "verify" && req.Stage != "install_service" && req.Stage != "runtime_check" {
		return fail(400, "invalid_stage", "invalid installation stage")
	}
	if (req.State != "running" && req.State != "failed" && req.State != "complete") || !cleanLabel(req.Message, 512) {
		return fail(400, "invalid_status", "invalid installation status")
	}
	req.UpdatedAt = s.now()
	n := *a.node
	n.Setup = &req
	if err := s.tx(func(tx *storeTx) error { return put(tx, "node", n.ID, n) }); err != nil {
		return err
	}
	write(w, 200, publicNode(n))
	return nil
}
