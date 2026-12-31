package control

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Implementations replace just their factory in init. A hook receiving a tx
// must use that tx for all SQL and return errors to roll back the transition.
type tenantAuthorizer interface {
	// AuthorizeActor binds project, orgID and role. An empty requestedProject
	// asks for the user's default. Tenant-wide routes self-authorize below.
	AuthorizeActor(q querier, r *http.Request, a *actor, requestedProject string) error
	ProjectActive(q querier, projectID string) (bool, error)
	MemberRole(q querier, projectID, subject string) (string, error)
	ListMembers(q querier, a actor) ([]protocol.Member, error)
	RevokeMember(tx *storeTx, a actor, subject string) error
	HandleTenantRoute(w http.ResponseWriter, r *http.Request, a actor) (handled bool, err error)
	ReserveQuota(tx *storeTx, a actor, b protocol.Sandbox) error
	ReleaseQuota(tx *storeTx, sandboxID, reason string) error
	EnrichIdentity(q querier, a actor, out map[string]any) error
	// Both visibility checks are limited to the actor's current project.
	VisibleProjectIDs(q querier, a actor) (map[string]bool, error)
	AllowsProject(q querier, a actor, projectID string) (bool, error)
}

type meteringRecorder interface {
	OnSandboxWindowOpen(tx *storeTx, b protocol.Sandbox, now time.Time) error
	OnSandboxWindowClose(tx *storeTx, b protocol.Sandbox, reason string, now time.Time) error
	OnSandboxWindowTick(tx *storeTx, b protocol.Sandbox, now time.Time) error
	HandleMeteringRoute(w http.ResponseWriter, r *http.Request, a actor) (handled bool, err error)
}

type egressPolicyHook interface {
	ValidateEgressPolicy(q querier, a actor, b protocol.Sandbox) error
	AllowEgressGrant(q querier, g protocol.Grant) error
	HandleEgressRoute(w http.ResponseWriter, r *http.Request, a actor) (handled bool, err error)
}

type transportRelayHook interface {
	HandleRelayAdminRoute(w http.ResponseWriter, r *http.Request, a actor) (handled bool, err error)
	RelayAdmissionExtra(q querier, nodePublic string) (allow bool, handled bool, err error)
}

var (
	newTenantAuthorizer   = func(s *Server) tenantAuthorizer { return staticTenant{s} }
	newMeteringRecorder   = func(*Server) meteringRecorder { return noopMetering{} }
	newEgressPolicyHook   = func(*Server) egressPolicyHook { return noopEgress{} }
	newTransportRelayHook = func(*Server) transportRelayHook { return noopRelay{} }
)

func (cfg *Config) configureM1() error {
	if err := cfg.ValidateAdmissionLimits(); err != nil {
		return err
	}
	if cfg.MaxOrgsPerUser < 0 {
		return errors.New("max-orgs-per-user must be non-negative")
	}
	switch cfg.RegistrationMode {
	case "":
		cfg.RegistrationMode = protocol.RegistrationClosed
	case protocol.RegistrationClosed, protocol.RegistrationOpen:
	case protocol.RegistrationOIDCDomain:
		if len(cfg.RegistrationDomains) == 0 {
			return errors.New("registration domains required")
		}
	default:
		return errors.New("invalid registration mode")
	}
	return cfg.DefaultQuota.Validate()
}

type staticTenant struct{ s *Server }

// Only legacy objects in the original project may omit project identity.
func (s *Server) projectOf(id string) string {
	if id == "" {
		return s.cfg.Project
	}
	return id
}
func (s *Server) inProject(a actor, id string) bool {
	return a.project == s.projectOf(id)
}
func (s *Server) allowsProject(a actor, id string) (bool, error) {
	if !s.inProject(a, id) {
		return false, nil
	}
	return s.tenant.AllowsProject(s.store.db, a, a.project)
}
func (t staticTenant) ProjectActive(_ querier, id string) (bool, error) {
	return id == t.s.cfg.Project, nil
}
func (t staticTenant) MemberRole(q querier, id, subject string) (string, error) {
	if id != t.s.cfg.Project {
		return "", nil
	}
	return t.s.memberRoleFrom(q, subject)
}
func (t staticTenant) RevokeMember(tx *storeTx, a actor, subject string) error {
	if a.project != t.s.cfg.Project || t.s.cfg.Members[subject] == "" {
		return fail(404, "not_found", "member not found")
	}
	return put(tx, "revoked-member", subject, true)
}
func (t staticTenant) AuthorizeActor(q querier, _ *http.Request, a *actor, _ string) error {
	a.project = t.s.cfg.Project
	role, err := t.MemberRole(q, a.project, a.subject)
	if err != nil {
		return err
	}
	if role == "" {
		return fail(403, "forbidden", "project membership required")
	}
	a.role = role
	return nil
}
func (staticTenant) HandleTenantRoute(http.ResponseWriter, *http.Request, actor) (bool, error) {
	return false, nil
}
func (staticTenant) ReserveQuota(*storeTx, actor, protocol.Sandbox) error { return nil }
func (staticTenant) ReleaseQuota(*storeTx, string, string) error          { return nil }
func (staticTenant) EnrichIdentity(querier, actor, map[string]any) error  { return nil }
func (t staticTenant) VisibleProjectIDs(_ querier, a actor) (map[string]bool, error) {
	return map[string]bool{t.s.cfg.Project: a.project == t.s.cfg.Project}, nil
}
func (t staticTenant) AllowsProject(_ querier, a actor, id string) (bool, error) {
	return a.project == t.s.cfg.Project && t.s.inProject(a, id), nil
}

type noopMetering struct{}

func (noopMetering) OnSandboxWindowOpen(*storeTx, protocol.Sandbox, time.Time) error { return nil }
func (noopMetering) OnSandboxWindowClose(*storeTx, protocol.Sandbox, string, time.Time) error {
	return nil
}
func (noopMetering) OnSandboxWindowTick(*storeTx, protocol.Sandbox, time.Time) error { return nil }
func (noopMetering) HandleMeteringRoute(http.ResponseWriter, *http.Request, actor) (bool, error) {
	return false, nil
}

type noopEgress struct{}

func (noopEgress) ValidateEgressPolicy(_ querier, _ actor, b protocol.Sandbox) error {
	// An older host proxy must never silently serve a creator-only request.
	if p := b.NetworkPolicy; p != nil && p.EgressMode.Tunnel() {
		return fail(400, "unsupported_egress", "egress mode unavailable")
	}
	return nil
}
func (noopEgress) AllowEgressGrant(querier, protocol.Grant) error {
	return fail(403, "forbidden", "egress unavailable")
}
func (noopEgress) HandleEgressRoute(http.ResponseWriter, *http.Request, actor) (bool, error) {
	return false, nil
}

type noopRelay struct{}

func (noopRelay) HandleRelayAdminRoute(http.ResponseWriter, *http.Request, actor) (bool, error) {
	return false, nil
}
func (noopRelay) RelayAdmissionExtra(querier, string) (bool, bool, error) { return false, false, nil }

func tenantRoute(path string) bool {
	root, _, _ := strings.Cut(strings.TrimPrefix(path, "/v1/"), "/")
	switch root {
	case "orgs", "projects", "quotas", "register", "workspaces", "invites":
		return strings.HasPrefix(path, "/v1/")
	}
	return false
}

func (s *Server) m1Route(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	path := r.URL.Path
	under := func(base string) bool { return path == base || strings.HasPrefix(path, base+"/") }
	switch {
	case under("/v1/egress"):
		return s.egress.HandleEgressRoute(w, r, a)
	case a.node != nil:
		return false, nil
	case under("/v1/metering"):
		return s.metering.HandleMeteringRoute(w, r, a)
	case under("/v1/relay"), under("/v1/relay-admin"):
		return s.relay.HandleRelayAdminRoute(w, r, a)
	case tenantRoute(path):
		return s.tenant.HandleTenantRoute(w, r, a)
	}
	return false, nil
}

// ValidateEgressPolicy and ReserveQuota must leave no writes on 4xx.
// Deferred dispatch commits cancellation in the same transaction.
func (s *Server) reserveRun(tx *storeTx, a actor, b *protocol.Sandbox) error {
	if err := s.validateStoragePlacement(tx, b); err != nil {
		return err
	}
	if b.VolumeID != "" {
		if err := s.admitVolume(tx, b); err != nil {
			return err
		}
	}
	if err := s.egress.ValidateEgressPolicy(tx, a, *b); err != nil {
		return err
	}
	if err := s.tenant.ReserveQuota(tx, a, *b); err != nil {
		return err
	}
	return persistCapsule(tx, b)
}

func (s *Server) closeRun(tx *storeTx, b protocol.Sandbox, reason string, now time.Time) error {
	if err := s.metering.OnSandboxWindowClose(tx, b, reason, now); err != nil {
		return err
	}
	return s.tenant.ReleaseQuota(tx, b.ID, reason)
}

// Open is idempotent by sandbox, generation and boot ID. Repeated reports
// also require idempotent close, release and tick.
type activeQuotaEnsurer interface {
	EnsureActiveQuota(tx *storeTx, b protocol.Sandbox) error
}

type reportQuotaBatch interface {
	EnsureActiveQuota(tx *storeTx, b protocol.Sandbox) error
	MarkReleased(sandboxID string)
}

type reportQuotaBatcher interface {
	BeginReportQuota(projectID string, sandboxIDs []string) reportQuotaBatch
}

func (s *Server) recordRuntime(tx *storeTx, b protocol.Sandbox, open bool, now time.Time) error {
	return s.recordRuntimeWithQuota(tx, b, open, now, nil, false)
}

func (s *Server) recordRuntimeWithQuota(tx *storeTx, b protocol.Sandbox, open bool, now time.Time, batch reportQuotaBatch, keepPendingQuota bool) error {
	switch b.Observed {
	case "stopped", "deleted", "absent", "failed":
		if keepPendingQuota {
			return s.metering.OnSandboxWindowClose(tx, b, b.Observed, now)
		}
		if err := s.closeRun(tx, b, b.Observed, now); err != nil {
			return err
		}
		if batch != nil {
			batch.MarkReleased(b.ID)
		}
		return nil
	case "running":
		if !b.AccessRevoked && b.Desired == "running" {
			if batch != nil {
				if err := batch.EnsureActiveQuota(tx, b); err != nil {
					return err
				}
			} else if ensurer, ok := s.tenant.(activeQuotaEnsurer); ok {
				if err := ensurer.EnsureActiveQuota(tx, b); err != nil {
					return err
				}
			}
		}
		if open && b.Desired == "running" && b.Readiness == "ready" && b.BootID != "" {
			return s.metering.OnSandboxWindowOpen(tx, b, now)
		}
		return s.metering.OnSandboxWindowTick(tx, b, now)
	}
	return nil
}
