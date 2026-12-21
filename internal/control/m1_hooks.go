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
	AuthorizeActor(q querier, a *actor, projectID string) error
	HandleTenantRoute(w http.ResponseWriter, r *http.Request, a actor) (handled bool, err error)
	ReserveQuota(tx *storeTx, a actor, b protocol.Sandbox) error
	ReleaseQuota(tx *storeTx, sandboxID, reason string) error
	EnrichIdentity(q querier, a actor, out map[string]any) error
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

func (t staticTenant) AuthorizeActor(q querier, a *actor, projectID string) error {
	if projectID != t.s.cfg.Project {
		return fail(403, "forbidden", "wrong project")
	}
	if a.node != nil {
		return nil
	}
	role, err := t.s.memberRoleFrom(q, a.subject)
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
func (t staticTenant) VisibleProjectIDs(querier, actor) (map[string]bool, error) {
	// Legacy inventory may omit the project field.
	return map[string]bool{t.s.cfg.Project: true, "": true}, nil
}
func (t staticTenant) AllowsProject(_ querier, _ actor, id string) (bool, error) {
	return id == "" || id == t.s.cfg.Project, nil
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
	if p := b.NetworkPolicy; p != nil && (p.EgressMode == protocol.EgressModeCreator || p.EgressMode == protocol.EgressModeDisabled && (p.AllowPublicInternet || len(p.L4Allowlist) > 0)) {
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
	case under("/v1/orgs"), under("/v1/projects"), under("/v1/quotas"), under("/v1/register"):
		return s.tenant.HandleTenantRoute(w, r, a)
	}
	return false, nil
}

func (s *Server) reserveRun(tx *storeTx, a actor, b protocol.Sandbox) error {
	if err := s.egress.ValidateEgressPolicy(tx, a, b); err != nil {
		return err
	}
	return s.tenant.ReserveQuota(tx, a, b)
}

// Only confirmed terminal states release resources. Repeated observations
// are possible, so close/release and tick must be idempotent.
func (s *Server) recordRuntime(tx *storeTx, b protocol.Sandbox, open bool, now time.Time) error {
	switch b.Observed {
	case "stopped", "deleted", "absent", "failed":
		if err := s.metering.OnSandboxWindowClose(tx, b, b.Observed, now); err != nil {
			return err
		}
		return s.tenant.ReleaseQuota(tx, b.ID, b.Observed)
	case "running":
		if open && b.Desired == "running" && b.Readiness == "ready" && b.BootID != "" {
			return s.metering.OnSandboxWindowOpen(tx, b, now)
		}
		return s.metering.OnSandboxWindowTick(tx, b, now)
	}
	return nil
}
