// Package control implements the persistent single-project MVP control plane.
package control

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/oidcnet"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
)

type Config struct {
	VolumeCache                                                                       *bds.DiskCache      `json:"-"` // caller-owned across server restarts
	VolumeObjects                                                                     VolumeObjectFactory `json:"-"`
	UpdatePolicyFile                                                                  string              `json:"-"`
	EgressChoice                                                                      string              `json:"egress_choice"`
	AllowNodePublicEgressProjects                                                     []string            `json:"allow_node_public_egress_projects"`
	ManagedRelays                                                                     []string            `json:"managed_relays"`
	AllowInsecureProxyAuth                                                            bool                `json:"allow_insecure_proxy_auth"`
	RegistrationRPS, RegistrationSubjectRPS, SandboxCreateRPS                         float64
	RegistrationBurst, RegistrationSubjectBurst, SandboxCreateBurst                   int
	MaxOpenRegistrations, MaxInflightSandboxCreates, MaxInflightSandboxCreatesPerUser int

	Version                                                     string
	SnapshotStoreURL, SnapshotStoreBucket, SnapshotStorePrefix  string
	SnapshotStoreRegion, SnapshotStoreLocalDir, SnapshotKEKPath string
	DefaultMaxSnapshots, DefaultMaxSnapshotMiB                  int

	RegistrationMode                     protocol.RegistrationMode
	RegistrationDomains                  []string
	ExtraClientIDs                       []string
	DefaultQuota                         protocol.QuotaSpec
	MaxOrgsPerUser                       int
	RelayReportSecret                    string `json:"-"`
	StateDir, Issuer, ClientID, Project  string
	OIDCConnectAddress                   string
	DatabaseConfigFile                   string
	Members                              map[string]string
	TrustedLab                           bool
	WorkloadTTLSeconds                   int
	WorkloadTrustDomain, WorkloadCACN    string
	WorkloadURNPrefix, WorkloadKeyPrefix string
	ServerNames                          []string
	RemoteProvider                       string
	RemoteFactories                      map[string]RemoteProviderFactory
}
type Server struct {
	creatorLife        context.Context
	stopCreators       context.CancelFunc
	creators           map[string]*creatorSession // protected by mu
	objectSlots        chan struct{}
	updates            *component.Policy
	admission          admissionState
	cancelM2           context.CancelFunc
	leaseWake          chan struct{}
	leaseDone          chan struct{}
	closeOnce          sync.Once
	closeErr           error
	snapshots          snapshotManager
	warmPool           warmPoolTracker
	tenant             tenantAuthorizer
	metering           meteringRecorder
	egress             egressPolicyHook
	relay              transportRelayHook
	cfg                Config
	store              *store
	verifier           *oidc.IDTokenVerifier
	mu                 contextMutex
	identityPolicy     identityPolicy
	now                func() time.Time
	ca                 *x509.Certificate
	caKey, grantKey    ed25519.PrivateKey
	caPEM              []byte
	workload           workloadPKI
	onboardingWindow   time.Time
	onboardingRequests int
	remote             RemoteProvider
	remoteInFlight     map[string]bool
	handoverProbes     map[string]bool // in-flight nodes, protected by mu
	listeningPorts     map[string]sandboxListeningPorts
	nodeLeases         map[string]protocol.NodeLease
	revocations        revocationBroker
	sshReports         map[string]sshReport
}

type sandboxListeningPorts struct {
	bootID     string
	nodeID     string
	leaseEpoch int64
	observedAt time.Time
	ports      []protocol.ListeningPort
}

func (s *Server) setNodeLease(nodeID string, lease protocol.NodeLease) {
	if nodeID == "" {
		return
	}
	if s.nodeLeases == nil {
		s.nodeLeases = map[string]protocol.NodeLease{}
	}
	s.nodeLeases[nodeID] = lease
}

func (s *Server) sweepExpiredListeningPorts() {
	now := s.now()
	for id, entry := range s.listeningPorts {
		if entry.observedAt.IsZero() || now.Sub(entry.observedAt) > 30*time.Second {
			delete(s.listeningPorts, id)
			continue
		}
		if entry.leaseEpoch > 0 {
			if lease, ok := s.nodeLeases[entry.nodeID]; ok && (lease.Epoch != entry.leaseEpoch || !now.Before(lease.ExpiresAt)) {
				delete(s.listeningPorts, id)
			}
		}
	}
}

func (s *Server) sandboxListeningPorts(b protocol.Sandbox) []protocol.ListeningPort {
	entry, ok := s.listeningPorts[b.ID]
	if !ok {
		return nil
	}
	if b.Observed != "running" || b.Desired != "running" || b.Readiness != "ready" || b.AccessRevoked || b.BootID == "" {
		delete(s.listeningPorts, b.ID)
		return nil
	}
	if entry.bootID != b.BootID || entry.nodeID != b.NodeID || len(entry.ports) == 0 ||
		entry.observedAt.IsZero() || s.now().Sub(entry.observedAt) > 30*time.Second {
		delete(s.listeningPorts, b.ID)
		return nil
	}
	if entry.leaseEpoch > 0 {
		if lease, ok := s.nodeLeases[b.NodeID]; ok && (lease.Epoch != entry.leaseEpoch || !s.now().Before(lease.ExpiresAt)) {
			delete(s.listeningPorts, b.ID)
			return nil
		}
	}
	return protocol.SanitizeListeningPorts(entry.ports, b.NetworkPolicy)
}

type actor struct {
	project, orgID string
	projects       map[string]bool
	relayReporter  bool
	token          *oidc.IDToken
	subject, role  string
	node           *protocol.Node
}
type apiError struct {
	status     int
	code, msg  string
	retryAfter int
}

func (e *apiError) Error() string             { return e.msg }
func fail(status int, code, msg string) error { return &apiError{status: status, code: code, msg: msg} }
func (cfg *Config) normalizeExtraClientIDs() error {
	seen := map[string]bool{cfg.ClientID: true}
	var extra []string
	for _, raw := range cfg.ExtraClientIDs {
		id := strings.TrimSpace(raw)
		if id == "" || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
			return errors.New("extra OIDC client IDs must be nonempty and contain no control characters")
		}
		if !seen[id] {
			extra = append(extra, id)
			seen[id] = true
		}
	}
	cfg.ExtraClientIDs = extra
	return nil
}

// Called only after the provider has verified the signature, issuer and time.
func (cfg Config) acceptsAudience(aud []string) bool {
	for _, value := range aud {
		if value == cfg.ClientID || slices.Contains(cfg.ExtraClientIDs, value) {
			return true
		}
	}
	return false
}

func New(cfg Config) (*Server, error) {
	return newServer(context.Background(), cfg, false)
}

// recovery requires an already initialized database; it may not adopt an empty
// database after a connection outage. No failed request is passed to this path.
func newServer(parent context.Context, cfg Config, recovery bool) (*Server, error) {
	if cfg.EgressChoice == "" {
		cfg.EgressChoice = "enforce"
	}
	if cfg.EgressChoice != "warn" && cfg.EgressChoice != "enforce" {
		return nil, errors.New("invalid egress_choice")
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if err := checkDatabasePaths(cfg.StateDir, cfg.DatabaseConfigFile); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" || cfg.Issuer == "" || cfg.ClientID == "" || !protocol.ValidID(cfg.Project) {
		return nil, fmt.Errorf("state directory, issuer, client ID and valid project are required")
	}
	if err := (protocol.SnapshotQuotaSpec{MaxSnapshots: cfg.DefaultMaxSnapshots, MaxSnapshotMiB: cfg.DefaultMaxSnapshotMiB}).Validate(); err != nil {
		return nil, err
	}
	if err := cfg.normalizeExtraClientIDs(); err != nil {
		return nil, err
	}
	if err := cfg.configureM1(); err != nil {
		return nil, err
	}
	if cfg.WorkloadTTLSeconds < 0 || cfg.WorkloadTTLSeconds > protocol.MaxWorkloadTTLSeconds {
		return nil, fmt.Errorf("workload TTL must be within 1–3600 seconds")
	}
	if err := cfg.configureWorkloadPKI(); err != nil {
		return nil, err
	}
	updates, err := loadUpdatePolicy(cfg.UpdatePolicyFile)
	if err != nil {
		return nil, err
	}
	remote, err := configuredRemote(cfg)
	if err != nil {
		return nil, err
	}
	remoteRetained := false
	defer func() {
		if remote != nil && !remoteRetained {
			remote.Close()
		}
	}()
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, fmt.Errorf("invalid OIDC issuer URL")
	}
	ip := net.ParseIP(issuer.Hostname())
	loopback := issuer.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if issuer.Scheme != "https" && !(issuer.Scheme == "http" && loopback) {
		return nil, fmt.Errorf("OIDC issuer must use HTTPS (HTTP allowed only for loopback)")
	}
	members := make(map[string]string, len(cfg.Members))
	for sub, role := range cfg.Members {
		if sub == "" || (role != "owner" && role != "operator" && role != "viewer") {
			return nil, fmt.Errorf("invalid project membership")
		}
		members[sub] = role
	}
	cfg.Members = members
	var validate func(*storeDB) error
	if recovery {
		validate = func(db *storeDB) error { return validateRecoveryStore(db, cfg) }
	}
	st, e := openConfiguredStoreChecked(parent, cfg.StateDir, cfg.DatabaseConfigFile, validate)
	if e != nil {
		return nil, e
	}
	if e = st.verifyIdentityFiles(cfg.StateDir, false); e != nil {
		_ = st.close()
		return nil, e
	}
	if e = st.bindIdentity(cfg); e != nil {
		_ = st.close()
		return nil, e
	}
	if e = bindRemoteProvider(st, remote); e != nil {
		_ = st.close()
		return nil, e
	}
	s := &Server{cfg: cfg, updates: updates, store: st, now: time.Now, remote: remote, remoteInFlight: map[string]bool{}, listeningPorts: map[string]sandboxListeningPorts{}, nodeLeases: map[string]protocol.NodeLease{}}
	s.tenant = newTenantAuthorizer(s)
	s.metering = newMeteringRecorder(s)
	s.egress = newEgressPolicyHook(s)
	s.relay = newTransportRelayHook(s)
	if e = s.loadKeys(); e != nil {
		_ = st.close()
		return nil, e
	}
	if e = s.loadWorkloadPKI(); e != nil {
		_ = st.close()
		return nil, e
	}
	if e = s.bindWorkloadPKI(); e != nil {
		_ = st.close()
		return nil, e
	}
	if e = st.verifyIdentityFiles(cfg.StateDir, true); e != nil {
		_ = st.close()
		return nil, e
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	if cfg.OIDCConnectAddress != "" {
		client, err := oidcnet.NewClient(cfg.Issuer, cfg.OIDCConnectAddress)
		if err != nil {
			_ = st.close()
			return nil, err
		}
		ctx = oidc.ClientContext(ctx, client)
	}
	provider, e := oidc.NewProvider(ctx, cfg.Issuer)
	if e != nil {
		_ = st.close()
		return nil, fmt.Errorf("OIDC discovery: %w", e)
	}
	// The provider's remote keyset outlives startup's discovery timeout.
	if len(cfg.ExtraClientIDs) == 0 {
		s.verifier = provider.Verifier(&oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{"RS256", "ES256", "EdDSA"}})
	} else {
		s.verifier = provider.Verifier(&oidc.Config{SkipClientIDCheck: true, SupportedSigningAlgs: []string{"RS256", "ES256", "EdDSA"}})
	}
	if err := parent.Err(); err != nil {
		_ = st.close()
		return nil, err
	}
	if err := s.tx(s.reconcileStoredSSH); err != nil {
		_ = st.close()
		return nil, fmt.Errorf("reconcile stored SSH authority: %w", err)
	}
	if err := s.startIdentityPolicy(parent); err != nil {
		_ = st.close()
		return nil, fmt.Errorf("initialize membership policy: %w", err)
	}
	s.creatorLife, s.stopCreators = context.WithCancel(parent)
	remoteRetained = true
	if err := s.startM2(parent); err != nil {
		return nil, errors.Join(fmt.Errorf("initialize control services: %w", err), s.Close())
	}
	return s, nil
}
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.revocations.Close()
		s.identityPolicy.closed.Store(true)
		// Close must never wait on the business mutex.
		s.stopCreatorSessions()
		s.identityPolicy.invalidate()
		if s.cancelM2 != nil {
			s.cancelM2()
			if s.leaseDone != nil {
				<-s.leaseDone
			}
		}
		s.stopIdentityPolicyRefresh()
		if s.snapshots != nil {
			s.closeErr = s.snapshots.Close()
		}
		if s.warmPool != nil {
			s.closeErr = errors.Join(s.closeErr, s.warmPool.Close())
		}
		if s.remote != nil {
			s.remote.Close()
		}
		s.closeErr = errors.Join(s.closeErr, s.store.close())
	})
	return s.closeErr
}

// IsGlobalUnicast also accepts documentation, transition, benchmarking
// and shared networks. Keep the discovery filter aligned with egress policy.
var specialIssuerRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicIssuerHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.IsPrivate() || !ip.IsGlobalUnicast() {
			return false
		}
		// Only allocated IPv6 global unicast space, excluding NAT64 and mapped IPv4.
		if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
			return false
		}
		for _, prefix := range specialIssuerRanges {
			if prefix.Contains(ip) {
				return false
			}
		}
		return true
	}
	if !strings.Contains(host, ".") || len(host) > 253 {
		return false
	}
	for _, suffix := range []string{"localhost", "local", "localdomain", "internal", "home.arpa", "lan", "invalid", "metadata.azure.com", "metadata.tencentyun.com"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	// Do not treat non-canonical numeric IP spellings as public hostnames.
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	tld := host[strings.LastIndexByte(host, '.')+1:]
	return tld[0] >= 'a' && tld[0] <= 'z'
}

// Discovery never publishes OIDCConnectAddress, development endpoints or
// private network addresses. Such deployments require explicit --issuer.
func publicIssuer(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" {
		return ""
	}
	if !publicIssuerHost(strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")) {
		return ""
	}
	return raw
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/v1/discovery" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", 405)
			return
		}
		issuer := publicIssuer(s.cfg.Issuer)
		v := s.cfg.Version
		if v == "" {
			v = "dev"
		}
		document := map[string]any{"api_version": protocol.Version, "version": v, "oidc_client_id": s.cfg.ClientID, "oidc_issuer": issuer}
		if values := r.URL.Query()["updates"]; len(values) == 1 && values[0] == "1" && s.updates != nil {
			document["updates"] = s.updates
		}
		write(w, 200, document)
		return
	}
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		if s.store.db.cloud() {
			// Serialize local writer checks, but never hold the business mutex
			// while the separate health connection dials or exchanges packets.
			if err := s.store.db.Health(r.Context(), &s.mu); err != nil {
				write(w, 503, map[string]string{"status": "database_unavailable"})
				return
			}
		}
		write(w, 200, map[string]string{"status": "ok"})
		return
	}
	if r.Method == http.MethodGet && (r.URL.Path == "/v1/pki/workload-ca" || r.URL.Path == "/v1/pki/revocations") {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.pki(w, r); err != nil {
			writeError(w, err)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, snapshotObjectPrefix) && s.snapshots.ServeObjectTransfer(w, r) {
		return
	}
	if r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, requestBodyLimit(r))
	}
	var a actor
	var e error
	// Validate bearer signatures without the database mutex: JWKS fetches may block.
	public := (r.URL.Path == "/v1/nodes/enroll" && r.Method == http.MethodPost) || publicBootstrapPath(r.URL.Path, r.Method)
	// A reporting credential is scoped to this one POST and never creates
	// a user or device identity.
	if r.URL.Path == "/v1/metering/relay-reports" && r.Method == http.MethodPost {
		if s.cfg.RelayReportSecret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.cfg.RelayReportSecret)) != 1 {
			writeError(w, fail(403, "forbidden", "relay credential required"))
			return
		}
		a.relayReporter = true
	} else if !public {
		if isCreatorSession(r) {
			// Keep the initial verifier bounded without applying its deadline
			// to the upgraded connection. Heartbeats reauthenticate separately.
			auth, cancel := context.WithTimeout(r.Context(), protocol.CreatorRegisterTimeout)
			a, e = s.authenticate(r.WithContext(auth))
			cancel()
		} else {
			a, e = s.authenticate(r)
		}
		if e != nil {
			writeError(w, e)
			return
		}
	}
	// Decode this optional background request outside the shared database lock.
	var snapshot *component.Status
	if r.Method == "POST" && r.URL.Path == "/v1/component-status" {
		if !s.componentEnabled() {
			writeError(w, fail(404, "not_found", "endpoint not found"))
			return
		}
		snapshot = new(component.Status)
		if err := read(r, snapshot); err != nil {
			writeError(w, err)
			return
		}
	}
	requestedProject := strings.TrimSpace(r.Header.Get("X-HBX-Project"))
	_, static := s.tenant.(staticTenant)
	if static {
		a.project = s.cfg.Project
		requestedProject = ""
	}
	// Token verification above still runs for every call. Membership identity
	// reads do not wait behind inventory/report transactions or query cloud SQL.
	if static && a.node == nil && r.URL.Path == "/v1/identity" && r.Method == http.MethodGet {
		if e = s.authorizePolicyIdentity(&a); e != nil {
			writeError(w, e)
			return
		}
		if err := s.route(w, r, a); err != nil {
			writeError(w, err)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/remote/") {
		s.serveRemote(w, r, a, requestedProject)
		return
	}
	if a.node != nil && r.URL.Path == "/v1/nodes/self/ssh-confirm" && r.Method == "POST" {
		s.serveSSHConfirm(w, r, a)
		return
	}
	if a.node != nil && r.URL.Path == "/v1/nodes/self/events" && r.Method == http.MethodGet {
		s.serveNodeEvents(w, r, a)
		return
	}
	if isCreatorSession(r) {
		s.serveCreator(w, r, a, requestedProject)
		return
	}
	queued := time.Now()
	if diag.Enabled() && r.URL.Path == "/v1/egress/nodes" {
		r = r.WithContext(diag.Begin(r.Context()))
	}
	if err := s.mu.LockContext(r.Context()); err != nil {
		return
	}
	defer s.mu.Unlock()
	if r.URL.Path == "/v1/egress/nodes" {
		diag.Record(r.Context(), "queue", queued, nil, 0)
	}
	if r.Context().Err() != nil {
		return
	}
	if publicBootstrapPath(r.URL.Path, r.Method) {
		if s.now().Sub(s.onboardingWindow) >= time.Second || s.onboardingWindow.IsZero() {
			s.onboardingWindow, s.onboardingRequests = s.now(), 0
		}
		s.onboardingRequests++
		if s.onboardingRequests > 40 {
			w.Header().Set("Retry-After", "1")
			writeError(w, fail(429, "rate_limited", "pairing request rate exceeded"))
			return
		}
	}
	if !public && !a.relayReporter && (static || a.node != nil || !tenantRoute(r.URL.Path)) {
		if e = s.authorizeIdentity(r, &a, requestedProject); e != nil {
			writeError(w, e)
			return
		}
	}
	if snapshot != nil {
		if projects := r.Header.Values("X-HBX-Project"); len(projects) > 1 || len(projects) == 1 && strings.TrimSpace(projects[0]) != a.project {
			writeError(w, fail(403, "component_denied", "project mismatch"))
			return
		}
		e = s.componentStatus(w, a, *snapshot)
	} else {
		e = s.route(w, r, a)
	}
	if e != nil {
		writeError(w, e)
	}
}
func (s *Server) authenticate(r *http.Request) (actor, error) {
	token := r.Header.Get("Authorization")
	if token != "" {
		if !strings.HasPrefix(token, "Bearer ") || len(token) > 16384 {
			return actor{}, fail(401, "unauthorized", "valid bearer token required")
		}
		id, e := s.verifier.Verify(r.Context(), strings.TrimPrefix(token, "Bearer "))
		if e != nil {
			return actor{}, fail(401, "unauthorized", "token verification failed")
		}
		if len(s.cfg.ExtraClientIDs) > 0 && !s.cfg.acceptsAudience(id.Audience) {
			return actor{}, fail(401, "unauthorized", "token audience rejected")
		}
		if id.Subject == "" {
			return actor{}, fail(401, "unauthorized", "token subject missing")
		}
		return actor{subject: id.Subject, token: id}, nil
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf := r.TLS.PeerCertificates[0]
		roots := x509.NewCertPool()
		roots.AddCert(s.ca)
		inter := x509.NewCertPool()
		for _, c := range r.TLS.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: s.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
			return actor{}, fail(401, "unauthorized", "device certificate verification failed")
		}
		if !protocol.ValidID(leaf.Subject.CommonName) {
			return actor{}, fail(401, "unauthorized", "invalid device identity")
		}
		return actor{subject: leaf.Subject.CommonName, node: &protocol.Node{ID: leaf.Subject.CommonName}}, nil
	}
	return actor{}, fail(401, "unauthorized", "authentication required")
}
func (s *Server) authorizeIdentity(r *http.Request, a *actor, requestedProject string) error {
	if a.node != nil {
		n, e := get[protocol.Node](s.store.db, "node", a.node.ID)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if e != nil || n.Revoked {
			return fail(403, "forbidden", "device unavailable")
		}
		if e := s.nodeEligible(n); e != nil {
			return e
		}
		a.node = &n
		a.project, a.orgID = s.projectOf(n.Project), n.OrgID
		return nil
	}
	a.role = ""
	if err := s.tenant.AuthorizeActor(s.store.db, r, a, requestedProject); err != nil {
		return err
	}
	if !protocol.ValidID(a.project) || (requestedProject != "" && requestedProject != a.project) || (a.role != "owner" && a.role != "operator" && a.role != "viewer") {
		return fail(403, "forbidden", "project membership required")
	}
	return nil
}
func databaseUnavailable() error {
	return fail(http.StatusServiceUnavailable, "database_unavailable", "control database is temporarily unavailable")
}

func (s *Server) memberRoleFrom(q querier, subject string) (string, error) {
	role := s.cfg.Members[subject]
	if role == "" {
		return "", nil
	}
	var revoked bool
	e := q.QueryRow("SELECT 1 FROM objects WHERE kind='revoked-member' AND id=$1", subject).Scan(&revoked)
	if e == nil {
		return "", nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", databaseUnavailable()
	}
	return role, nil
}
func (s *Server) route(w http.ResponseWriter, r *http.Request, a actor) error {
	path := r.URL.Path
	if path == "/v1/relay-admission" && r.Method == http.MethodPost {
		return s.relayAdmission(w, r)
	}
	if path == "/v1/nodes/enroll" && r.Method == "POST" {
		return s.enroll(w, r)
	}
	if id, action, ok := enrollmentPath(path); ok {
		if r.Method == http.MethodPost && action == "claims" {
			return s.claimEnrollment(w, r, id)
		}
		if r.Method == http.MethodPost && action == "exchange" {
			return s.exchangeEnrollment(w, r, id)
		}
		return s.enrollmentSession(w, r, a, id, action)
	}
	if handled, err := s.m1Route(w, r, a); handled || err != nil {
		return err
	}
	if a.relayReporter {
		return fail(404, "not_found", "endpoint not found")
	}
	if r.Method == "POST" {
		if action, ok := strings.CutPrefix(path, "/v1/admin/ephemeral-rollback/"); ok {
			return s.rollbackHTTP(w, r, a, action, false)
		}
		if action, ok := strings.CutPrefix(path, "/v1/nodes/self/ephemeral-rollback/"); ok {
			return s.rollbackHTTP(w, r, a, action, true)
		}
	}
	if path == "/v1/nodes/self/storage-credentials" {
		if a.node == nil || r.Method != http.MethodPost {
			return storageDenied()
		}
		return s.nodeStorageCredentials(w, r, a)
	}
	if a.node != nil {
		switch {
		case strings.HasPrefix(path, "/v1/nodes/self/volumes/"):
			return s.nodeVolume(w, r, a)
		case path == "/v1/nodes/self" && r.Method == "GET":
			write(w, 200, s.nodeWithSummary(*a.node))
			return nil
		case path == "/v1/nodes/self/ssh-sync" && r.Method == "POST":
			return s.sshSync(w, r, a)
		case path == "/v1/nodes/self/setup" && r.Method == "POST":
			return s.nodeSetup(w, r, a)
		case path == "/v1/nodes/self/lease/release" && r.Method == "POST":
			return s.plannedRelease(w, r, a)
		case (path == "/v1/nodes/self/lease/probe" || path == "/v1/nodes/self/lease/ready") && r.Method == "POST":
			return s.handoverHealth(w, r, a)
		case path == "/v1/nodes/self/lease" && r.Method == "POST":
			return s.acquireNodeLease(w, r, a)
		case path == "/v1/nodes/self/certificate/renew" && r.Method == "POST":
			return s.renewDevice(w, r, a)
		case path == "/v1/nodes/self/commands" && r.Method == "GET":
			return s.commands(w, r, a)
		case path == "/v1/nodes/self/reports" && r.Method == "POST":
			return s.report(w, r, a)
		case path == "/v1/connections" && r.Method == "POST":
			return s.connection(w, r, a)
		default:
			return fail(403, "forbidden", "endpoint requires user identity")
		}
	}
	if path == "/v1/locality-profiles" {
		return s.createLocality(w, r, a)
	}
	if path == "/v1/volumes" || strings.HasPrefix(path, "/v1/volumes/") {
		return s.volumes(w, r, a)
	}
	if handled, err := s.m2Route(w, r, a); handled || err != nil {
		return err
	}
	if r.Method == http.MethodGet {
		switch path {
		case "/v1/catalog", "/v1/nodes", "/v1/sandboxes", "/v1/operations", "/v1/storage-profiles", "/v1/storage-secrets", "/v1/services", "/v1/links":
			projects, err := s.tenant.VisibleProjectIDs(s.store.db, a)
			if err != nil {
				return err
			}
			// Never apply a role from one project to another, even if the
			// underlying directory returns memberships in several projects.
			a.projects = map[string]bool{a.project: projects[a.project], "": a.project == s.cfg.Project && projects[a.project]}
		}
	}
	if relative, ok := strings.CutPrefix(path, "/v1/sandboxes/"); ok {
		parts := strings.Split(relative, "/")
		if len(parts) >= 2 && parts[1] == "lease" {
			return s.workDiskLease(w, r, a, parts)
		}
		if len(parts) >= 3 && parts[1] == "ssh" {
			return s.sshRoute(w, r, a, parts[0], strings.Join(parts[2:], "/"))
		}
		if len(parts) >= 2 && parts[1] == "processes" {
			return s.processRoute(w, r, a, parts)
		}
		if len(parts) == 2 && parts[1] == "credentials" && r.Method == http.MethodPost {
			return s.rotateWorkload(w, r, a, parts[0])
		}
	}
	if id, action, ok := sandboxSharingPath(path); ok {
		return s.sharing(w, r, a, id, action)
	}
	if id, ok := connectionRenewalPath(path); ok {
		if r.Method != http.MethodPost {
			return fail(405, "method", "unsupported method")
		}
		return s.renewConnection(w, r, a, id)
	}
	switch {
	case path == "/v1/members" && r.Method == "GET":
		members, err := s.tenant.ListMembers(s.store.db, a)
		if err != nil {
			return err
		}
		write(w, 200, members)
		return nil
	case path == "/v1/identity" && r.Method == "GET":
		out := map[string]any{"subject": a.subject, "role": a.role, "project": a.project}
		if err := s.tenant.EnrichIdentity(s.store.db, a, out); err != nil {
			return err
		}
		write(w, 200, out)
		return nil
	case path == "/v1/catalog" && r.Method == "GET":
		return s.catalog(w, r, a)
	case path == "/v1/enrollments" && r.Method == "POST":
		return s.createEnrollment(w, r, a)
	case path == "/v1/enrollment-sessions" && r.Method == "POST":
		return s.createEnrollmentSession(w, r, a)
	case strings.HasPrefix(path, "/v1/nodes/") && r.Method == "POST":
		return s.nodeAdminAction(w, r, a)
	case strings.HasPrefix(path, "/v1/nodes/") && r.Method == "GET":
		id := strings.TrimPrefix(path, "/v1/nodes/")
		n, err := get[protocol.Node](s.store.db, "node", id)
		if errors.Is(err, sql.ErrNoRows) || !protocol.ValidID(id) {
			return fail(404, "not_found", "node not found")
		}
		if err != nil {
			return databaseUnavailable()
		}
		allowed, err := s.allowsProject(a, n.Project)
		if err != nil {
			return err
		}
		if !allowed {
			return fail(404, "not_found", "node not found")
		}
		write(w, 200, s.nodeWithSummary(n))
		return nil
	case path == "/v1/nodes" && r.Method == "GET":
		objects, e := listKinds(s.store.db, s.inventoryKinds("node")...)
		if e != nil {
			return e
		}
		v, e := s.visibleNodes(a, objects)
		if e != nil {
			return e
		}
		write(w, 200, v)
		return nil
	case path == "/v1/sandboxes" && r.Method == "GET":
		objects, err := listKinds(s.store.db, "sandbox", "sandbox-shares", "revoked-member")
		if err != nil {
			return err
		}
		out, _, err := s.sandboxInventory(a, objects)
		if err != nil {
			return err
		}
		write(w, 200, out)
		return nil
	case path == "/v1/sandboxes" && r.Method == "POST":
		return s.createSandbox(w, r, a)
	case strings.HasPrefix(path, "/v1/sandboxes/") && strings.HasSuffix(path, "/actions") && r.Method == "POST":
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/sandboxes/"), "/actions")
		return s.action(w, r, a, id)
	case strings.HasPrefix(path, "/v1/operations/") && r.Method == "GET":
		op, e := get[protocol.Operation](s.store.db, "operation", strings.TrimPrefix(path, "/v1/operations/"))
		if errors.Is(e, sql.ErrNoRows) {
			return fail(404, "not_found", "operation not found")
		}
		if e != nil {
			return databaseUnavailable()
		}
		allowed, e := s.allowsProject(a, op.Project)
		if e != nil {
			return e
		}
		if !allowed {
			return fail(404, "not_found", "operation not found")
		}
		visible, e := s.operationVisible(s.store.db, a, op)
		if e != nil {
			return e
		}
		if !visible {
			return fail(404, "not_found", "operation not found")
		}
		write(w, 200, op)
		return nil
	case path == "/v1/operations" && r.Method == "GET":
		objects, err := listKinds(s.store.db, "operation", "sandbox", "sandbox-shares", "revoked-member")
		if err != nil {
			return err
		}
		operations, err := decodeKind[protocol.Operation](objects, "operation")
		if err != nil {
			return err
		}
		_, visible, err := s.sandboxInventory(a, objects)
		if err != nil {
			return err
		}
		out := []protocol.Operation{}
		for _, op := range operations {
			if a.projects[op.Project] && operationInInventory(a, op, visible) {
				out = append(out, op)
			}
		}
		write(w, 200, out)
		return nil
	case path == "/v1/services":
		return s.services(w, r, a)
	case path == "/v1/links":
		return s.links(w, r, a)
	case path == "/v1/storage-plugins" && r.Method == http.MethodGet:
		write(w, 200, protocol.StoragePlugins(s.storageKEK() != nil))
		return nil
	case strings.HasPrefix(path, "/v1/storage-secrets/"):
		return s.storageSecretItem(w, r, a, strings.TrimPrefix(path, "/v1/storage-secrets/"))
	case path == "/v1/storage-profiles":
		return s.storageProfiles(w, r, a)
	case path == "/v1/storage-secrets":
		return s.storageSecrets(w, r, a)
	case strings.HasPrefix(path, "/v1/storage-profiles/"):
		id, ok := storageProfileID(path)
		if !ok {
			return fail(404, "not_found", "endpoint not found")
		}
		return s.storageProfileItem(w, r, a, id)
	case path == "/v1/connections" && r.Method == "POST":
		return s.connection(w, r, a)
	case path == "/v1/revocations" && r.Method == "POST":
		return s.revoke(w, r, a)
	default:
		return fail(404, "not_found", "endpoint not found")
	}
}
func canRead(a actor, owner string) bool {
	return a.node == nil && (a.role == "owner" || a.subject == owner)
}
func canWrite(a actor, owner string) bool { return canRead(a, owner) && a.role != "viewer" }
func requireOwner(a actor) error {
	if a.node != nil || a.role != "owner" {
		return fail(403, "forbidden", "project owner required")
	}
	return nil
}
func read(r *http.Request, v any) error {
	return readJSON(r, v, false)
}

func readJSON(r *http.Request, v any, optional bool) error {
	if optional && r.Body == nil {
		return nil
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		if optional && e == io.EOF {
			return nil
		}
		return fail(400, "invalid_request", "invalid JSON request")
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return fail(400, "invalid_request", "one JSON object required")
	}
	return nil
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, e error) {
	var report *protocol.RollbackReport
	if errors.As(e, &report) {
		write(w, 409, report)
		return
	}
	var a *apiError
	if errors.As(e, &a) {
		if a.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(a.retryAfter))
		}
		write(w, a.status, protocol.APIError{Code: a.code, Message: a.msg})
		return
	}
	write(w, 500, protocol.APIError{Code: "internal", Message: "control state operation failed"})
}
func hash(v string) string { b := sha256.Sum256([]byte(v)); return hex.EncodeToString(b[:]) }
func (s *Server) publicKey() string {
	return base64.StdEncoding.EncodeToString(s.grantKey.Public().(ed25519.PublicKey))
}
func (s *Server) audit(q querier, actor, action, target string) error {
	_, e := q.Exec("INSERT INTO audit(seq,time,actor,action,target) SELECT COALESCE(MAX(seq),0)+1,$1,$2,$3,$4 FROM audit", s.now().UTC().Format(time.RFC3339Nano), actor, action, target)
	return e
}
func policyRevision(q querier) (int64, error) {
	var n int64
	e := q.QueryRow("SELECT value FROM settings WHERE key='policy_revision'").Scan(&n)
	return n, e
}
func bumpPolicy(q querier) error {
	_, e := q.Exec("UPDATE settings SET value=CAST(CAST(value AS BIGINT)+1 AS TEXT) WHERE key='policy_revision'")
	return e
}
func (s *Server) tx(f func(*storeTx) error) error {
	tx, e := s.store.db.Begin()
	if e != nil {
		return e
	}
	defer func() {
		s.revocations.ClearTx(tx)
		_ = tx.Rollback()
	}()
	if e = f(tx); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	s.revocations.CommitTx(tx)
	return nil
}
