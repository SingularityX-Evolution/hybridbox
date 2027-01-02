package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/types/key"
)

type pairing struct {
	session protocol.EnrollmentSession
	claim   protocol.EnrollmentClaimRequest
	proof   protocol.EnrollmentChallenge
	key     ed25519.PrivateKey
}

func newPairing(t *testing.T, f *fixture) pairing {
	t.Helper()
	code, body := f.request(f.client, f.alice, "POST", "/v1/enrollment-sessions", "", protocol.EnrollmentSessionRequest{})
	session := decode[protocol.EnrollmentSession](t, code, body, 201)
	csr, private := makeCSR(t)
	claim := protocol.EnrollmentClaimRequest{AttemptID: protocol.NewID("attempt"), Name: "second-mac", OS: "darwin", Arch: "arm64", Hostname: "Second Mac", CSR: csr}
	code, body = f.request(f.client, "", "POST", "/v1/enrollment-sessions/"+session.ID+"/claims", "", claim)
	proof := decode[protocol.EnrollmentChallenge](t, code, body, 200)
	return pairing{session, claim, proof, private}
}

func (p pairing) exchangeRequest() protocol.EnrollmentExchangeRequest {
	return protocol.EnrollmentExchangeRequest{AttemptID: p.claim.AttemptID, Challenge: p.proof.Challenge, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(p.key, protocol.EnrollmentProof(p.session.ID, p.claim.AttemptID, p.proof.Challenge)))}
}

func (p pairing) approve(t *testing.T, f *fixture) {
	t.Helper()
	code, body := f.request(f.client, f.alice, "POST", "/v1/enrollment-sessions/"+p.session.ID+"/approve", "", protocol.EnrollmentApproveRequest{AttemptID: p.claim.AttemptID, Fingerprint: p.proof.Fingerprint, Limits: protocol.DefaultNodeLimits()})
	decode[protocol.EnrollmentSession](t, code, body, 200)
}

func (p pairing) exchange(t *testing.T, f *fixture) protocol.EnrollmentResponse {
	t.Helper()
	code, body := f.request(f.client, "", "POST", "/v1/enrollment-sessions/"+p.session.ID+"/exchange", "", p.exchangeRequest())
	response := decode[protocol.EnrollmentExchangeResponse](t, code, body, 200)
	if response.Enrollment == nil || response.State != "enrolled" {
		t.Fatalf("no enrollment result: %+v", response)
	}
	return *response.Enrollment
}

func pairClient(t *testing.T, p pairing, en protocol.EnrollmentResponse) *http.Client {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(p.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(en.Certificate), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(en.CA))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestOnboardingApprovalProofAndRecovery(t *testing.T) {
	f := newFixture(t, "operator")
	for _, token := range []string{"", f.bob} {
		status, _ := f.request(f.client, token, "POST", "/v1/enrollment-sessions", "", protocol.EnrollmentSessionRequest{})
		if status != 401 && status != 403 {
			t.Fatalf("unprivileged creation: %d", status)
		}
	}
	status, _ := f.request(f.client, f.alice, "POST", "/v1/enrollment-sessions", "", protocol.EnrollmentSessionRequest{Project: "other-project"})
	if status != 403 {
		t.Fatal("cross-project session permitted")
	}
	p := newPairing(t, f)
	base := "/v1/enrollment-sessions/" + p.session.ID
	status, body := f.request(f.client, "", "POST", base+"/exchange", "", p.exchangeRequest())
	waiting := decode[protocol.EnrollmentExchangeResponse](t, status, body, 202)
	if waiting.Enrollment != nil {
		t.Fatal("unapproved claim got certificate")
	}
	bad := p.exchangeRequest()
	bad.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	status, _ = f.request(f.client, "", "POST", base+"/exchange", "", bad)
	if status != 403 {
		t.Fatal("wrong private key proof accepted")
	}
	bad = p.exchangeRequest()
	bad.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(p.key, protocol.EnrollmentProof("pair-other", p.claim.AttemptID, p.proof.Challenge)))
	status, _ = f.request(f.client, "", "POST", base+"/exchange", "", bad)
	if status != 403 {
		t.Fatal("proof replayed across pairing sessions")
	}
	status, _ = f.request(f.client, f.alice, "POST", base+"/approve", "", protocol.EnrollmentApproveRequest{AttemptID: p.claim.AttemptID, Fingerprint: strings.Repeat("0", 64), Limits: protocol.DefaultNodeLimits()})
	if status != 400 {
		t.Fatal("unconfirmed fingerprint accepted")
	}
	status, _ = f.request(f.client, f.bob, "POST", base+"/approve", "", protocol.EnrollmentApproveRequest{AttemptID: p.claim.AttemptID, Fingerprint: p.proof.Fingerprint, Limits: protocol.DefaultNodeLimits()})
	if status != 403 {
		t.Fatal("operator approved a host")
	}
	status, body = f.request(f.client, "", "POST", base+"/claims", "", p.claim)
	again := decode[protocol.EnrollmentChallenge](t, status, body, 200)
	if again.Challenge != p.proof.Challenge {
		t.Fatal("same attempt lost its recovery challenge")
	}
	other := p.claim
	other.CSR, _ = makeCSR(t)
	status, _ = f.request(f.client, "", "POST", base+"/claims", "", other)
	if status != 409 {
		t.Fatal("attempt was rebound to a different public key")
	}
	p.approve(t, f)
	en := p.exchange(t, f)
	if en.Node.OwnerKind != "project" || en.Node.Owner != f.cfg.Project || en.Node.EnrolledBy != "alice" {
		t.Fatalf("shared ownership not applied: %+v", en.Node)
	}
	recovered := p.exchange(t, f)
	if recovered.Node.ID != en.Node.ID || recovered.Certificate != en.Certificate {
		t.Fatal("lost enrollment response generated a different identity")
	}
	status, body = f.request(f.client, f.alice, "GET", base, "", nil)
	view := decode[protocol.EnrollmentSession](t, status, body, 200)
	if view.Node == nil || view.Node.ID != en.Node.ID || bytes.Contains(body, []byte("CERTIFICATE REQUEST")) || bytes.Contains(body, []byte(p.proof.Challenge)) {
		t.Fatal("session status is incomplete or leaks proof material")
	}
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	recovered = p.exchange(t, f)
	if recovered.Node.ID != en.Node.ID || recovered.Certificate != en.Certificate {
		t.Fatal("restart changed enrollment identity")
	}
	nodes, err := list[protocol.Node](f.s.store.db, "node")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("duplicate nodes after restart: %d %v", len(nodes), err)
	}
}

func TestOnboardingUnknownCommitRecoversSingleIdentity(t *testing.T) {
	f := newFixture(t, "operator")
	p := newPairing(t, f)
	p.approve(t, f)
	faults := &policyFaults{unknownCommit: true}
	installPolicyFaults(t, f, faults)
	status, _ := f.request(f.client, "", "POST", "/v1/enrollment-sessions/"+p.session.ID+"/exchange", "", p.exchangeRequest())
	if status < 500 || faults.commits.Load() != 1 {
		t.Fatalf("expected one ambiguous commit: status=%d commits=%d", status, faults.commits.Load())
	}
	en := p.exchange(t, f)
	if en.Node.ID == "" || faults.commits.Load() != 1 {
		t.Fatal("result recovery replayed creation")
	}
	nodes, err := list[protocol.Node](f.s.store.db, "node")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("unexpected node count: %d %v", len(nodes), err)
	}
}

func TestOnboardingCandidatesCancelExpiryAndRevocation(t *testing.T) {
	for _, scenario := range []string{"cancel", "expired", "revoke", "unapproved-candidate"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, "operator")
			p := newPairing(t, f)
			base := "/v1/enrollment-sessions/" + p.session.ID
			switch scenario {
			case "cancel":
				status, body := f.request(f.client, f.alice, "POST", base+"/cancel", "", struct{}{})
				decode[protocol.EnrollmentSession](t, status, body, 200)
			case "expired":
				f.s.now = func() time.Time { return p.session.ExpiresAt.Add(time.Second) }
			case "revoke":
				p.approve(t, f)
				en := p.exchange(t, f)
				status, _ := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "node", "id": en.Node.ID})
				if status != 200 {
					t.Fatal(status)
				}
			case "unapproved-candidate":
				other := p.claim
				other.AttemptID = protocol.NewID("attempt")
				other.CSR, _ = makeCSR(t)
				status, body := f.request(f.client, "", "POST", base+"/claims", "", other)
				candidate := decode[protocol.EnrollmentChallenge](t, status, body, 200)
				status, body = f.request(f.client, f.alice, "POST", base+"/approve", "", protocol.EnrollmentApproveRequest{AttemptID: other.AttemptID, Fingerprint: candidate.Fingerprint, Limits: protocol.DefaultNodeLimits()})
				decode[protocol.EnrollmentSession](t, status, body, 200)
			}
			status, _ := f.request(f.client, "", "POST", base+"/exchange", "", p.exchangeRequest())
			if status != 403 && status != 410 {
				t.Fatalf("unavailable pairing still exchanged: %d", status)
			}
		})
	}
}

func TestOnboardingProjectNodeSurvivesEnrollerRemovalAndRenewal(t *testing.T) {
	f := newFixture(t, "owner")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	c := pairClient(t, p, en)
	legacy, legacyClient, _ := f.enroll(f.enrollment(60))
	status, body := f.request(c, "", "POST", "/v1/nodes/self/certificate/renew", "", protocol.DeviceRenewRequest{CSR: p.claim.CSR})
	renewal := decode[protocol.DeviceRenewResponse](t, status, body, 200)
	if renewal.Certificate == "" || !renewal.ExpiresAt.After(time.Now()) {
		t.Fatal("no renewed certificate")
	}
	wrong, _ := makeCSR(t)
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/certificate/renew", "", protocol.DeviceRenewRequest{CSR: wrong})
	if status != 403 {
		t.Fatal("renewal changed public key")
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "alice"})
	if status != 200 {
		t.Fatal(status)
	}
	status, body = f.request(c, "", "GET", "/v1/nodes/self", "", nil)
	n := decode[protocol.Node](t, status, body, 200)
	if n.ID != en.Node.ID || n.Revoked {
		t.Fatal("project node was revoked with its enroller")
	}
	status, _ = f.request(legacyClient, "", "GET", "/v1/nodes/self", "", nil)
	if status != 403 {
		t.Fatalf("legacy node %s changed revocation semantics", legacy.ID)
	}
	status, _ = f.request(c, "", "POST", "/v1/enrollment-sessions", "", protocol.EnrollmentSessionRequest{})
	if status != 403 {
		t.Fatal("device acquired administrator pairing rights")
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "node", "id": n.ID})
	if status != 200 {
		t.Fatal(status)
	}
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/certificate/renew", "", protocol.DeviceRenewRequest{CSR: p.claim.CSR})
	if status != 403 {
		t.Fatal("revoked node renewed")
	}
}

func TestOnboardingLeaseFencingProbeAndAdmission(t *testing.T) {
	f := newFixture(t, "owner")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	c := pairClient(t, p, en)
	instance := protocol.NewID("agent")
	status, body := f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
	l := decode[protocol.NodeLease](t, status, body, 200)
	status, body = f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
	again := decode[protocol.NodeLease](t, status, body, 200)
	if l.Epoch != again.Epoch {
		t.Fatal("same active holder advanced epoch")
	}
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: protocol.NewID("agent")})
	if status != 409 {
		t.Fatal("second process stole lease")
	}
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: instance, LeaseEpoch: l.Epoch + 1})
	if status != 409 {
		t.Fatal("old process changed state")
	}
	status, _ = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	if status != 409 {
		t.Fatal("commands did not require lease proof")
	}
	status, body = f.request(c, "", "GET", fmt.Sprintf("/v1/nodes/self/commands?instance_id=%s&lease_epoch=%d", instance, l.Epoch), "", nil)
	desired := decode[protocol.Desired](t, status, body, 200)
	if desired.LeaseEpoch != l.Epoch {
		t.Fatal("desired state omitted epoch")
	}
	// Storage-level fixture: control authorization only, not real networking.
	n := en.Node
	n.LastSeen = time.Now()
	n.Address, n.PeerKey = "private-transport-fixture", key.NewNode().Public().String()
	topology := &protocol.NodeCapabilities{TotalVCPU: 4, AllocatableVCPU: 4, TotalMemoryMiB: 4096, AllocatableMemoryMiB: 4096, NUMANodes: 1}
	n.Capabilities = []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true,
		Topology: topology, ResourceSizing: true, ResourceLimits: n.Limits}}
	n.Status = &protocol.NodeStatus{Platform: "darwin", Arch: "arm64", Phase: "ready", Limits: *n.Limits,
		Capacity:     protocol.NodeCapacity{TotalVCPU: 4, TotalMemoryMiB: 4096},
		Environments: []protocol.Environment{spec(n.ID, "vm").Environment}, CheckedAt: time.Now()}
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "before-probe", spec(n.ID, "vm"))
	if status != 409 {
		t.Fatal("new host accepted VM before connection verification")
	}
	nonce := protocol.NewID("probe")
	status, body = f.request(f.client, f.alice, "POST", "/v1/nodes/"+n.ID+"/probe-grants", "", protocol.NodeProbeRequest{Nonce: nonce, SourcePeerKey: key.NewNode().Public().String()})
	connection := decode[protocol.Connection](t, status, body, 201)
	g, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), connection.Grant, time.Now())
	if err != nil || g.TargetLeaseEpoch != l.Epoch || g.TargetSandboxID != "" || g.ProbeNonce != nonce {
		t.Fatalf("invalid probe scope: %+v %v", g, err)
	}
	for _, tc := range []struct{ token, nonce string }{{f.bob, nonce}, {f.alice, "probe-wrong"}} {
		status, _ = f.request(f.client, tc.token, "POST", "/v1/nodes/"+n.ID+"/probe-results", "", protocol.NodeProbeResultRequest{GrantID: g.ID, Nonce: tc.nonce})
		if status != 403 {
			t.Fatal("probe result crossed actor or challenge")
		}
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/nodes/"+n.ID+"/probe-results", "", protocol.NodeProbeResultRequest{GrantID: g.ID, Nonce: nonce})
	verified := decode[protocol.Node](t, status, body, 200)
	if verified.AccessLeaseEpoch != l.Epoch || verified.AccessVerifiedAt.IsZero() {
		t.Fatal("probe result did not bind current lease")
	}
	custom := spec(n.ID, "vm")
	custom.Resources.VCPU, custom.Resources.MemoryMiB = 1, 1536
	status, body = f.request(f.client, f.bob, "POST", "/v1/sandboxes", "after-probe", custom)
	op := decode[protocol.Operation](t, status, body, 202)
	if op.NodeID != n.ID {
		t.Fatal("wrong VM target")
	}
	// A stopped instance must pass the same access gate on start; having an
	// existing disk must not bypass node admission.
	sandbox, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Desired, sandbox.Observed, sandbox.Readiness = "stopped", "stopped", "notready"
	op.State = "succeeded"
	verified.AccessVerifiedAt, verified.AccessLeaseEpoch = time.Time{}, 0
	if err := f.s.tx(func(tx *storeTx) error {
		if err := put(tx, "sandbox", sandbox.ID, sandbox); err != nil {
			return err
		}
		if err := put(tx, "operation", op.ID, op); err != nil {
			return err
		}
		return put(tx, "node", n.ID, verified)
	}); err != nil {
		t.Fatal(err)
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+sandbox.ID+"/actions", "start-unverified", protocol.ActionRequest{Action: "start", ExpectedRevision: sandbox.Revision})
	if status != 409 {
		t.Fatal("start bypassed node access admission")
	}
	future := l.ExpiresAt.Add(time.Second)
	f.s.now = func() time.Time { return future }
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: instance, LeaseEpoch: l.Epoch})
	if status != 409 {
		t.Fatal("expired lease wrote report")
	}
	status, body = f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
	restarted := decode[protocol.NodeLease](t, status, body, 200)
	if restarted.Epoch != l.Epoch+1 {
		t.Fatal("reacquisition did not fence old process epoch")
	}
	status, body = f.request(c, "", "GET", "/v1/nodes/self", "", nil)
	view := decode[protocol.Node](t, status, body, 200)
	if !view.AccessVerifiedAt.IsZero() || view.AccessLeaseEpoch != 0 {
		t.Fatal("new epoch retained old connection verification")
	}
}

func TestOnboardingStatusReportRenewsLeaseWithoutInventingReadiness(t *testing.T) {
	f := newFixture(t, "operator")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	c := pairClient(t, p, en)
	instance := protocol.NewID("agent")
	status, body := f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
	lease := decode[protocol.NodeLease](t, status, body, 200)
	now := time.Now().Add(2 * time.Second)
	f.s.now = func() time.Time { return now }
	report := protocol.Report{InstanceID: instance, LeaseEpoch: lease.Epoch, Status: &protocol.NodeStatus{Platform: "darwin", Arch: "arm64", Phase: "blocked", Reason: "InsufficientDisk", Limits: protocol.DefaultNodeLimits(), Capacity: protocol.NodeCapacity{DiskFreeBytes: 1}}}
	status, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", report)
	decode[protocol.ReportReceipt](t, status, body, 200)
	node, err := get[protocol.Node](f.s.store.db, "node", en.Node.ID)
	if err != nil || node.Status == nil || node.Status.Phase != "blocked" || !node.Status.CheckedAt.Equal(now) {
		t.Fatalf("report lost truthful readiness: %+v %v", node.Status, err)
	}
	renewed, err := f.s.currentNodeLease(en.Node.ID)
	if err != nil || !renewed.ExpiresAt.After(lease.ExpiresAt) || renewed.Epoch != lease.Epoch {
		t.Fatal("valid report did not renew the same lease")
	}
	report.Status.Limits.MaxVCPU++
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/reports", "", report)
	if status != 400 {
		t.Fatal("agent expanded limits without approval")
	}
}

func TestOnboardingSetupCannotMakeReadyAndCatalogRedactsPaths(t *testing.T) {
	f := newFixture(t, "viewer")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	c := pairClient(t, p, en)
	status, body := f.request(c, "", "POST", "/v1/nodes/self/setup", "", protocol.NodeSetupStatus{Stage: "runtime_check", State: "complete", Message: "installation checked"})
	n := decode[protocol.Node](t, status, body, 200)
	if n.Status != nil || n.Setup == nil || n.Setup.State != "complete" {
		t.Fatal("installer completion fabricated runtime readiness")
	}
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/setup", "", protocol.NodeSetupStatus{Stage: "runtime_check", State: "ready"})
	if status != 400 {
		t.Fatal("installer may mark node ready")
	}
	n.Address, n.PeerKey = "transport-secret", key.NewNode().Public().String()
	n.Status = &protocol.NodeStatus{Environments: []protocol.Environment{{ID: "private-env", Image: "/private/internal/disk.img", Kernel: "https://example.test/kernel?token=secret", HelperPath: "/private/internal/helper"}}}
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/nodes", "/v1/nodes/" + n.ID, "/v1/catalog", "/v1/enrollment-sessions/" + p.session.ID} {
		status, body = f.request(f.client, f.alice, "GET", path, "", nil)
		if status != 200 || bytes.Contains(body, []byte("/private/internal")) || bytes.Contains(body, []byte("transport-secret")) || bytes.Contains(body, []byte("token=secret")) {
			t.Fatalf("metadata leak on %s: %d", path, status)
		}
	}
	stored, err := get[protocol.Node](f.s.store.db, "node", n.ID)
	if err != nil || stored.Status.Environments[0].Image == "" {
		t.Fatal("redaction modified persisted recipe")
	}
}

func TestClosedEnrollmentLimit(t *testing.T) {
	f := newFixture(t, "operator")
	for range 32 {
		tenantCall(t, f, f.alice, "", "POST", "/v1/enrollment-sessions", protocol.EnrollmentSessionRequest{}, 201)
	}
	tenantCall(t, f, f.alice, "", "POST", "/v1/enrollment-sessions", protocol.EnrollmentSessionRequest{}, 429)
}

func TestEnrollmentLimitIsPerProject(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	sign := tenantIssuer(t, f)
	alice, bob := sign("personal-a", "", false), sign("personal-b", "", false)
	project := func(token string) string {
		return tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, token, "", "GET", "/v1/identity", nil, 200)).Project
	}
	a, b := project(alice), project(bob)
	const path = "/v1/enrollment-sessions"
	var session protocol.EnrollmentSession
	for range 8 {
		session = tenantJSON[protocol.EnrollmentSession](t, tenantCall(t, f, alice, a, "POST", path, protocol.EnrollmentSessionRequest{}, 201))
	}
	tenantCall(t, f, alice, a, "POST", path, protocol.EnrollmentSessionRequest{}, 429)
	tenantCall(t, f, bob, b, "POST", path, protocol.EnrollmentSessionRequest{}, 201)
	tenantCall(t, f, alice, a, "POST", path+"/"+session.ID+"/cancel", struct{}{}, 200)
	tenantCall(t, f, alice, a, "POST", path, protocol.EnrollmentSessionRequest{}, 201)
}

// Exercise two Linux claim types on the test host. Transport and mTLS are
// real loopback connections. No KVM runtime or VM is needed for this probe.
func TestLinuxPersonalEnrollmentAndProbe(t *testing.T) {
	isolateEgressRelay()
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
			sign := tenantIssuer(t, f)
			f.alice = sign("personal-a", "", false)
			f.bob = sign("personal-b", "", false)
			identity := func(token string) protocol.IdentityInfo {
				return tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, token, "", "GET", "/v1/identity", nil, 200))
			}
			alice, bob := identity(f.alice), identity(f.bob)
			if alice.Project == bob.Project || alice.Project == "" || bob.Project == "" {
				t.Fatal("registration failed")
			}
			path := "/v1/enrollment-sessions"
			session := tenantJSON[protocol.EnrollmentSession](t, tenantCall(t, f, f.alice, alice.Project, "POST", path, protocol.EnrollmentSessionRequest{Project: alice.Project}, 201))
			path += "/" + session.ID
			tenantCall(t, f, f.bob, bob.Project, "GET", path, nil, 404)
			tenantCall(t, f, f.bob, alice.Project, "GET", path, nil, 403)
			tenantCall(t, f, f.bob, bob.Project, "POST", path+"/cancel", map[string]string{}, 404)
			csr, private := makeCSR(t)
			claim := protocol.EnrollmentClaimRequest{AttemptID: protocol.NewID("attempt"), Name: "linux-node", OS: "linux", Arch: arch, Hostname: "test", CSR: csr}
			bad := claim
			bad.Arch = "386"
			tenantCall(t, f, "", "", "POST", path+"/claims", bad, 400)
			proof := tenantJSON[protocol.EnrollmentChallenge](t, tenantCall(t, f, "", "", "POST", path+"/claims", claim, 200))
			p := pairing{session, claim, proof, private}
			approval := protocol.EnrollmentApproveRequest{AttemptID: claim.AttemptID, Fingerprint: proof.Fingerprint, Limits: protocol.DefaultNodeLimits()}
			tenantCall(t, f, f.bob, bob.Project, "POST", path+"/approve", approval, 404)
			p.approve(t, f)
			en := p.exchange(t, f)
			if en.Node.Project != alice.Project {
				t.Fatal("enrolled outside creator project")
			}
			device := pairClient(t, p, en)
			instance := protocol.NewID("agent")
			code, body := f.request(device, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
			lease := decode[protocol.NodeLease](t, code, body, 200)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()
			peer, err := transport.NewServer(ctx, transport.Config{NodeID: en.Node.ID, KeyPath: filepath.Join(t.TempDir(), "peer"), Region: relay.Region, GrantPublicKey: f.s.grantKey.Public().(ed25519.PublicKey),
				Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
					return protocol.Sandbox{}, protocol.Service{}, errors.New("no sandbox")
				},
				Authorize: func(_ context.Context, g protocol.Grant) error {
					if g.Project != alice.Project || g.Actor != alice.Subject || g.TargetLeaseEpoch != lease.Epoch || g.Action != "node-probe" {
						return errors.New("wrong scope")
					}
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			go func() { _ = peer.Run(ctx) }()
			code, body = f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: instance, LeaseEpoch: lease.Epoch, Address: peer.Address(), PeerKey: peer.PeerKey(), Status: &protocol.NodeStatus{Platform: "linux", Arch: arch, Phase: "initializing", Limits: *en.Node.Limits}})
			if code != 200 {
				t.Fatalf("report %d: %s", code, body)
			}
			client := transport.NewClient("")
			defer client.Close()
			base := "/v1/nodes/" + en.Node.ID
			req := protocol.NodeProbeRequest{Nonce: protocol.NewID("probe"), SourcePeerKey: client.PeerKey()}
			tenantCall(t, f, f.bob, bob.Project, "POST", base+"/probe-grants", req, 404)
			conn := tenantJSON[protocol.Connection](t, tenantCall(t, f, f.alice, alice.Project, "POST", base+"/probe-grants", req, 201))
			grant, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), conn.Grant, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			client.SetAddress(conn.Address)
			result, err := client.Probe(ctx, conn.Grant)
			if err != nil || result.Nonce != req.Nonce || result.Version != protocol.Version {
				t.Fatalf("probe failed %v %v", result, err)
			}
			verified := tenantJSON[protocol.Node](t, tenantCall(t, f, f.alice, alice.Project, "POST", base+"/probe-results", protocol.NodeProbeResultRequest{GrantID: grant.ID, Nonce: result.Nonce}, 200))
			if verified.AccessLeaseEpoch != lease.Epoch || verified.AccessVerifiedAt.IsZero() {
				t.Fatal("probe not recorded")
			}
		})
	}
}

func TestExternalNodeEnvironmentRoundTrip(t *testing.T) {
	var node protocol.Node
	if err := json.Unmarshal([]byte(`{"id":"external","status":{"platform":"linux","arch":"amd64","environments":[{"id":"ubuntu-2404-amd64","arch":"amd64","image":"https://example.test/base"}]}}`), &node); err != nil {
		t.Fatal(err)
	}
	if got := publicNode(node).Status.Environments; len(got) != 1 || got[0].ID != "ubuntu-2404-amd64" {
		t.Fatalf("external recipe dropped: %v", got)
	}
}

func TestLinuxKernelProjectionRequiresExactApprovedRecipe(t *testing.T) {
	local := protocol.Environment{ID: "linux", Arch: "amd64", Image: "https://example.test/downloads/rootfs-linux-amd64.ext4", Kernel: "/var/lib/hybridbox/images/vmlinux", KernelSHA256: strings.Repeat("a", 64)}
	node := protocol.Node{OwnerKind: "project", Status: &protocol.NodeStatus{Platform: "linux", Environments: []protocol.Environment{local}}}
	public := publicNode(node).Status.Environments[0]
	if public.Kernel != "https://example.test/downloads/vmlinux-linux-amd64" || node.Status.Environments[0] != local {
		t.Fatal(public)
	}
	sb := protocol.Sandbox{Runtime: "linux-firecracker", Environment: public}
	out := protocol.Desired{Sandboxes: []protocol.Sandbox{sb, sb}, Commands: []protocol.Command{{Sandbox: sb}}}
	out.Sandboxes[1].Environment.KernelSHA256 = strings.Repeat("b", 64)
	bindAgentKernels(node, &out)
	if out.Sandboxes[0].Environment != local || out.Commands[0].Sandbox.Environment != local || out.Sandboxes[1].Environment.Kernel != public.Kernel {
		t.Fatal("kernel mapping not bound to full approval")
	}
}
