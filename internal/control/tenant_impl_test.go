package control

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

func restartTenant(t *testing.T, f *fixture) {
	t.Helper()
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	d, ok := f.s.tenant.(*tenantDirectory)
	if !ok || d.startErr != nil {
		t.Fatalf("tenant bootstrap failed: %+v", d)
	}
}

func tenantFixture(t *testing.T, mode protocol.RegistrationMode, q protocol.QuotaSpec) *fixture {
	t.Helper()
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = mode
	f.cfg.DefaultQuota = q
	if mode == protocol.RegistrationOIDCDomain {
		f.cfg.RegistrationDomains = []string{"Example.ORG"}
	}
	restartTenant(t, f)
	return f
}

func tenantCall(t *testing.T, f *fixture, token, project, method, path string, body any, want int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, &buf)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if project != "" {
		r.Header.Set("X-HBX-Project", project)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Idempotency-Key", protocol.NewID("idem"))
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s in %q: status %d want %d: %s", method, path, project, w.Code, want, w.Body.String())
	}
	return w.Body.Bytes()
}

func tenantJSON[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Exercise the normal bearer verification path with a test issuer key and
// signed email claims, including the explicit verification claim.
func tenantIssuer(t *testing.T, f *fixture) func(string, string, bool) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: priv}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.s.verifier = oidc.NewVerifier(f.cfg.Issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{pub}}, &oidc.Config{ClientID: f.cfg.ClientID, SupportedSigningAlgs: []string{"EdDSA"}})
	return func(sub, email string, verified bool) string {
		data, err := json.Marshal(map[string]any{"sub": sub, "iss": f.cfg.Issuer, "aud": f.cfg.ClientID, "exp": time.Now().Add(time.Hour).Unix(), "email": email, "email_verified": verified})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(data)
		if err != nil {
			t.Fatal(err)
		}
		token, err := sig.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
}

func tenantCount(t *testing.T, f *fixture, query string, want int, args ...any) {
	t.Helper()
	var n int
	if err := f.s.store.db.QueryRow(query, args...).Scan(&n); err != nil || n != want {
		t.Fatalf("%s got %d want %d, %v", query, n, want, err)
	}
}

func TestTenantRegistrationModes(t *testing.T) {
	for _, mode := range []protocol.RegistrationMode{protocol.RegistrationClosed, protocol.RegistrationOIDCDomain, protocol.RegistrationOpen} {
		t.Run(string(mode), func(t *testing.T) {
			defaults := protocol.QuotaSpec{MaxActiveVCPU: 4, MaxActiveMemoryMiB: 8192}
			f := tenantFixture(t, mode, defaults)
			_, device := f.readyNode()
			sign := tenantIssuer(t, f)
			alice := sign("alice", "", false)
			newUser := sign("new-user", "new@example.org", true)
			if mode == protocol.RegistrationOpen {
				newUser = sign("new-user", "", false)
			}
			tenantCall(t, f, alice, "", "GET", "/v1/identity", nil, 200)
			tenantCall(t, f, "", "", "POST", "/v1/register", nil, 401)
			tenantCall(t, f, "bad-token", "", "POST", "/v1/register", nil, 401)
			tenantCall(t, f, newUser, "poc", "GET", "/v1/identity", nil, 403)
			tenantCall(t, f, newUser, "", "GET", "/v1/nodes", nil, 403)
			status, _ := f.request(device, "", "POST", "/v1/register", "", nil)
			if status != 403 {
				t.Fatal(status)
			}
			if err := f.s.tenant.AuthorizeActor(f.s.store.db, httptest.NewRequest("GET", "/v1/identity", nil), &actor{subject: "new-user"}, ""); err == nil {
				t.Fatal("tokenless registration")
			}
			if role, err := f.s.tenant.MemberRole(f.s.store.db, "poc", "new-user"); role != "" || err != nil {
				t.Fatal(role, err)
			}
			if mode == protocol.RegistrationClosed {
				tenantCall(t, f, newUser, "", "GET", "/v1/identity", nil, 403)
				tenantCall(t, f, newUser, "", "POST", "/v1/register", nil, 403)
				tenantCall(t, f, alice, "", "POST", "/v1/register", nil, 403)
				tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1", 0)
				return
			}
			if mode == protocol.RegistrationOIDCDomain {
				for _, token := range []string{sign("new-user", "new@example.org", false), sign("new-user", "new@sub.example.org", true), sign("new-user", "new@example.org.evil", true), sign("new-user", "new@evil@example.org", true), sign("new-user", "", true)} {
					tenantCall(t, f, token, "", "POST", "/v1/register", nil, 403)
					tenantCall(t, f, token, "", "GET", "/v1/identity", nil, 403)
				}
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1", 0)
			verb, path := "GET", "/v1/identity"
			if mode == protocol.RegistrationOIDCDomain {
				verb, path = "POST", "/v1/register"
			}
			info := tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, newUser, "", verb, path, nil, 200))
			if info.Subject != "new-user" || info.Role != "owner" || info.Project == "poc" || info.OrgID == "" || len(info.Projects) != 1 || info.Projects[0].ProjectID != info.Project || info.Quota == nil || *info.Quota != defaults {
				t.Fatal(info)
			}
			tenantCall(t, f, newUser, "", "POST", "/v1/register", nil, 200)
			tenantCall(t, f, newUser, info.Project, "GET", "/v1/identity", nil, 200)
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1", 1)
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_limits WHERE max_active_vcpu=4", 2)
			tenantCall(t, f, newUser, info.Project, "DELETE", "/v1/orgs/"+info.OrgID, nil, 200)
			tenantCall(t, f, newUser, "", "GET", "/v1/identity", nil, 403)
			tenantCall(t, f, newUser, "", "POST", "/v1/register", nil, 403)
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1", 1)
		})
	}
}

func TestTenantMySQLStatements(t *testing.T) {
	for _, tc := range []struct {
		sql string
		n   int
	}{
		{insertOrgSQL, 6}, {insertProjectSQL, 6}, {membershipSQL, 3}, {storeMemberSQL, 6},
		{orgListSQL, 3}, {projectListSQL, 3}, {registrationBlockSQL, 2}, {personalLookupSQL, 1},
		{quotaLimitsSQL, 3}, {setQuotaSQL, 6}, {reserveSQL, 8}, {releaseSQL, 2},
		{sumReservationsSQL + "r.project_id=$1 AND r.owner_subject=$2", 2},
		{quotaUsageSQL + "r.org_id=$1", 1},
	} {
		got, args := mysqlStatement(tc.sql, make([]any, tc.n))
		if strings.ContainsAny(got, "$") || strings.Contains(got, "ON CONFLICT") || strings.Contains(got, "excluded.") ||
			strings.Count(got, "?") != len(args) || len(args) < tc.n || strings.Contains(tc.sql, "ON CONFLICT") != strings.Contains(got, "ON DUPLICATE KEY UPDATE") {
			t.Fatalf("unsupported MySQL translation %q -> %q", tc.sql, got)
		}
	}
}

func TestTenantProjectSelectionRejectsAmbiguousHeader(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	r := httptest.NewRequest(http.MethodGet, "/v1/identity", nil)
	r.Header.Set("Authorization", "Bearer "+f.alice)
	r.Header.Add("X-HBX-Project", "poc")
	r.Header.Add("X-HBX-Project", "other")
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}

func TestTenantRegistrationSurvivesHostileInvitation(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{MaxActiveVCPU: 4})
	team := addTenantProject(t, f, "hostile", true)
	sign := tenantIssuer(t, f)
	admin, attacker := sign("alice", "", false), sign("attacker", "", false)
	path := "/v1/projects/" + team.ID + "/members"
	tenantCall(t, f, admin, team.ID, "PUT", path, protocol.Member{Subject: "attacker", Role: "owner"}, 200)
	for _, state := range []string{"revoked", "viewer", "operator", "disabled"} {
		t.Run(state, func(t *testing.T) {
			sub := "victim-" + state
			victim := sign(sub, "", false)
			role := "viewer"
			if state == "operator" {
				role = "operator"
			}
			tenantCall(t, f, attacker, team.ID, "PUT", path, protocol.Member{Subject: sub, Role: role}, 200)
			switch state {
			case "revoked":
				tenantCall(t, f, attacker, team.ID, "DELETE", path+"/"+sub, nil, 200)
			case "disabled":
				tenantCall(t, f, attacker, team.ID, "DELETE", "/v1/projects/"+team.ID, nil, 200)
			default:
				before := tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, victim, "", "GET", "/v1/identity", nil, 200))
				if before.Project != team.ID || before.Role != role {
					t.Fatal(before)
				}
			}
			tenantCall(t, f, victim, team.ID, "POST", "/v1/register", nil, 403)
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1 AND created_by=$1", 0, sub)
			register := func() protocol.IdentityInfo {
				return tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, victim, "", "POST", "/v1/register", nil, 200))
			}
			info, again := register(), register()
			if info.Subject != sub || info.Role != "owner" || info.Project == team.ID || info.OrgID == team.OrgID || info.Project != again.Project || info.OrgID != again.OrgID {
				t.Fatal(info, again)
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1 AND created_by=$1", 1, sub)
			tenantCount(t, f, "SELECT COUNT(*) FROM projects WHERE org_id=$1", 1, info.OrgID)
		})
	}
}

func TestTenantRegistrationCannotReviveDisabledAccess(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	sign := tenantIssuer(t, f)
	admin := sign("alice", "", false)
	for _, cause := range []string{"org", "project", "personal-member", "root-member", "legacy"} {
		t.Run(cause, func(t *testing.T) {
			sub := "victim-" + cause
			token := sign(sub, "", false)
			initial := tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, token, "", "POST", "/v1/register", nil, 200))
			path := "/v1/projects/" + initial.Project + "/members"
			tenantCall(t, f, token, initial.Project, "PUT", path, protocol.Member{Subject: "alice", Role: "owner"}, 200)
			switch cause {
			case "org":
				tenantCall(t, f, admin, initial.Project, "DELETE", "/v1/orgs/"+initial.OrgID, nil, 200)
			case "project":
				tenantCall(t, f, admin, initial.Project, "DELETE", "/v1/projects/"+initial.Project, nil, 200)
			case "personal-member":
				tenantCall(t, f, admin, initial.Project, "DELETE", path+"/"+sub, nil, 200)
			case "root-member":
				tenantCall(t, f, admin, "poc", "PUT", "/v1/projects/poc/members", protocol.Member{Subject: sub, Role: "operator"}, 200)
				tenantCall(t, f, admin, "poc", "DELETE", "/v1/projects/poc/members/"+sub, nil, 200)
				// Exercise the directory tombstone without a legacy copy.
				if _, err := f.s.store.db.Exec("DELETE FROM objects WHERE kind='revoked-member' AND id=$1", sub); err != nil {
					t.Fatal(err)
				}
			case "legacy":
				if err := put(f.s.store.db, "revoked-member", sub, true); err != nil {
					t.Fatal(err)
				}
			}
			for _, project := range []string{"", initial.Project} {
				tenantCall(t, f, token, project, "POST", "/v1/register", nil, 403)
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1 AND created_by=$1", 1, sub)
		})
	}
}

// Run the original single-project workflows against the opt-in directory
// too. Keep the process flag local to this sequential test so static-only
// contract tests can still exercise their intended server configuration.
func TestTenantEnabledSingleProject(t *testing.T) {
	previous := directoryEnabled.Load()
	t.Cleanup(func() { directoryEnabled.Store(previous) })
	EnableTenantDirectory()
	t.Run("enrollment-and-roles", TestEnrollmentReplayExpiryAndRoles)
	t.Run("idempotency-and-restart", TestIdempotencyOwnershipAndRestartRecovery)
	t.Run("lifecycle", TestStaleObservationsAndGeneration)
	t.Run("grant-revocation", TestGrantRevocationAndSecretRedaction)
	t.Run("member-revocation", TestMemberRevocationSuspendsOwnedSandboxOnAdministratorNode)
	t.Run("workload-pki", TestWP1aWorkloadPKI)
}
