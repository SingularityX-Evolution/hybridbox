package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestAdmissionDefaultsAndValidation(t *testing.T) {
	for _, cfg := range []Config{
		{RegistrationRPS: -1}, {RegistrationBurst: -1}, {RegistrationSubjectRPS: math.NaN()},
		{RegistrationSubjectBurst: -1}, {SandboxCreateRPS: math.Inf(1)}, {SandboxCreateBurst: 1},
		{MaxOpenRegistrations: -1}, {MaxInflightSandboxCreates: -1}, {MaxInflightSandboxCreatesPerUser: -1},
	} {
		if err := cfg.configureM1(); err == nil {
			t.Fatalf("accepted invalid limits: %+v", cfg)
		}
	}
	s := &Server{}
	for range 100 {
		if s.admitRegistration("alice") != nil || s.admitCreate("alice") != nil {
			t.Fatal("zero limits must admit every request")
		}
	}
	if s.admission.subjects != nil || s.admission.byUser != nil || s.admission.inflight != 0 {
		t.Fatal("disabled limits retained state")
	}
}

func TestRegistrationSubjectBound(t *testing.T) {
	now := time.Unix(100, 0)
	s := &Server{cfg: Config{RegistrationSubjectRPS: 0.5}, now: func() time.Time { return now }}
	for i := range maxRegistrationSubjects {
		if err := s.admitRegistration(strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if s.admitRegistration("0") == nil {
		t.Fatal("hot subject bypassed its limit")
	}
	for i := range 100 {
		if err := s.admitRegistration(fmt.Sprintf("new-%d", i)); err != nil {
			t.Fatal("full map blocked a new subject", err)
		}
	}
	if len(s.admission.subjects) != maxRegistrationSubjects || s.admission.recent.Len() != maxRegistrationSubjects ||
		s.admission.subjects["1"] != nil || s.admission.subjects["100"] != nil || s.admission.subjects["101"] == nil ||
		s.admitRegistration("0") == nil {
		t.Fatal("expected eviction of the 100 least recently used subjects")
	}
	now = now.Add(2 * time.Second)
	if err := s.admitRegistration("0"); err != nil {
		t.Fatal(err)
	}
}

func admissionRequest(ctx context.Context, token, method, path string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, method, path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func assertLimited(t *testing.T, w *httptest.ResponseRecorder, code, retry string) {
	t.Helper()
	if w.Code != 429 || w.Header().Get("Retry-After") != retry || tenantJSON[protocol.APIError](t, w.Body.Bytes()).Code != code {
		t.Fatalf("wanted 429 %s retry %s, got %d %v %s", code, retry, w.Code, w.Header(), w.Body.String())
	}
}

func TestRegistrationAdmission(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = protocol.RegistrationOpen
	f.cfg.MaxOrgsPerUser = 3
	f.cfg.RegistrationRPS, f.cfg.RegistrationBurst = 1, 2
	f.cfg.RegistrationSubjectRPS, f.cfg.RegistrationSubjectBurst = 0.25, 1
	restartTenant(t, f)
	now := time.Now()
	f.s.now = func() time.Time { return now }
	sign := tenantIssuer(t, f)
	alice, bob, guest := sign("alice", "", false), sign("bob", "", false), sign("guest", "", false)
	limited := func(token, method, path, retry string) {
		t.Helper()
		w := httptest.NewRecorder()
		r := admissionRequest(t.Context(), token, method, path)
		if path == "/v1/workspaces" {
			r.Body = io.NopCloser(strings.NewReader(`{"slug":"limited"}`))
		}
		f.s.Handler().ServeHTTP(w, r)
		assertLimited(t, w, "rate_limited", retry)
	}
	tenantCall(t, f, "invalid", "", "POST", "/v1/register", nil, 401)
	tenantCall(t, f, alice, "", "POST", "/v1/workspaces", map[string]string{"slug": "team"}, 201)
	limited(alice, "POST", "/v1/register", "4")
	// A subject rejection must not spend the last global token.
	tenantCall(t, f, bob, "", "POST", "/v1/register", nil, 200)
	limited(guest, "POST", "/v1/register", "1")
	limited(alice, "POST", "/v1/workspaces", "4")
	limited(guest, "GET", "/v1/identity", "1")
	tenantCall(t, f, bob, "", "GET", "/v1/identity", nil, 200)
	now = now.Add(time.Second)
	tenantCall(t, f, guest, "", "GET", "/v1/identity", nil, 200)
	now = now.Add(time.Second)
	limited(guest, "POST", "/v1/workspaces", "3")
	tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1", 2)
}

func TestOpenRegistrationCapacity(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode, f.cfg.MaxOpenRegistrations = protocol.RegistrationOpen, 3
	restartTenant(t, f)
	p := addTenantProject(t, f, "invite-team", true)
	inv := tenantJSON[issuedInvite](t, tenantCall(t, f, f.alice, p.ID, "POST", "/v1/projects/"+p.ID+"/invites", map[string]string{"role": "viewer"}, 201))
	sign := tenantIssuer(t, f)
	start := make(chan struct{})
	type result struct {
		token string
		w     *httptest.ResponseRecorder
	}
	results := make(chan result, 12)
	for i := range cap(results) {
		token := sign(fmt.Sprintf("user-%d", i), "", false)
		r := admissionRequest(t.Context(), token, "POST", "/v1/register")
		if i%2 == 0 {
			r = admissionRequest(t.Context(), token, "GET", "/v1/identity")
		}
		go func() {
			<-start
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, r)
			results <- result{token, w}
		}()
	}
	close(start)
	var winners []string
	var guest string
	for range cap(results) {
		res := <-results
		if res.w.Code == 200 {
			winners = append(winners, res.token)
		} else {
			assertLimited(t, res.w, "registration_capacity_reached", "60")
			guest = res.token
		}
	}
	if len(winners) != 3 {
		t.Fatalf("admitted %d, want 3", len(winners))
	}
	tenantCall(t, f, winners[0], "", "POST", "/v1/register", nil, 200)
	tenantCall(t, f, winners[0], "", "GET", "/v1/identity", nil, 200)
	tenantCall(t, f, guest, "", "POST", "/v1/invites/accept", map[string]string{"token": inv.Token}, 200)
	tenantCall(t, f, guest, "", "GET", "/v1/identity", nil, 200)
	tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE personal=1", 3)
	tenantCount(t, f, "SELECT COUNT(*) FROM audit WHERE action='tenant.register'", 3)
	restartTenant(t, f)
	tenantCall(t, f, tenantIssuer(t, f)("late", "", false), "", "POST", "/v1/register", nil, 429)
	f.cfg.RegistrationMode, f.cfg.RegistrationDomains = protocol.RegistrationOIDCDomain, []string{"example.org"}
	restartTenant(t, f)
	tenantCall(t, f, tenantIssuer(t, f)("late", "late@example.org", true), "", "POST", "/v1/register", nil, 200)
}

func TestRegistrationEligibility(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = protocol.RegistrationOIDCDomain
	f.cfg.RegistrationDomains = []string{"example.org"}
	f.cfg.RegistrationRPS, f.cfg.RegistrationSubjectRPS = 0.01, 0.001
	restartTenant(t, f)
	now := time.Now()
	f.s.now = func() time.Time { return now }
	sign := tenantIssuer(t, f)
	if err := put(f.s.store.db, "revoked-member", "blocked", true); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{sign("blocked", "b@example.org", true), sign("bad\nsubject", "v@example.org", true),
		sign("wrong-domain", "g@other.org", true), sign("unverified", "u@example.org", false)} {
		tenantCall(t, f, token, "", "POST", "/v1/register", nil, 403)
		tenantCall(t, f, token, "", "GET", "/v1/identity", nil, 403)
		tenantCall(t, f, token, "", "POST", "/v1/workspaces", map[string]string{"slug": "invalid"}, 403)
	}
	if len(f.s.admission.subjects) != 0 || f.s.admission.registration.spent != 0 {
		t.Fatal("ineligible subjects spent registration tokens")
	}
	token := sign("eligible", "ok@example.org", true)
	tenantCall(t, f, token, "", "POST", "/v1/register", nil, 200)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, admissionRequest(t.Context(), token, "POST", "/v1/register"))
	assertLimited(t, w, "rate_limited", "1000")
}

func TestSandboxCreateAdmission(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = protocol.RegistrationOpen
	f.cfg.Members["third"] = "operator"
	f.cfg.MaxInflightSandboxCreates, f.cfg.MaxInflightSandboxCreatesPerUser = 2, 1
	f.cfg.SandboxCreateRPS, f.cfg.SandboxCreateBurst = 0.1, 3
	restartTenant(t, f)
	n, _ := f.readyNode()
	s := f.s
	const path = "/v1/sandboxes"
	now := time.Now()
	s.now = func() time.Time { return now }
	sign := tenantIssuer(t, f)
	alice, bob, third := sign("alice", "", false), sign("bob", "", false), sign("third", "", false)
	// Stall authenticated requests inside body decoding, outside the SQL lock.
	start := func(token string) (context.CancelFunc, func() int) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		reader, writer := io.Pipe()
		t.Cleanup(func() { _ = writer.Close() })
		r := admissionRequest(ctx, token, "POST", path)
		r.Header.Set("Idempotency-Key", protocol.NewID("idem"))
		r.Body = reader
		done := make(chan int, 1)
		go func() {
			defer reader.Close()
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			done <- w.Code
		}()
		if _, err := writer.Write([]byte(" ")); err != nil {
			t.Fatal("create failed before body read", err)
		}
		return cancel, func() int {
			if err := json.NewEncoder(writer).Encode(spec(n.ID, "stalled")); err != nil {
				t.Fatal(err)
			}
			_ = writer.Close()
			return <-done
		}
	}
	reject := func(token, code, retry string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, admissionRequest(ctx, token, "POST", path))
		assertLimited(t, w, code, retry)
	}
	cancel, finishAlice := start(alice)
	reject(alice, "too_many_concurrent_creates", "1")
	_, finishBob := start(bob)
	reject(third, "too_many_concurrent_creates", "1")
	cancel()
	finishAlice()
	tenantCall(t, f, alice, "poc", "PUT", "/v1/projects/poc/members", map[string]string{"subject": "bob", "role": "viewer"}, 200)
	if got := finishBob(); got != 403 {
		t.Fatalf("demoted during read: %d", got)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 0)
	// Concurrency denials left a token, and both failed paths freed their slots.
	tenantCall(t, f, alice, "", "POST", path, spec(n.ID, "success"), 202)
	reject(third, "rate_limited", "10")
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 1)
	if s.admission.inflight != 0 || len(s.admission.byUser) != 0 {
		t.Fatal("leaked create counters")
	}
}

func TestSandboxCreateEligibility(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = protocol.RegistrationOpen
	f.cfg.Members["viewer"], f.cfg.Members["revoked"] = "viewer", "operator"
	f.cfg.MaxInflightSandboxCreates, f.cfg.MaxInflightSandboxCreatesPerUser = 1, 1
	f.cfg.SandboxCreateRPS = 0.01
	restartTenant(t, f)
	n, _ := f.readyNode()
	sign := tenantIssuer(t, f)
	tenantCall(t, f, sign("alice", "", false), "poc", "DELETE", "/v1/projects/poc/members/revoked", nil, 200)
	for _, sub := range []string{"guest", "viewer", "revoked"} {
		token := sign(sub, "", false)
		for range 12 {
			tenantCall(t, f, token, "", "POST", "/v1/sandboxes", nil, 403)
		}
	}
	if f.s.admission.create.spent != 0 || f.s.admission.inflight != 0 || f.s.admission.byUser != nil {
		t.Fatal("unauthorized create consumed capacity")
	}
	tenantCall(t, f, sign("bob", "", false), "", "POST", "/v1/sandboxes", spec(n.ID, "legitimate"), 202)
}

func TestSandboxCreateRate(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = protocol.RegistrationOpen
	f.cfg.SandboxCreateRPS, f.cfg.SandboxCreateBurst = 0.5, 1
	restartTenant(t, f)
	n, _ := f.readyNode()
	now := time.Now()
	f.s.now = func() time.Time { return now }
	tenantCall(t, f, f.alice, "", "POST", "/v1/sandboxes", spec(n.ID, "first"), 202)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, admissionRequest(t.Context(), f.bob, "POST", "/v1/sandboxes"))
	assertLimited(t, w, "rate_limited", "2")
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 1)
	now = now.Add(2 * time.Second)
	tenantCall(t, f, f.bob, "", "POST", "/v1/sandboxes", spec(n.ID, "second"), 202)
}
