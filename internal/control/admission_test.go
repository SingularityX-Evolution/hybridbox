package control

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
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
	for i := range 100 {
		if err := s.admitRegistration(fmt.Sprintf("new-%d", i)); err == nil {
			t.Fatal("new subject bypassed full map")
		}
	}
	if len(s.admission.subjects) != maxRegistrationSubjects || s.admitRegistration("0") == nil {
		t.Fatal("active bucket evicted")
	}
	now = now.Add(2 * time.Second)
	if err := s.admitRegistration("0"); err != nil {
		t.Fatal(err)
	}
	if err := s.admitRegistration("new"); err != nil || len(s.admission.subjects) != 2 || s.admitRegistration("0") == nil {
		t.Fatal("sweep must preserve only active limits", err)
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
		f.s.Handler().ServeHTTP(w, admissionRequest(t.Context(), token, method, path))
		assertLimited(t, w, "rate_limited", retry)
	}
	tenantCall(t, f, "invalid", "", "POST", "/v1/register", nil, 401)
	tenantCall(t, f, alice, "", "POST", "/v1/workspaces", map[string]string{"slug": "team"}, 201)
	limited(alice, "POST", "/v1/register", "4")
	// A subject rejection must not spend the last global token.
	tenantCall(t, f, bob, "", "POST", "/v1/register", nil, 200)
	limited(guest, "POST", "/v1/register", "1")
	limited(guest, "POST", "/v1/workspaces", "1")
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

func TestSandboxCreateAdmission(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.RegistrationMode = protocol.RegistrationOpen
	f.cfg.MaxInflightSandboxCreates, f.cfg.MaxInflightSandboxCreatesPerUser = 2, 1
	restartTenant(t, f)
	n, _ := f.readyNode()
	s := f.s
	const path = "/v1/sandboxes"
	// Hold the SQL writer just as a slow transaction would. Both limits
	// must reject without queuing and cancellation must free a slot.
	s.mu.Lock()
	unlock := sync.OnceFunc(s.mu.Unlock)
	defer unlock()
	queue := func(token string, want int) (context.CancelFunc, <-chan struct{}) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.Handler().ServeHTTP(httptest.NewRecorder(), admissionRequest(ctx, token, "POST", path))
		}()
		deadline := time.Now().Add(5 * time.Second)
		for {
			s.admission.mu.Lock()
			got := s.admission.inflight
			s.admission.mu.Unlock()
			if got == want {
				return cancel, done
			}
			if time.Now().After(deadline) {
				t.Fatalf("queued %d, want %d", got, want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	reject := func(token string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, admissionRequest(ctx, token, "POST", path))
		assertLimited(t, w, "too_many_concurrent_creates", "1")
	}
	sign := tenantIssuer(t, f)
	f.alice, f.bob = sign("alice", "", false), sign("bob", "", false)
	guest := sign("guest", "", false)
	cancel, aliceDone := queue(f.alice, 1)
	reject(f.alice)
	_, bobDone := queue(f.bob, 2)
	reject(guest)
	cancel()
	select {
	case <-aliceDone:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled create still queued")
	}
	_, retryDone := queue(f.alice, 2)
	unlock()
	<-bobDone
	<-retryDone
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 0)
	tenantCall(t, f, f.alice, "", "POST", path, spec(n.ID, "success"), 202)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 1)
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	if s.admission.inflight != 0 || len(s.admission.byUser) != 0 {
		t.Fatal("leaked create counters")
	}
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
