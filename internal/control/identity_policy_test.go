package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
	"modernc.org/sqlite"
)

func TestIdentityPolicySkipsBusinessMutexAndSQL(t *testing.T) {
	f := newFixture(t, "viewer")
	trace := trackStoreQueries(t, f)
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRequest("GET", "/v1/identity", nil)
		r.Header.Set("Authorization", "Bearer "+f.bob)
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
		done <- w
	}()
	select {
	case w := <-done:
		identity := decode[map[string]string](t, w.Code, w.Body.Bytes(), http.StatusOK)
		if identity["subject"] != "bob" || identity["role"] != "viewer" || identity["project"] != "poc" {
			t.Fatalf("unexpected identity: %v", identity)
		}
	case <-time.After(time.Second):
		t.Fatal("identity waited for a business transaction")
	}
	queries, begins := trace.snapshot()
	if len(queries) != 0 || begins != 0 {
		t.Fatalf("cached identity touched SQL: %v, transactions=%d", queries, begins)
	}
}

func TestIdentityPolicyRefreshFailureAndExpiryFailClosed(t *testing.T) {
	f := newFixture(t, "operator")
	trace := trackStoreQueries(t, f)
	trace.fail = "kind='revoked-member'"
	if err := f.s.refreshIdentityPolicy(context.Background(), time.Now()); err == nil {
		t.Fatal("expected refresh failure")
	}
	status, body := f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
	assertDatabaseUnavailable(t, status, body)
	trace.fail = ""
	if err := f.s.refreshIdentityPolicy(context.Background(), time.Now().Add(-identityPolicyTTL)); err == nil {
		t.Fatal("an already expired read must not publish a fresh lease")
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
	assertDatabaseUnavailable(t, status, body)
	if err := f.s.refreshIdentityPolicy(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
	decode[map[string]string](t, status, body, http.StatusOK)
	published := f.s.identityPolicy.snapshot.Load()
	f.s.identityPolicy.snapshot.Store(&membershipSnapshot{roles: published.roles, expiresAt: time.Now().Add(-time.Nanosecond)})
	status, body = f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
	assertDatabaseUnavailable(t, status, body)
}

func TestIdentityPolicyStillVerifiesTokenAndRejectsDevices(t *testing.T) {
	f := newFixture(t, "operator")
	_, device := f.readyNode()
	for _, token := range []string{"", "invalid", f.alice + "tampered"} {
		status, _ := f.request(f.client, token, "GET", "/v1/identity", "", nil)
		if status != http.StatusUnauthorized {
			t.Fatalf("invalid token status=%d", status)
		}
	}
	status, _ := f.request(device, "", "GET", "/v1/identity", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("device identity status=%d", status)
	}
	provider, err := oidc.NewProvider(context.Background(), f.cfg.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	f.s.verifier = provider.Verifier(&oidc.Config{ClientID: "sbx", Now: func() time.Time { return time.Now().Add(2 * time.Hour) }})
	status, _ = f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expired bearer used cached membership: %d", status)
	}
}

func TestIdentityPolicyRevocationAndRestart(t *testing.T) {
	f := newFixture(t, "operator")
	status, body := f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "alice"})
	if status != http.StatusForbidden {
		t.Fatalf("operator revocation status=%d %s", status, body)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
	decode[map[string]string](t, status, body, http.StatusOK)
	status, body = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, status, body, http.StatusOK)
	status, _ = f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("revoked member status=%d", status)
	}
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	status, _ = f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("revocation lost after restart: %d", status)
	}
}

// A real SQLite transaction wrapper models a response lost after COMMIT. This
// verifies reconciliation from durable state rather than assuming an error
// means rollback; no production retry hooks are introduced for the test.
type policyFaults struct {
	blockGrants     atomic.Bool
	failRefresh     atomic.Bool
	unknownCommit   bool
	failAfterCommit bool
	failRevokeWrite bool
	refreshDelay    time.Duration
	commits         atomic.Int32
	started         chan struct{}
	release         chan struct{}
}

type policyFaultDriver struct{ faults *policyFaults }

func (d policyFaultDriver) Open(name string) (driver.Conn, error) {
	c, err := (&sqlite.Driver{}).Open(name)
	if err != nil {
		return nil, err
	}
	return &policyFaultConn{Conn: c, faults: d.faults}, nil
}

type policyFaultConn struct {
	driver.Conn
	faults *policyFaults
}

func (c *policyFaultConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.HasPrefix(q, "SELECT id FROM objects") && c.faults.refreshDelay > 0 {
		time.Sleep(c.faults.refreshDelay)
	}
	if strings.HasPrefix(q, "SELECT id FROM objects") && c.faults.failRefresh.Load() {
		return nil, errors.New("injected refresh failure")
	}
	if strings.HasPrefix(q, "SELECT data FROM objects") && len(args) == 1 && args[0].Value == "grant" && c.faults.blockGrants.Swap(false) {
		close(c.faults.started)
		<-c.faults.release
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c *policyFaultConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if c.faults.failRevokeWrite && len(args) > 0 && args[0].Value == "revoked-member" {
		return nil, errors.New("injected revocation write failure")
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c *policyFaultConn) Begin() (driver.Tx, error) {
	tx, err := c.Conn.Begin()
	if err != nil {
		return nil, err
	}
	return &policyFaultTx{Tx: tx, faults: c.faults}, nil
}

type policyFaultTx struct {
	driver.Tx
	faults *policyFaults
}

func (tx *policyFaultTx) Commit() error {
	tx.faults.commits.Add(1)
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	if tx.faults.failAfterCommit {
		tx.faults.failRefresh.Store(true)
	}
	if tx.faults.unknownCommit {
		return errors.New("injected lost commit response")
	}
	return nil
}

func installPolicyFaults(t *testing.T, f *fixture, faults *policyFaults) {
	t.Helper()
	name := protocol.NewID("policy-sqlite")
	sql.Register(name, policyFaultDriver{faults})
	db, err := sql.Open(name, filepath.Join(f.cfg.StateDir, "control.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := f.s.store.db.pool.Close(); err != nil {
		t.Fatal(err)
	}
	f.s.store.db.pool = db
}

func TestIdentityPolicyRevocationInvalidatesBeforeBlockingRead(t *testing.T) {
	f := newFixture(t, "operator")
	faults := &policyFaults{started: make(chan struct{}), release: make(chan struct{})}
	faults.blockGrants.Store(true)
	installPolicyFaults(t, f, faults)
	done := make(chan int, 1)
	go func() {
		status, _ := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
		done <- status
	}()
	select {
	case <-faults.started:
	case <-time.After(time.Second):
		close(faults.release)
		t.Fatal("revocation did not reach blocking read")
	}
	status, body := f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
	close(faults.release)
	assertDatabaseUnavailable(t, status, body)
	if status := <-done; status != http.StatusOK {
		t.Fatalf("revocation status=%d", status)
	}
	status, _ = f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("committed revocation status=%d", status)
	}
}

func TestIdentityPolicyUnknownCommitNeverRestoresStaleAllow(t *testing.T) {
	for _, readFails := range []bool{false, true} {
		name := "authoritative-reconciliation"
		if readFails {
			name = "reconciliation-unavailable"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "operator")
			faults := &policyFaults{unknownCommit: true, failAfterCommit: readFails}
			installPolicyFaults(t, f, faults)
			status, _ := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
			if status < 500 || faults.commits.Load() != 1 {
				t.Fatalf("unknown commit must fail without replay: status=%d commits=%d", status, faults.commits.Load())
			}
			status, body := f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
			if readFails {
				assertDatabaseUnavailable(t, status, body)
			} else if status != http.StatusForbidden {
				t.Fatalf("reconciled revoke status=%d", status)
			}
		})
	}
}

func TestIdentityPolicyFailedRevocationReadsRolledBackState(t *testing.T) {
	f := newFixture(t, "operator")
	faults := &policyFaults{failRevokeWrite: true}
	installPolicyFaults(t, f, faults)
	status, _ := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	if status < 500 || faults.commits.Load() != 0 {
		t.Fatalf("failed revocation committed: status=%d commits=%d", status, faults.commits.Load())
	}
	status, body := f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
	identity := decode[map[string]string](t, status, body, http.StatusOK)
	if identity["role"] != "operator" {
		t.Fatalf("rolled back membership changed: %v", identity)
	}
}

func TestIdentityPolicyRunningRefreshAndClose(t *testing.T) {
	f := newFixture(t, "operator")
	// Restart the actual production loop after fixtures have finished setup.
	if err := f.s.startIdentityPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	stopReaders := make(chan struct{})
	for i := 0; i < 8; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stopReaders:
					return
				case <-time.After(time.Millisecond):
					_, _ = f.s.identityPolicy.role("bob")
				}
			}
		}()
	}
	defer func() { close(stopReaders); readers.Wait() }()
	f.s.mu.Lock()
	if err := put(f.s.store.db, "revoked-member", "bob", "historical-string-value"); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()
	deadline := time.Now().Add(2 * identityPolicyRefreshInterval)
	for {
		role, err := f.s.identityPolicy.role("bob")
		if err == nil && role == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("running refresher did not observe authoritative revocation")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Close must join the running loop without needing the business mutex.
	f.s.mu.Lock()
	closed := make(chan error, 1)
	go func() { closed <- f.s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("Close did not join the refresher promptly")
	}
	f.s.mu.Unlock()
	if _, err := f.s.identityPolicy.role("alice"); err == nil {
		t.Fatal("closed generation retained cached access")
	}
	if err := f.s.refreshIdentityPolicy(context.Background(), time.Now()); err == nil {
		t.Fatal("closed generation published a new policy")
	}
}

func TestIdentityPolicySlowReadCannotExtendLease(t *testing.T) {
	f := newFixture(t, "operator")
	installPolicyFaults(t, f, &policyFaults{refreshDelay: 100 * time.Millisecond})
	started := time.Now().Add(-identityPolicyTTL + 50*time.Millisecond)
	if err := f.s.refreshIdentityPolicy(context.Background(), started); err == nil {
		t.Fatal("slow query extended the policy lease")
	}
	if _, err := f.s.identityPolicy.role("alice"); err == nil {
		t.Fatal("expired read left cached access available")
	}
}

func TestIdentityPolicyConfirmedWriterLossInvalidates(t *testing.T) {
	db, probe := newHealthStore(t)
	s := &Server{store: &store{db: db}}
	s.identityPolicy.snapshot.Store(&membershipSnapshot{roles: map[string]string{"alice": "owner"}, expiresAt: time.Now().Add(identityPolicyTTL)})
	if role, err := s.identityPolicy.role("alice"); role != "owner" || err != nil {
		t.Fatal("fixture policy unavailable")
	}
	_ = probe.writer.Close()
	if lost, err := s.writerLost(context.Background()); !lost || err != nil {
		t.Fatalf("writer loss not detected: %v %v", lost, err)
	}
	if _, err := s.identityPolicy.role("alice"); err == nil {
		t.Fatal("known lost writer retained cached permission")
	}
}

func TestIdentityPolicyRefreshWaitIsCancellable(t *testing.T) {
	f := newFixture(t, "operator")
	trace := trackStoreQueries(t, f)
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := f.s.refreshIdentityPolicy(ctx, time.Now()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked refresh did not honor cancellation: %v", err)
	}
	if _, err := f.s.identityPolicy.role("alice"); err == nil {
		t.Fatal("cancelled refresh retained cached permission")
	}
	queries, _ := trace.snapshot()
	if len(queries) != 0 {
		t.Fatalf("cancelled refresh reached SQL: %v", queries)
	}
}
