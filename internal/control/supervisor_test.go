package control

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type testGeneration struct {
	lost        atomic.Bool
	checks      atomic.Int32
	closes      atomic.Int32
	checkErr    error
	handler     http.Handler
	checkSignal chan struct{}
	closeSignal chan struct{}
	closeFn     func() error
}

func (g *testGeneration) stopCreatorSessions()  {}
func (g *testGeneration) Handler() http.Handler { return g.handler }
func (g *testGeneration) Close() error {
	g.closes.Add(1)
	if g.closeSignal != nil {
		select {
		case g.closeSignal <- struct{}{}:
		default:
		}
	}
	if g.closeFn != nil {
		return g.closeFn()
	}
	return nil
}
func (g *testGeneration) writerLost(context.Context) (bool, error) {
	g.checks.Add(1)
	if g.checkSignal != nil {
		select {
		case g.checkSignal <- struct{}{}:
		default:
		}
	}
	return g.lost.Load(), g.checkErr
}

func supervisorTestOptions() supervisorOptions {
	return supervisorOptions{interval: time.Millisecond, checkTimeout: 20 * time.Millisecond,
		retryMin: 5 * time.Millisecond, retryMax: 20 * time.Millisecond, requestTimeout: 100 * time.Millisecond}
}

func replyGeneration(text string) *testGeneration {
	return &testGeneration{handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(text))
	}), closeSignal: make(chan struct{}, 1)}
}

func supervisorReply(s *Supervisor) (int, string) {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/v1/catalog", nil))
	return w.Code, w.Body.String()
}

func awaitSupervisor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("supervisor condition did not become true")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSupervisorRetiresFailedWriterAndNeverReplaysUnknownMutation(t *testing.T) {
	var mutations atomic.Int32
	old := replyGeneration("old")
	old.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mutations.Add(1) // models a commit that may have succeeded before transport loss
		old.lost.Store(true)
		writeError(w, databaseUnavailable())
	})
	next := replyGeneration("restored")
	var opens atomic.Int32
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	s := newSupervisor(context.Background(), old, tc, true, func(context.Context) (generation, error) {
		opens.Add(1)
		if old.closes.Load() != 1 {
			t.Error("new generation started before retiring old writer")
		}
		return next, nil
	}, supervisorTestOptions())
	defer s.Close()
	status, _ := supervisorReply(s)
	if status != 503 {
		t.Fatalf("uncertain original mutation status = %d", status)
	}
	awaitSupervisor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.current == next && s.accepting
	})
	if code, body := supervisorReply(s); code != 200 || body != "restored" {
		t.Fatal("restored generation did not accept a new request")
	}
	if mutations.Load() != 1 || opens.Load() != 1 || s.TLSConfig() != tc {
		t.Fatalf("request replay or TLS shell replacement: mutations=%d opens=%d", mutations.Load(), opens.Load())
	}
}

func TestSupervisorGatesAndDrainsBeforeClosingWriter(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	old := replyGeneration("old")
	old.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("original request finished"))
	})
	opened := make(chan struct{}, 1)
	s := newSupervisor(context.Background(), old, nil, true, func(context.Context) (generation, error) {
		opened <- struct{}{}
		return replyGeneration("restored"), nil
	}, supervisorTestOptions())
	defer s.Close()
	finished := make(chan struct{})
	go func() { defer close(finished); supervisorReply(s) }()
	<-entered
	old.lost.Store(true)
	awaitSupervisor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.accepting
	})
	code, _ := supervisorReply(s)
	if code != 503 || old.closes.Load() != 0 {
		t.Fatal("new requests admitted or writer closed before original request drained")
	}
	select {
	case <-opened:
		t.Fatal("candidate constructed while original request still active")
	default:
	}
	close(release)
	<-finished
	awaitSupervisor(t, func() bool { return old.closes.Load() == 1 })
	select {
	case <-opened:
	case <-time.After(time.Second):
		t.Fatal("recovery did not start after draining")
	}
}

func TestSupervisorValidationFailuresStayUnavailableAndBackOff(t *testing.T) {
	for _, rejection := range []string{"writer already owned", "identity mismatch", "empty database"} {
		t.Run(rejection, func(t *testing.T) {
			old := replyGeneration("old")
			old.lost.Store(true)
			var attempts atomic.Int32
			opts := supervisorTestOptions()
			opts.retryMin, opts.retryMax = 30*time.Millisecond, 60*time.Millisecond
			s := newSupervisor(context.Background(), old, nil, true, func(context.Context) (generation, error) {
				attempts.Add(1)
				return nil, errors.New(rejection)
			}, opts)
			defer s.Close()
			awaitSupervisor(t, func() bool { return attempts.Load() >= 2 })
			if code, body := supervisorReply(s); code != 503 || strings.Contains(body, rejection) {
				t.Fatal("validation failure became ready or leaked a startup diagnostic")
			}
			if attempts.Load() > 3 || old.closes.Load() != 1 {
				t.Fatal("unbounded retry or repeated retirement")
			}
		})
	}
}

func TestSupervisorDoesNotRecoverForHealthTimeoutOrBusyCheck(t *testing.T) {
	for _, checkErr := range []error{nil, context.DeadlineExceeded} {
		old := replyGeneration("old")
		old.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
		old.checkErr = checkErr
		var opens atomic.Int32
		s := newSupervisor(context.Background(), old, nil, true, func(context.Context) (generation, error) {
			opens.Add(1)
			return replyGeneration("wrong"), nil
		}, supervisorTestOptions())
		awaitSupervisor(t, func() bool { return old.checks.Load() >= 3 })
		if opens.Load() != 0 || old.closes.Load() != 0 {
			t.Fatal("HTTP 503 or a busy local check caused recovery without a lost writer")
		}
		_ = s.Close()
	}
}

func TestSupervisorCloseJoinsConstructorAndRejectsLateCandidate(t *testing.T) {
	old, candidate := replyGeneration("old"), replyGeneration("must not be published")
	old.lost.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	s := newSupervisor(context.Background(), old, nil, true, func(ctx context.Context) (generation, error) {
		close(entered)
		<-release // models a bounded startup operation that has not observed cancel yet
		return candidate, nil
	}, supervisorTestOptions())
	<-entered
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Close() }()
	awaitSupervisor(t, func() bool { return s.ctx.Err() != nil })
	if code, _ := supervisorReply(s); code != 503 {
		t.Fatal("closing supervisor accepted a request")
	}
	select {
	case <-done:
		t.Fatal("Close abandoned the in-progress constructor")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not join constructor")
	}
	if candidate.closes.Load() != 1 || old.closes.Load() != 1 {
		t.Fatal("late candidate leaked or old generation closed more than once")
	}
	var concurrent sync.WaitGroup
	for range 4 {
		concurrent.Go(func() { _ = s.Close() })
	}
	concurrent.Wait()
	if candidate.closes.Load() != 1 {
		t.Fatal("concurrent Close repeated cleanup")
	}
}

func TestSupervisorSQLiteHasNoRecoveryMonitor(t *testing.T) {
	old := replyGeneration("sqlite")
	old.lost.Store(true)
	s := newSupervisor(context.Background(), old, nil, false, func(context.Context) (generation, error) {
		t.Error("SQLite attempted cloud recovery")
		return nil, errors.New("unexpected")
	}, supervisorTestOptions())
	if code, body := supervisorReply(s); code != 200 || body != "sqlite" || old.checks.Load() != 0 {
		t.Fatal("SQLite lifecycle changed")
	}
	_ = s.Close()
}

func TestSupervisorUnknownCommittedCreateSurvivesGenerationAndExplicitRetry(t *testing.T) {
	f := newFixture(t, "operator")
	node, _ := f.readyNode()
	original := f.s
	old := replyGeneration("old")
	old.closeFn = original.Close
	committed := make(chan protocol.Operation, 1)
	var originalCalls atomic.Int32
	old.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originalCalls.Add(1)
		result := httptest.NewRecorder()
		original.Handler().ServeHTTP(result, r) // real SQLite transaction commits once
		if result.Code != 202 {
			t.Errorf("expected committed create, got %d", result.Code)
		}
		op := decode[protocol.Operation](t, result.Code, result.Body.Bytes(), 202)
		committed <- op
		old.lost.Store(true)
		// The caller cannot know whether its commit succeeded when the response
		// is lost. Recovery receives no request/response bytes to replay.
		writeError(w, databaseUnavailable())
	})
	created := make(chan *Server, 1)
	var opens atomic.Int32
	opts := supervisorTestOptions()
	opts.requestTimeout = time.Second
	s := newSupervisor(context.Background(), old, f.http.TLS, true, func(ctx context.Context) (generation, error) {
		opens.Add(1)
		next, err := newServer(ctx, f.cfg, false)
		if err != nil {
			return nil, err
		}
		g := replyGeneration("")
		g.handler, g.closeFn = next.Handler(), next.Close
		created <- next
		return g, nil
	}, opts)
	defer s.Close()
	f.http.Config.Handler = s
	status, _ := f.request(f.client, f.bob, "POST", "/v1/sandboxes", "uncertain-create", spec(node.ID, "original-vm"))
	if status != 503 {
		t.Fatalf("original request was not unknown: %d", status)
	}
	op := <-committed
	var restored *Server
	select {
	case restored = <-created:
	case <-time.After(2 * time.Second):
		t.Fatal("server generation did not recover")
	}
	awaitSupervisor(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.accepting })
	if restored.publicKey() != original.publicKey() {
		t.Fatal("recovery replaced signing identity")
	}
	status, body := f.request(f.client, f.bob, "POST", "/v1/sandboxes", "uncertain-create", spec(node.ID, "original-vm"))
	retry := decode[protocol.Operation](t, status, body, 202)
	if retry.ID != op.ID || retry.SandboxID != op.SandboxID || originalCalls.Load() != 1 || opens.Load() != 1 {
		t.Fatal("uncertain create was replayed or explicit idempotent retry duplicated it")
	}
	for _, kind := range []string{"sandbox", "operation"} {
		var count int
		if err := restored.store.db.QueryRow("SELECT COUNT(*) FROM objects WHERE kind=$1", kind).Scan(&count); err != nil || count != 1 {
			t.Fatalf("unexpected persisted %s count: %d, %v", kind, count, err)
		}
	}
}

func TestSupervisorRequestDeadlineAllowsDrain(t *testing.T) {
	old := replyGeneration("old")
	entered := make(chan struct{})
	old.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done() // models a stalled remote JWKS lookup
	})
	s := newSupervisor(context.Background(), old, nil, true, func(context.Context) (generation, error) {
		return replyGeneration("restored"), nil
	}, supervisorTestOptions())
	defer s.Close()
	go supervisorReply(s)
	<-entered
	old.lost.Store(true)
	awaitSupervisor(t, func() bool { return old.closes.Load() == 1 })
}

func TestSupervisorSlowRequestBodyExitsBeforeGenerationClose(t *testing.T) {
	old := replyGeneration("old")
	entered, readDone := make(chan struct{}), make(chan error, 1)
	old.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		_, err := io.ReadAll(r.Body)
		readDone <- err
	})
	s := newSupervisor(context.Background(), old, nil, true, func(context.Context) (generation, error) {
		return replyGeneration("restored"), nil
	}, supervisorTestOptions())
	defer s.Close()
	server := httptest.NewUnstartedServer(s)
	server.Config.ReadTimeout = 80 * time.Millisecond
	server.Config.WriteTimeout = time.Second
	server.Start()
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "POST /v1/nodes/enroll HTTP/1.1\r\nHost: fixture\r\nContent-Length: 1000\r\n\r\n{")
	<-entered
	old.lost.Store(true)
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("incomplete request body did not time out")
		}
	case <-time.After(time.Second):
		t.Fatal("slow request body prevented draining")
	}
	awaitSupervisor(t, func() bool { return old.closes.Load() == 1 })
}

func TestWriterLostRequiresConfirmedDriverFailure(t *testing.T) {
	db, probe := newHealthStore(t)
	s := &Server{store: &store{db: db}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if lost, err := s.writerLost(ctx); lost || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled check treated as loss: %v %v", lost, err)
	}
	if lost, err := s.writerLost(context.Background()); lost || err != nil {
		t.Fatalf("healthy writer treated as lost: %v %v", lost, err)
	}
	probe.mu.Lock()
	probe.block = true // network probe is unavailable; local writer remains valid
	probe.mu.Unlock()
	if lost, err := s.writerLost(context.Background()); lost || err != nil {
		t.Fatalf("probe condition affected writer check: %v %v", lost, err)
	}
	_ = probe.writer.Close()
	if lost, err := s.writerLost(context.Background()); !lost || err != nil {
		t.Fatalf("closed writer not recognized: %v %v", lost, err)
	}
	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.writerPings != 0 {
		t.Fatal("writer loss check sent network Ping")
	}
}

func TestRecoveryRefusesEmptyOrChangedBindingsWithoutWrites(t *testing.T) {
	f := newFixture(t, "operator")
	db := f.s.store.db
	for _, query := range []string{"CREATE TABLE control_schema(version INTEGER PRIMARY KEY)", "INSERT INTO control_schema(version) VALUES(3)", "CREATE TABLE control_identity(name TEXT PRIMARY KEY,sha256 TEXT NOT NULL)"} {
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	// A SQLite-backed contract fixture exercises the exact read-only validation;
	// marking it cloud enables identity binding checks without a remote database.
	db.postgres = true
	if err := validateRecoveryStore(db, f.cfg); err == nil {
		t.Fatal("empty identity binding adopted")
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM control_identity").Scan(&count); err != nil || count != 0 {
		t.Fatal("recovery wrote new bindings")
	}
	for _, name := range identityFiles {
		raw, err := os.ReadFile(filepath.Join(f.cfg.StateDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec("INSERT INTO control_identity(name,sha256) VALUES($1,$2)", name, digestBytes(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateRecoveryStore(db, f.cfg); err != nil {
		t.Fatal(err)
	}
	if err := put(db, "node", "secondary", protocol.Node{ID: "secondary", Project: "secondary", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveryStore(db, f.cfg); err == nil {
		t.Fatal("unregistered project accepted")
	}
	if _, err := db.Exec("INSERT INTO projects VALUES('secondary','org','slug','Secondary','alice',1,0)"); err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveryStore(db, f.cfg); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"node", "sandbox", "operation"} {
		if _, err := db.Exec("INSERT INTO objects(kind,id,data) VALUES($1,'malformed',$2)", kind, []byte("{")); err != nil {
			t.Fatal(err)
		}
		if err := validateRecoveryStore(db, f.cfg); err == nil {
			t.Fatalf("malformed persisted %s accepted", kind)
		}
		if _, err := db.Exec("DELETE FROM objects WHERE kind=$1 AND id='malformed'", kind); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = db.Exec("UPDATE settings SET value='0' WHERE key='policy_revision'")
	if err := validateRecoveryStore(db, f.cfg); err == nil {
		t.Fatal("invalid policy revision accepted")
	}
	_, _ = db.Exec("UPDATE settings SET value='1' WHERE key='policy_revision'")
	for _, table := range []string{"objects", "enrollments", "idempotency", "audit"} {
		if _, err := db.Exec("ALTER TABLE " + table + " RENAME TO " + table + "_saved"); err != nil {
			t.Fatal(err)
		}
		if err := validateRecoveryStore(db, f.cfg); err == nil {
			t.Fatalf("incomplete persisted %s table accepted", table)
		}
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name=$1", table).Scan(&count); err != nil || count != 0 {
			t.Fatal("recovery recreated a missing authority table")
		}
		if _, err := db.Exec("ALTER TABLE " + table + "_saved RENAME TO " + table); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("DELETE FROM settings WHERE key='oidc_issuer'"); err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveryStore(db, f.cfg); err == nil {
		t.Fatal("missing trust domain adopted")
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM settings WHERE key='oidc_issuer'").Scan(&count); err != nil || count != 0 {
		t.Fatal("recovery recreated missing trust domain")
	}
	db.postgres = false
}

func TestRecoverySealRejectsIdentityAndDatabaseConfigurationChanges(t *testing.T) {
	f := newFixture(t, "operator")
	f.cfg.DatabaseConfigFile = filepath.Join(t.TempDir(), "private-config.json")
	if err := os.WriteFile(f.cfg.DatabaseConfigFile, []byte("private config"), 0600); err != nil {
		t.Fatal(err)
	}
	seal, err := generationFiles(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyGenerationFiles(f.cfg, seal); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.cfg.DatabaseConfigFile, filepath.Join(f.cfg.StateDir, "grant-key.pem")} {
		raw, _ := os.ReadFile(path)
		if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		if err := verifyGenerationFiles(f.cfg, seal); err == nil {
			t.Fatal("changed identity/configuration accepted")
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
