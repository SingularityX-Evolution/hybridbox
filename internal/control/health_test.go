package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This driver models destructive cancellation: cancelling a Ping closes
// that physical connection and releases its advisory lock. No real database is used.
type healthProbe struct {
	mu                sync.Mutex
	holder            *healthConn
	writer            *healthConn
	opens             int
	writerPings       int
	block             bool
	started           chan struct{}
	release           chan struct{}
	closeWriterOnPing bool
	pingBudget        time.Duration
}
type healthConnector struct{ state *healthProbe }

func (c healthConnector) Connect(context.Context) (driver.Conn, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.opens++
	conn := &healthConn{state: c.state}
	if c.state.writer == nil {
		c.state.writer = conn
	}
	return conn, nil
}
func (c healthConnector) Driver() driver.Driver { return healthDriver{c.state} }

type healthDriver struct{ state *healthProbe }

func (d healthDriver) Open(string) (driver.Conn, error) {
	return healthConnector{d.state}.Connect(context.Background())
}

type healthProbeTx struct{}

func (healthProbeTx) Commit() error   { return nil }
func (healthProbeTx) Rollback() error { return nil }

type healthProbeRows struct {
	value driver.Value
	done  bool
}

func (*healthProbeRows) Columns() []string { return []string{"value"} }
func (*healthProbeRows) Close() error      { return nil }
func (r *healthProbeRows) Next(v []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	v[0] = r.value
	return nil
}

type healthConn struct {
	state  *healthProbe
	closed bool
}

func (c *healthConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}
func (c *healthConn) Begin() (driver.Tx, error) {
	if !c.IsValid() {
		return nil, driver.ErrBadConn
	}
	return healthProbeTx{}, nil
}
func (c *healthConn) IsValid() bool { c.state.mu.Lock(); defer c.state.mu.Unlock(); return !c.closed }
func (c *healthConn) Close() error {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.closed = true
	if c.state.holder == c {
		c.state.holder = nil
	}
	return nil
}
func (c *healthConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	if !c.IsValid() {
		return nil, driver.ErrBadConn
	}
	return driver.RowsAffected(1), nil
}
func (c *healthConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.closed {
		return nil, driver.ErrBadConn
	}
	value := int64(1)
	if strings.Contains(q, "kind='revoked-member'") {
		return &healthProbeRows{done: true}, nil
	}
	if strings.Contains(q, "pg_try_advisory_lock") {
		if c.state.holder == nil {
			c.state.holder = c
		} else if c.state.holder != c {
			value = 0
		}
	}
	return &healthProbeRows{value: value}, nil
}
func (c *healthConn) Ping(ctx context.Context) error {
	c.state.mu.Lock()
	if deadline, ok := ctx.Deadline(); ok {
		c.state.pingBudget = time.Until(deadline)
	}
	if c == c.state.writer {
		c.state.writerPings++
	}
	block, started, release, closeWriter := c.state.block, c.state.started, c.state.release, c.state.closeWriterOnPing
	writer := c.state.writer
	c.state.mu.Unlock()
	if closeWriter {
		_ = writer.Close()
	}
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if block {
		select {
		case <-ctx.Done():
			_ = c.Close()
			return ctx.Err()
		case <-release:
		}
	}
	return nil
}
func newHealthStore(t *testing.T) (*storeDB, *healthProbe) {
	t.Helper()
	state := &healthProbe{started: make(chan struct{}, 1), release: make(chan struct{})}
	pool := sql.OpenDB(healthConnector{state})
	pool.SetMaxOpenConns(2)
	pool.SetMaxIdleConns(0)
	conn, err := pool.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	db := &storeDB{pool: pool, conn: conn, postgres: true}
	t.Cleanup(func() { _ = db.Close() })
	var locked bool
	if err = db.QueryRow("SELECT pg_try_advisory_lock($1)", controlWriterLock).Scan(&locked); err != nil || !locked {
		t.Fatal("writer lock", err)
	}
	assertHealthWriterRetained(t, db, state)
	return db, state
}
func assertHealthWriterRetained(t *testing.T, db *storeDB, p *healthProbe) {
	t.Helper()
	p.mu.Lock()
	held, closed, pings := p.holder == p.writer, p.writer.closed, p.writerPings
	p.mu.Unlock()
	if !held || closed || pings != 0 {
		t.Fatalf("health touched writer: held=%v closed=%v pings=%d", held, closed, pings)
	}
	if _, err := db.Exec("UPDATE settings SET value=$1 WHERE key=$2", "2", "policy_revision"); err != nil {
		t.Fatal("writer unusable after health", err)
	}
	other, err := db.pool.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var got int
	if err = other.QueryRowContext(context.Background(), "SELECT pg_try_advisory_lock($1)", controlWriterLock).Scan(&got); err != nil || got != 0 {
		t.Fatal("writer lock lost", got, err)
	}
}

func TestHealthCancelledProbePreservesWriterAndLock(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "deadline"}[timeout], func(t *testing.T) {
			db, p := newHealthStore(t)
			p.block = true
			ctx, cancel := context.WithCancel(context.Background())
			if timeout {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
			}
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- db.Health(ctx, nil) }()
			select {
			case <-p.started:
			case <-time.After(time.Second):
				t.Fatal("probe did not start")
			}
			// A network probe must not hold the business connection's driver mutex.
			written := make(chan error, 1)
			go func() {
				_, err := db.Exec("UPDATE settings SET value=$1 WHERE key=$2", "3", "policy_revision")
				written <- err
			}()
			select {
			case err := <-written:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				cancel()
				<-written
				t.Fatal("network health probe blocked the business connection")
			}
			if !timeout {
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("cancelled probe reported healthy", err)
				}
			case <-time.After(time.Second):
				t.Fatal("probe did not stop")
			}
			assertHealthWriterRetained(t, db, p)
		})
	}
}

func TestHealthClosedWriterCannotBeHiddenByHealthyPool(t *testing.T) {
	for _, physical := range []bool{false, true} {
		t.Run(map[bool]string{false: "sql-conn-done", true: "driver-closed"}[physical], func(t *testing.T) {
			db, p := newHealthStore(t)
			if physical {
				_ = p.writer.Close()
			} else {
				_ = db.conn.Close()
			}
			if err := db.pool.PingContext(context.Background()); err != nil {
				t.Fatal("pool should still connect", err)
			}
			if err := db.Health(context.Background(), nil); err == nil {
				t.Fatal("healthy pool concealed lost writer")
			}
			p.mu.Lock()
			pings := p.writerPings
			p.mu.Unlock()
			if pings != 0 {
				t.Fatal("health pinged writer")
			}
		})
	}
}

func TestHealthChecksWriterAgainAfterProbe(t *testing.T) {
	db, p := newHealthStore(t)
	p.closeWriterOnPing = true
	if err := db.Health(context.Background(), nil); err == nil {
		t.Fatal("writer loss during successful probe reported healthy")
	}
}

func TestHealthConcurrentChecksAndBusinessNeverReplaceWriter(t *testing.T) {
	db, p := newHealthStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if err := db.Health(context.Background(), nil); err != nil {
					t.Error(err)
				}
				if _, err := db.Exec("DELETE FROM objects WHERE id=$1", "absent"); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	assertHealthWriterRetained(t, db, p)
}

func TestHealthRequestCancelledWhileBusinessOwnsMutex(t *testing.T) {
	db, p := newHealthStore(t)
	server := &Server{store: &store{db: db}}
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest("GET", "/healthz", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	server.mu.Lock()
	done := make(chan struct{})
	go func() { server.serve(w, request); close(done) }()
	cancel()
	server.mu.Unlock()
	<-done
	if w.Code != 503 {
		t.Fatalf("cancelled health status %d", w.Code)
	}
	assertHealthWriterRetained(t, db, p)
}

func TestHealthHandlerSlowProbeDoesNotBlockAuthorizedBusiness(t *testing.T) {
	f := newFixture(t, "operator")
	db, p := newHealthStore(t)
	old := f.s.store.db
	f.s.store.db = db
	t.Cleanup(func() { f.s.store.db = old })
	p.block = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	health := httptest.NewRecorder()
	healthDone := make(chan struct{})
	go func() {
		f.s.serve(health, httptest.NewRequest("GET", "/healthz", nil).WithContext(ctx))
		close(healthDone)
	}()
	select {
	case <-p.started:
	case <-time.After(time.Second):
		t.Fatal("health network probe did not start")
	}
	business := httptest.NewRecorder()
	businessDone := make(chan struct{})
	r := httptest.NewRequest("GET", "/v1/identity", nil)
	r.Header.Set("Authorization", "Bearer "+f.alice)
	go func() { f.s.serve(business, r); close(businessDone) }()
	select {
	case <-businessDone:
		if business.Code != 200 || !strings.Contains(business.Body.String(), `"role":"owner"`) {
			t.Fatalf("business identity failed during health probe: %d %s", business.Code, business.Body.String())
		}
	case <-time.After(time.Second):
		cancel()
		<-healthDone
		<-businessDone
		t.Fatal("health network probe held the global business mutex")
	}
	cancel()
	<-healthDone
	if health.Code != 503 {
		t.Fatalf("cancelled probe status %d", health.Code)
	}
	assertHealthWriterRetained(t, db, p)
}

func TestSQLiteHealthNeedsNoProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&storeDB{}).Health(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

func TestHealthReusesOnlyTheIndependentProbeConnection(t *testing.T) {
	db, p := newHealthStore(t)
	db.pool.SetMaxIdleConns(1)
	for i := 0; i < 4; i++ {
		if err := db.Health(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	opens, pings := p.opens, p.writerPings
	p.mu.Unlock()
	if opens != 3 || pings != 0 {
		t.Fatalf("probe not reused separately: opens=%d writerPings=%d", opens, pings)
	}
	assertHealthWriterRetained(t, db, p)
}

func TestDiscardPinnedWriterNeverReturnsItToIdlePool(t *testing.T) {
	for _, closed := range []bool{false, true} {
		t.Run(map[bool]string{false: "healthy", true: "failed"}[closed], func(t *testing.T) {
			db, p := newHealthStore(t)
			db.pool.SetMaxIdleConns(1)
			if err := db.Health(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			if closed {
				_ = p.writer.Close()
			}
			if err := discardPinnedConnection(db.conn); err != nil {
				t.Fatal(err)
			}
			other, err := db.pool.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if err = other.Raw(func(raw any) error {
				if raw == p.writer {
					return errors.New("writer returned to probe pool")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			p.mu.Lock()
			writerClosed, held := p.writer.closed, p.holder == p.writer
			p.mu.Unlock()
			if !writerClosed || held {
				t.Fatalf("writer not physically discarded: closed=%v held=%v", writerClosed, held)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHealthLockWaitRespectsCallerDeadline(t *testing.T) {
	db, p := newHealthStore(t)
	var mu contextMutex
	mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- db.Health(ctx, &mu) }()
	select {
	case err := <-done:
		mu.Unlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(300 * time.Millisecond):
		mu.Unlock()
		<-done
		t.Fatal("health lock wait ignored caller deadline")
	}
	p.mu.Lock()
	opens := p.opens
	p.mu.Unlock()
	if opens != 2 {
		t.Fatal("expired lock wait opened a probe connection")
	}
}

func TestHealthFinalWriterCheckCannotSucceedAfterDeadline(t *testing.T) {
	db, p := newHealthStore(t)
	p.block = true
	var mu contextMutex
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- db.Health(ctx, &mu) }()
	<-p.started
	mu.Lock()
	close(p.release)
	select {
	case err := <-done:
		mu.Unlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("expired final check reported success", err)
		}
	case <-time.After(300 * time.Millisecond):
		mu.Unlock()
		<-done
		t.Fatal("final writer check waited past health deadline")
	}
	assertHealthWriterRetained(t, db, p)
}

func TestHealthProbeGetsOwnBudgetAfterLockWait(t *testing.T) {
	for _, short := range []bool{false, true} {
		t.Run(map[bool]string{false: "network-budget", true: "caller-budget"}[short], func(t *testing.T) {
			db, p := newHealthStore(t)
			var mu contextMutex
			mu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if short {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
			}
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- db.Health(ctx, &mu) }()
			time.Sleep(100 * time.Millisecond)
			mu.Unlock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			p.mu.Lock()
			budget := p.pingBudget
			p.mu.Unlock()
			if (!short && (budget < 1900*time.Millisecond || budget > 2*time.Second)) || (short && (budget <= 0 || budget > 450*time.Millisecond)) {
				t.Fatalf("wrong probe budget %s", budget)
			}
		})
	}
}

// Long business critical sections keep the mutex's ordinary waiter queue busy.
// Health must join that queue: TryLock polling can starve indefinitely while
// queued Lock callers continue to acquire the mutex normally.
func TestHealthHandlerGetsTurnDuringSustainedBusiness(t *testing.T) {
	db, p := newHealthStore(t)
	server := &Server{store: &store{db: db}}
	stop := make(chan struct{})
	var workers sync.WaitGroup
	var completed atomic.Int64
	warmed := make(chan struct{})
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				server.mu.Lock()
				select {
				case <-stop:
					server.mu.Unlock()
					return
				default:
				}
				_, err := db.Exec("DELETE FROM objects WHERE id=$1", "absent")
				time.Sleep(5 * time.Millisecond)
				if completed.Add(1) == 16 {
					close(warmed)
				}
				server.mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	t.Cleanup(func() { close(stop); workers.Wait() })
	select {
	case <-warmed:
	case <-time.After(time.Second):
		t.Fatal("business workers did not start")
	}
	for i := 0; i < 3; i++ {
		before := completed.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		w := httptest.NewRecorder()
		server.serve(w, httptest.NewRequest("GET", "/healthz", nil).WithContext(ctx))
		cancel()
		if w.Code != 200 {
			t.Fatalf("health starved: status=%d; concurrent business operations completed=%d", w.Code, completed.Load()-before)
		}
		if completed.Load() <= before {
			t.Fatal("health check prevented queued business progress")
		}
	}
	server.mu.Lock()
	assertHealthWriterRetained(t, db, p)
	server.mu.Unlock()
}
