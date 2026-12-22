package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"

	mysql "github.com/go-sql-driver/mysql"
)

func TestMySQLConfigRequiresVerifiedTLS(t *testing.T) {
	cfg := DatabaseConfig{Driver: "mysql", Host: "db.example", Port: 4000, Database: "control", User: "user", Password: "do-not-print", SSLMode: "verify-full", ConnectTimeoutSeconds: 10}
	if _, err := readDatabaseConfig(configFile(t, cfg)); err != nil {
		t.Fatal(err)
	}
	c, err := mysqlConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS == nil || c.TLS.InsecureSkipVerify || c.TLS.ServerName != cfg.Host || c.TLS.MinVersion < 0x0303 || c.MultiStatements || !c.InterpolateParams || c.AllowFallbackToPlaintext {
		t.Fatal("unsafe MySQL connection configuration")
	}
	for _, mode := range []string{"disable", "require", "verify-ca", "skip-verify"} {
		bad := cfg
		bad.SSLMode = mode
		if _, err := readDatabaseConfig(configFile(t, bad)); err == nil {
			t.Fatalf("accepted %s", mode)
		}
	}
	err = safeDatabaseError("connect", &mysql.MySQLError{Number: 1045, Message: cfg.Password})
	if strings.Contains(err.Error(), cfg.Password) || !strings.Contains(err.Error(), "1045") {
		t.Fatal("unsafe or unhelpful database error", err)
	}
}

func TestMySQLStatementTranslation(t *testing.T) {
	const nativeSettings = "INSERT INTO settings(`key`,value) VALUES('policy_revision','1') ON DUPLICATE KEY UPDATE `key`=`key`"
	for _, tc := range []struct {
		input, want    string
		args, wantArgs []any
	}{
		{"CREATE TABLE t(id2 TEXT PRIMARY KEY)", "CREATE TABLE t(id2 TEXT PRIMARY KEY)", nil, nil},
		{"CREATE TABLE t(id INT, UNIQUE KEY idx(id))", "CREATE TABLE t(id INT, UNIQUE KEY idx(id))", nil, nil},
		{"CREATE TABLE t(id INT, FOREIGN KEY (id) REFERENCES parent(id))", "CREATE TABLE t(id INT, FOREIGN KEY (id) REFERENCES parent(id))", nil, nil},
		{"INSERT INTO settings(key,value) VALUES('policy_revision','1') ON CONFLICT(key) DO NOTHING", nativeSettings, nil, nil},
		{nativeSettings, nativeSettings, nil, nil},
		{"INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO NOTHING", "INSERT INTO settings(`key`,value) VALUES(?,?) ON DUPLICATE KEY UPDATE `key`=`key`", []any{"a", "b"}, []any{"a", "b"}},
		{"INSERT INTO t(id2,A1) VALUES(1,2) ON CONFLICT(id2) DO UPDATE SET A1=EXCLUDED.A1", "INSERT INTO t(id2,A1) VALUES(1,2) ON DUPLICATE KEY UPDATE A1=VALUES(A1)", nil, nil},
		{"INSERT INTO metering_ledger(idem_key) VALUES($1) ON CONFLICT(idem_key) DO NOTHING", "INSERT INTO metering_ledger(idem_key) VALUES(?) ON DUPLICATE KEY UPDATE idem_key=idem_key", []any{"x"}, []any{"x"}},
		{"INSERT INTO metering_balances VALUES($1,$2,$3,$4) ON CONFLICT(scope_kind, scope_id, metric_kind) DO UPDATE SET balance_units=balance_units+excluded.balance_units", "INSERT INTO metering_balances VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE balance_units=balance_units+VALUES(balance_units)", []any{"user", "x", "relay_bytes", -1}, []any{"user", "x", "relay_bytes", -1}},
		{"INSERT INTO snapshot_chunk_refs(snapshot_id,chunk_key) VALUES($1,$2) ON CONFLICT(snapshot_id,chunk_key) DO NOTHING", "INSERT INTO snapshot_chunk_refs(snapshot_id,chunk_key) VALUES(?,?) ON DUPLICATE KEY UPDATE snapshot_id=snapshot_id", []any{"s", "k"}, []any{"s", "k"}},
		{"INSERT INTO snapshot_chunks(chunk_key,ref_count) VALUES($1,$2) ON CONFLICT(chunk_key) DO UPDATE SET ref_count=ref_count+excluded.ref_count", "INSERT INTO snapshot_chunks(chunk_key,ref_count) VALUES(?,?) ON DUPLICATE KEY UPDATE ref_count=ref_count+VALUES(ref_count)", []any{"k", 1}, []any{"k", 1}},
		{"SELECT 'ON CONFLICT(idem_key) DO NOTHING'", "SELECT 'ON CONFLICT(idem_key) DO NOTHING'", nil, nil},
		{"SELECT key,value FROM settings WHERE key=$1", "SELECT `key`,value FROM settings WHERE `key`=?", []any{"project"}, []any{"project"}},
		{"SELECT '$1 key',\"key\",`key` FROM settings WHERE key=$2 OR key=$1 OR key=$2", "SELECT '$1 key',\"key\",`key` FROM settings WHERE `key`=? OR `key`=? OR `key`=?", []any{"one", "two"}, []any{"two", "one", "two"}},
		{"INSERT INTO objects(kind,id,data) VALUES($1,$2,$3) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data", "INSERT INTO objects(kind,id,data) VALUES(?,?,?) ON DUPLICATE KEY UPDATE data=VALUES(data)", []any{"node", "n", []byte{0, 255}}, []any{"node", "n", []byte{0, 255}}},
		{"UPDATE settings SET value=CAST(CAST(value AS BIGINT)+1 AS TEXT) WHERE key='policy_revision'", "UPDATE settings SET value=CAST(CAST(value AS SIGNED)+1 AS CHAR) WHERE `key`='policy_revision'", nil, nil},
	} {
		q, args := mysqlStatement(tc.input, tc.args)
		if q != tc.want || !reflect.DeepEqual(args, tc.wantArgs) {
			t.Fatalf("query %q / %#v, want %q / %#v", q, args, tc.want, tc.wantArgs)
		}
	}
}

func TestMySQLConflictLimits(t *testing.T) {
	for _, stmt := range []string{
		"INSERT INTO organizations VALUES($1) ON CONFLICT(org_id) DO NOTHING",
		"INSERT INTO projects VALUES($1) ON CONFLICT(project_id) DO UPDATE SET slug=excluded.slug",
		"INSERT INTO quota_limits VALUES($1) ON CONFLICT(scope_id) DO UPDATE SET n=excluded.n WHERE n>0",
	} {
		if got, _ := mysqlStatement(stmt, []any{1}); got != stmt {
			t.Fatalf("unsupported conflict rewritten: %s", got)
		}
	}
	for _, table := range schemaTables {
		if !strings.HasSuffix(table.ddl(true)[0], " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin") {
			t.Fatal(table.name)
		}
	}
}

type mysqlProbe struct {
	mu         sync.Mutex
	queries    []string
	opens      int
	holder     *mysqlProbeConn
	lockResult *int64
	nullLock   bool
	lockError  bool
	bad        bool
}
type mysqlProbeConnector struct{ state *mysqlProbe }

func (c mysqlProbeConnector) Connect(context.Context) (driver.Conn, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.opens++
	return &mysqlProbeConn{state: c.state}, nil
}
func (c mysqlProbeConnector) Driver() driver.Driver { return mysqlProbeDriver{c.state} }

type mysqlProbeDriver struct{ state *mysqlProbe }

func (d mysqlProbeDriver) Open(string) (driver.Conn, error) {
	return mysqlProbeConnector{d.state}.Connect(context.Background())
}

type mysqlProbeConn struct{ state *mysqlProbe }

func (c *mysqlProbeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}
func (c *mysqlProbeConn) Close() error {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.holder == c {
		c.state.holder = nil
	}
	return nil
}
func (c *mysqlProbeConn) Begin() (driver.Tx, error) { return mysqlProbeTx{}, nil }
func (c *mysqlProbeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.queries = append(c.state.queries, q)
	if c.state.bad {
		return nil, driver.ErrBadConn
	}
	return driver.RowsAffected(1), nil
}
func (c *mysqlProbeConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.queries = append(c.state.queries, q)
	if c.state.bad {
		return nil, driver.ErrBadConn
	}
	var value driver.Value = int64(1)
	if strings.Contains(q, "GET_LOCK") {
		if c.state.lockError {
			return nil, errors.New("unsupported lock")
		}
		if c.state.nullLock {
			value = nil
		} else if c.state.lockResult != nil {
			value = *c.state.lockResult
		} else if c.state.holder == nil {
			c.state.holder = c
		} else if c.state.holder != c {
			value = int64(0)
		}
	}
	return &mysqlProbeRows{value: value}, nil
}

type mysqlProbeTx struct{}

func (mysqlProbeTx) Commit() error   { return nil }
func (mysqlProbeTx) Rollback() error { return nil }

type mysqlProbeRows struct {
	value driver.Value
	done  bool
}

func (*mysqlProbeRows) Columns() []string { return []string{"value"} }
func (*mysqlProbeRows) Close() error      { return nil }
func (r *mysqlProbeRows) Next(v []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	v[0] = r.value
	return nil
}

func TestMySQLStoreTransactionUsesDialectAndPinnedConnection(t *testing.T) {
	p := &mysqlProbe{}
	pool := sql.OpenDB(mysqlProbeConnector{p})
	pool.SetMaxIdleConns(0)
	conn, err := pool.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	db := &storeDB{pool: pool, conn: conn, mysql: true}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec("INSERT INTO settings(key,value) VALUES($1,$2)", "a", "b"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", "a").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if p.queries[0] != "INSERT INTO settings(`key`,value) VALUES(?,?)" || p.queries[1] != "SELECT value FROM settings WHERE `key`=?" {
		t.Fatal(p.queries)
	}
	p.bad = true
	if _, err = db.Exec("DELETE FROM objects"); err == nil {
		t.Fatal("lost connection accepted write")
	}
	if _, err = db.Begin(); err == nil {
		t.Fatal("transaction recovered a connection without its lock")
	}
	if err = db.QueryRow("SELECT 1").Scan(&n); err == nil {
		t.Fatal("read recovered a connection without its lock")
	}
	if _, err = db.Exec("DELETE FROM objects"); err == nil {
		t.Fatal("lost connection replaced")
	}
	if p.opens != 1 {
		t.Fatalf("opened %d physical connections", p.opens)
	}
}

func TestMySQLWriterLockRequiresRealSecondSessionExclusion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		forced *int64
		wantOK bool
	}{{"exclusive", nil, true}, {"no-op", ptrInt64(1), false}, {"busy", ptrInt64(0), false}, {"null", nil, false}, {"unsupported", nil, false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &mysqlProbe{lockResult: tc.forced, nullLock: tc.name == "null", lockError: tc.name == "unsupported"}
			pool := sql.OpenDB(mysqlProbeConnector{p})
			pool.SetMaxIdleConns(0)
			defer pool.Close()
			conn, err := pool.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			err = acquireMySQLWriter(context.Background(), pool, conn, "control")
			if (err == nil) != tc.wantOK {
				t.Fatalf("lock result %v", err)
			}
			if tc.wantOK && p.opens != 2 {
				t.Fatalf("exclusion did not use a second physical connection: %d", p.opens)
			}
		})
	}
	if mysqlWriterName("control") == mysqlWriterName("other") || len(mysqlWriterName(strings.Repeat("x", 100))) > 64 {
		t.Fatal("invalid database-scoped lock names")
	}
}
func ptrInt64(v int64) *int64 { return &v }
