package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"
)

// A single control process serializes state transitions. SQL transactions make
// each operation, its desired state and its retry response atomic. Cloud stores
// add a database-wide session lock; SQLite uses a local exclusive file lock.
type store struct {
	db   *storeDB
	lock *os.File
}

func (s *store) close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return err
}

// Cloud database operations use the same physical session that owns the global
// writer lock. A broken connection is never silently replaced under a writer.
type storeDB struct {
	pool     *sql.DB
	conn     *sql.Conn
	postgres bool
	mysql    bool
}

func (d *storeDB) cloud() bool { return d.postgres || d.mysql }
func (d *storeDB) driverName() string {
	if d.mysql {
		return "mysql"
	}
	if d.postgres {
		return "postgres"
	}
	return "sqlite"
}
func (d *storeDB) statement(q string, args []any) (string, []any) {
	if d.mysql {
		return mysqlStatement(q, args)
	}
	return q, args
}

func (d *storeDB) QueryRow(q string, args ...any) *sql.Row {
	q, args = d.statement(q, args)
	if d.conn != nil {
		return d.conn.QueryRowContext(context.Background(), q, args...)
	}
	return d.pool.QueryRow(q, args...)
}
func (d *storeDB) Query(q string, args ...any) (*sql.Rows, error) {
	q, args = d.statement(q, args)
	if d.conn != nil {
		return d.conn.QueryContext(context.Background(), q, args...)
	}
	return d.pool.Query(q, args...)
}
func (d *storeDB) Exec(q string, args ...any) (sql.Result, error) {
	q, args = d.statement(q, args)
	if d.conn != nil {
		return d.conn.ExecContext(context.Background(), q, args...)
	}
	return d.pool.Exec(q, args...)
}
func (d *storeDB) Begin() (*storeTx, error) {
	var tx *sql.Tx
	var err error
	if d.conn != nil {
		tx, err = d.conn.BeginTx(context.Background(), nil)
	} else {
		tx, err = d.pool.Begin()
	}
	if err != nil {
		return nil, err
	}
	return &storeTx{tx: tx, db: d}, nil
}

// Every transaction uses the same dialect boundary as direct store calls.
// Exposing only wrapped Query/Exec methods prevents MySQL statements from
// accidentally bypassing placeholder and reserved-identifier handling.
type storeTx struct {
	tx *sql.Tx
	db *storeDB
}

func (t *storeTx) Commit() error   { return t.tx.Commit() }
func (t *storeTx) Rollback() error { return t.tx.Rollback() }

func (t *storeTx) QueryRow(q string, args ...any) *sql.Row {
	q, args = t.db.statement(q, args)
	return t.tx.QueryRow(q, args...)
}
func (t *storeTx) Query(q string, args ...any) (*sql.Rows, error) {
	q, args = t.db.statement(q, args)
	return t.tx.Query(q, args...)
}
func (t *storeTx) Exec(q string, args ...any) (sql.Result, error) {
	q, args = t.db.statement(q, args)
	return t.tx.Exec(q, args...)
}
func (d *storeDB) Close() error {
	var err error
	if d.conn != nil {
		err = discardPinnedConnection(d.conn)
	}
	return errors.Join(err, d.pool.Close())
}

// A session owning the writer lock must never become an idle probe connection.
// Raw's documented ErrBadConn path physically discards the connection; ordinary
// Conn.Close would put it in the now-reusable probe pool until pool.Close runs.
func discardPinnedConnection(conn *sql.Conn) error {
	err := conn.Raw(func(any) error { return driver.ErrBadConn })
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) {
		return nil
	}
	return err
}
func openConfiguredStore(dir, configFile string) (*store, error) {
	return openConfiguredStoreChecked(context.Background(), dir, configFile, nil)
}

func openConfiguredStoreChecked(ctx context.Context, dir, configFile string, validate func(*storeDB) error) (*store, error) {
	if configFile == "" {
		return openStore(dir)
	}
	lock, err := lockState(dir)
	if err != nil {
		return nil, err
	}
	st, err := openCloudStoreChecked(ctx, configFile, validate)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	st.lock = lock
	return st, nil
}
func lockState(dir string) (*os.File, error) {
	return lockStateForRestore(dir, false)
}

// Only the offline restore path may open a directory marked incomplete. All
// normal starts, exports and migrations fail closed while this marker exists.
func lockStateForRestore(dir string, restoring bool) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "control.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("control state is already in use: %w", err)
	}
	if !restoring {
		if _, err = os.Lstat(filepath.Join(dir, "RESTORE_IN_PROGRESS")); err == nil {
			_ = f.Close()
			return nil, errors.New("control state restore is incomplete; restore the verified backup into a new directory")
		} else if !os.IsNotExist(err) {
			_ = f.Close()
			return nil, errors.New("cannot verify control restore completion")
		}
	}
	return f, nil
}

func openStore(dir string) (*store, error) {
	return openSQLiteStore(dir, false)
}
func openSQLiteStore(dir string, restoring bool) (*store, error) {
	lock, err := lockStateForRestore(dir, restoring)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = lock.Close()
		}
	}()
	file := filepath.Join(dir, "control.sqlite")
	f, e := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	_ = f.Close()
	db, e := sql.Open("sqlite", file)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	var version int
	if e = db.QueryRow("PRAGMA user_version").Scan(&version); e != nil {
		_ = db.Close()
		return nil, e
	}
	if version < 0 || version > schemaVersion {
		_ = db.Close()
		return nil, fmt.Errorf("unsupported control schema %d", version)
	}
	const schema = `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS objects(kind TEXT NOT NULL,id TEXT NOT NULL,data BLOB NOT NULL,PRIMARY KEY(kind,id));
 CREATE TABLE IF NOT EXISTS enrollments(hash TEXT PRIMARY KEY,owner TEXT NOT NULL,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS idempotency(actor TEXT NOT NULL,scope TEXT NOT NULL,key TEXT NOT NULL,request_hash TEXT NOT NULL,operation_id TEXT NOT NULL,PRIMARY KEY(actor,scope,key));
 CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 INSERT OR IGNORE INTO settings(key,value) VALUES('policy_revision','1');
 CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,time TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL);
 `
	if _, e = db.Exec(schema); e != nil {
		_ = db.Close()
		return nil, e
	}
	wrapped := &storeDB{pool: db}
	if e = migrateSchemaV2(wrapped, version); e != nil {
		_ = db.Close()
		return nil, e
	}
	success = true
	return &store{db: wrapped, lock: lock}, nil
}

type querier interface {
	QueryRow(string, ...any) *sql.Row
	Query(string, ...any) (*sql.Rows, error)
	Exec(string, ...any) (sql.Result, error)
}

// Resource IDs, OIDC subjects and project roles are meaningful only in the
// original trust domain. Reusing the same state under a different domain would
// otherwise expose old owners' resources to unrelated identities.
func (s *store) bindIdentity(cfg Config) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range map[string]string{"project": cfg.Project, "oidc_issuer": cfg.Issuer, "oidc_client": cfg.ClientID} {
		var existing string
		err := tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err = tx.Exec("INSERT INTO settings(key,value) VALUES($1,$2)", key, value); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if existing != value {
			return fmt.Errorf("control %s differs from persisted trust domain; use its original configuration", key)
		}
	}
	return tx.Commit()
}

func put(q querier, kind, id string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	_, e = q.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data", kind, id, b)
	return e
}
func get[T any](q querier, kind, id string) (T, error) {
	var v T
	var b []byte
	e := q.QueryRow("SELECT data FROM objects WHERE kind=$1 AND id=$2", kind, id).Scan(&b)
	if e == nil {
		e = json.Unmarshal(b, &v)
	}
	return v, e
}
func list[T any](q querier, kind string) ([]T, error) {
	rows, e := q.Query("SELECT data FROM objects WHERE kind=$1 ORDER BY id", kind)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]T, 0)
	for rows.Next() {
		var b []byte
		var v T
		if e = rows.Scan(&b); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(b, &v); e != nil {
			return nil, fmt.Errorf("invalid persisted %s: %w", kind, e)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type storedObject struct {
	kind, id string
	data     []byte
}

// listKinds reads a consistent inventory in one round trip. Callers retain the
// server mutex, and cloud stores still use their writer-lock session.
func listKinds(q querier, kinds ...string) ([]storedObject, error) {
	out := []storedObject{}
	if len(kinds) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(kinds))
	args := make([]any, len(kinds))
	for i, kind := range kinds {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = kind
	}
	rows, err := q.Query("SELECT kind,id,data FROM objects WHERE kind IN ("+strings.Join(placeholders, ",")+") ORDER BY kind,id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v storedObject
		if err = rows.Scan(&v.kind, &v.id, &v.data); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func decodeKind[T any](objects []storedObject, kind string) ([]T, error) {
	out := []T{}
	for _, obj := range objects {
		if obj.kind != kind {
			continue
		}
		var v T
		if err := json.Unmarshal(obj.data, &v); err != nil {
			return nil, fmt.Errorf("invalid persisted %s %s: %w", kind, obj.id, err)
		}
		out = append(out, v)
	}
	return out, nil
}
