package control

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
)

// The normal startup path initializes missing tables and settings. A
// downgrade check must never repair its own evidence or open an empty DB.
func openRollbackStore(state, config string) (*store, error) {
	if err := checkDatabasePaths(state, config); err != nil {
		return nil, err
	}
	if err := checkRestoreComplete(state); err != nil {
		return nil, err
	}
	var cfg DatabaseConfig
	var err error
	if config != "" {
		cfg, err = readDatabaseConfig(config)
		if err != nil {
			return nil, err
		}
	}
	fail := rollbackFailure("control", "state_unreadable")
	info, err := os.Lstat(state)
	if err != nil || !info.IsDir() {
		return nil, fail
	}
	lock, err := os.OpenFile(filepath.Join(state, "control.lock"), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fail
	}
	st := &store{lock: lock}
	success := false
	defer func() {
		if !success {
			_ = st.close()
		}
	}()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, rollbackFailure("control", "lock_busy")
	}
	if err = checkRestoreComplete(state); err != nil {
		return nil, err
	}
	if config == "" {
		path, e := filepath.Abs(filepath.Join(state, "control.sqlite"))
		if e != nil {
			return nil, fail
		}
		info, e = os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() {
			return nil, fail
		}
		uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw"}
		pool, e := sql.Open("sqlite", uri.String())
		if e != nil {
			return nil, fail
		}
		pool.SetMaxOpenConns(1)
		st.db = &storeDB{pool: pool}
		var version int
		if pool.QueryRow("PRAGMA user_version").Scan(&version) != nil || version != schemaVersion {
			return nil, fail
		}
	} else {
		pg, e := connectPostgres(context.Background(), cfg, nil, false)
		if e != nil {
			return nil, fail
		}
		st.db = pg.db
		var lo, hi, n int
		if st.db.QueryRow("SELECT MIN(version),MAX(version),COUNT(*) FROM control_schema").Scan(&lo, &hi, &n) != nil || lo != schemaVersion || hi != schemaVersion || n != 1 {
			return nil, fail
		}
	}
	if revision, e := policyRevision(st.db); e != nil || revision < 1 || validateTables(st.db, schemaTables) != nil {
		return nil, fail
	}
	success = true
	return st, nil
}
