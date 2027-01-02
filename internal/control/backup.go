package control

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Backup creates a consistent SQLite snapshot or portable cloud database export,
// including the original identity keys.
// The destination must not exist; incomplete failures are retained for diagnosis
// and must not be used for restore. Backups contain secrets and stay mode 0700.
func (s *Server) Backup(destination string) error {
	if err := CheckDatabasePath(destination); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store.db.cloud() {
		_, err := exportStore(s.store, s.cfg.StateDir, destination)
		return err
	}
	d, err := readDump(s.store.db)
	if err != nil {
		return rollbackFailure("control", "state_unreadable")
	}
	if err = checkPortable(d); err != nil {
		return err
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if err = os.Mkdir(abs, 0700); err != nil {
		return fmt.Errorf("backup destination must be new: %w", err)
	}
	if _, err = s.store.db.Exec("VACUUM INTO ?", filepath.Join(abs, "control.sqlite")); err != nil {
		return err
	}
	if err = os.Chmod(filepath.Join(abs, "control.sqlite"), 0600); err != nil {
		return err
	}
	for _, name := range []string{"ca.pem", "ca-key.pem", "server.pem", "server-key.pem", "grant-key.pem"} {
		raw, e := os.ReadFile(filepath.Join(s.cfg.StateDir, name))
		if e != nil {
			return e
		}
		if e = writePrivate(filepath.Join(abs, name), raw); e != nil {
			return e
		}
	}
	return writePrivate(filepath.Join(abs, "BACKUP_COMPLETE"), []byte("hybridbox control backup v1\n"))
}

// BackupState performs an offline backup and refuses a live control state lock.
func BackupState(state, destination string) error {
	if err := checkDatabasePaths(state, destination); err != nil {
		return err
	}
	if err := requireSQLiteState(state); err != nil {
		return err
	}
	st, err := openRollbackStore(state, "")
	if err != nil {
		return err
	}
	defer st.close()
	s := &Server{cfg: Config{StateDir: state}, store: st, now: time.Now}
	return s.Backup(destination)
}
