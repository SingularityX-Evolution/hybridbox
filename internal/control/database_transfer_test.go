package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func configFile(t *testing.T, c DatabaseConfig) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "database.json")
	raw, _ := json.Marshal(c)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestDatabaseConfigRejectsInsecureOrPublicSecrets(t *testing.T) {
	c := DatabaseConfig{Driver: "postgres", Host: "database.example", Port: 4000, Database: "sandbox", User: "sandbox", Password: "never-print-this", SSLMode: "verify-full", ConnectTimeoutSeconds: 10}
	p := configFile(t, c)
	if _, err := readDatabaseConfig(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readDatabaseConfig(p); err == nil {
		t.Fatal("public credentials accepted")
	}
	for _, mode := range []string{"disable", "require", "verify-ca", "prefer"} {
		c.SSLMode = mode
		if _, err := readDatabaseConfig(configFile(t, c)); err == nil {
			t.Fatalf("accepted insecure mode %s", mode)
		}
	}
	c.AllowInsecureLoopbackTest = true
	c.SSLMode = "disable"
	if _, err := readDatabaseConfig(configFile(t, c)); err == nil {
		t.Fatal("remote insecure test accepted")
	}
	c.Host = "127.0.0.1"
	if _, err := readDatabaseConfig(configFile(t, c)); err != nil {
		t.Fatal(err)
	}
	c.Host = "localhost"
	if _, err := readDatabaseConfig(configFile(t, c)); err == nil {
		t.Fatal("DNS-based insecure endpoint accepted")
	}
	for _, raw := range []string{`{"password":"never-print-this",bad}`, `{"unexpected":"never-print-this"}`} {
		p = filepath.Join(t.TempDir(), "bad.json")
		_ = os.WriteFile(p, []byte(raw), 0600)
		_, err := readDatabaseConfig(p)
		if err == nil || strings.Contains(err.Error(), "never-print-this") {
			t.Fatalf("unsafe parse error: %v", err)
		}
	}
}

func TestPortableDatabaseBackupAndRecoveryPreserveIdentities(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	op := f.create(n, "portable-vm", f.bob, "portable-create")
	// Future/unknown object kinds must survive unchanged, not disappear because a
	// migration enumerates only known models. Binary JSON bytes are hashed exactly.
	if err := put(f.s.store.db, "future-kind", "preserve", map[string]any{"generation": 17, "token": "private"}); err != nil {
		t.Fatal(err)
	}
	if err := bumpPolicy(f.s.store.db); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "backup")
	if _, err := ExportDatabase(f.cfg.StateDir, "", destination); err == nil {
		t.Fatal("live source exported without writer lock")
	}
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := ExportDatabase(f.cfg.StateDir, "", destination)
	if err != nil {
		t.Fatal(err)
	}
	if m.Counts["objects/future-kind"] != 1 || m.Counts["idempotency"] == 0 || m.Counts["enrollments"] == 0 || m.Counts["audit"] == 0 || len(m.IdentitySHA256) != 5 || m.TrustDomain["project"] != "poc" {
		t.Fatalf("incomplete manifest: %+v", m)
	}
	if _, err = VerifyBackup(destination); err != nil {
		t.Fatal(err)
	}
	if _, err = ExportDatabase(f.cfg.StateDir, "", destination); err == nil {
		t.Fatal("backup overwrote existing destination")
	}
	restored := filepath.Join(t.TempDir(), "restored")
	got, err := RestoreDatabaseToSQLite(destination, restored)
	if err != nil {
		t.Fatal(err)
	}
	if !sameManifest(m, got) {
		t.Fatal("restore manifest changed")
	}
	cfg := f.cfg
	cfg.StateDir = restored
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	actual, err := get[protocol.Operation](s.store.db, "operation", op.ID)
	if err != nil || actual.ID != op.ID {
		t.Fatal("operation identity lost", err)
	}
	sb, err := get[protocol.Sandbox](s.store.db, "sandbox", op.SandboxID)
	if err != nil || sb.NodeID != n.ID {
		t.Fatal("sandbox assignment lost", err)
	}
	if s.publicKey() != f.s.publicKey() {
		t.Fatal("grant key changed")
	}
	var revision string
	if err = s.store.db.QueryRow("SELECT value FROM settings WHERE key='policy_revision'").Scan(&revision); err != nil || revision != "2" {
		t.Fatal("policy revision lost", revision, err)
	}
	var oldSeq, newSeq int64
	if err = s.store.db.QueryRow("SELECT MAX(seq) FROM audit").Scan(&oldSeq); err != nil {
		t.Fatal(err)
	}
	if err = s.audit(s.store.db, "alice", "restored", "test"); err != nil {
		t.Fatal(err)
	}
	if err = s.store.db.QueryRow("SELECT MAX(seq) FROM audit").Scan(&newSeq); err != nil || newSeq != oldSeq+1 {
		t.Fatal("audit sequence did not continue", err)
	}
	if _, err = RestoreDatabaseToSQLite(destination, restored); err == nil {
		t.Fatal("restore overwrote existing state")
	}
	if _, err = os.Stat(filepath.Join(f.cfg.StateDir, "control.sqlite")); err != nil {
		t.Fatal("source removed", err)
	}
}
func TestPortableBackupRejectsIncompleteAndTamperedContent(t *testing.T) {
	f := newFixture(t, "operator")
	f.http.Close()
	_ = f.s.Close()
	for _, name := range []string{"database.json", "ca.pem", "BACKUP_COMPLETE"} {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "backup")
			if _, err := ExportDatabase(f.cfg.StateDir, "", dest); err != nil {
				t.Fatal(err)
			}
			if name == "BACKUP_COMPLETE" {
				_ = os.Remove(filepath.Join(dest, name))
			} else {
				_ = os.WriteFile(filepath.Join(dest, name), []byte("tampered"), 0600)
			}
			if _, err := VerifyBackup(dest); err == nil {
				t.Fatal("invalid backup accepted")
			}
			target := filepath.Join(t.TempDir(), "restore")
			if _, err := RestoreDatabaseToSQLite(dest, target); err == nil {
				t.Fatal("invalid backup restored")
			}
			if _, err := os.Stat(target); !os.IsNotExist(err) {
				t.Fatal("invalid backup modified destination")
			}
		})
	}
}
func TestImportRejectsExistingStateAndRollsBackPartialRows(t *testing.T) {
	source, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	if err = put(source.db, "node", "same", map[string]string{"id": "same"}); err != nil {
		t.Fatal(err)
	}
	d, err := readDump(source.db)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := source.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = importDump(tx, d); err == nil {
		t.Fatal("existing target overwritten")
	}
	_ = tx.Rollback()
	target, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
	d.Objects = append(d.Objects, d.Objects[0])
	tx, err = target.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = importDump(tx, d); err == nil {
		t.Fatal("duplicate key accepted")
	}
	_ = tx.Rollback()
	var count int
	if err = target.db.QueryRow("SELECT COUNT(*) FROM objects").Scan(&count); err != nil || count != 0 {
		t.Fatal("failed import left partial records", err)
	}
}

// Opt-in integration suite. Use ONLY a dedicated empty PostgreSQL-compatible
// test database. Schema remains; all records created by this test are removed.
// This test is not evidence of other PostgreSQL dialect compatibility unless run against it.
func TestPostgresMigrationContract(t *testing.T) {
	runCloudMigrationContract(t, "postgres", "SBX_TEST_DATABASE_CONFIG")
}

func TestMySQLMigrationContract(t *testing.T) {
	runCloudMigrationContract(t, "mysql", "SBX_TEST_MYSQL_DATABASE_CONFIG")
}

func runCloudMigrationContract(t *testing.T, driver, configEnv string) {
	t.Helper()
	config := os.Getenv(configEnv)
	if config == "" || os.Getenv("SBX_TEST_DATABASE_EMPTY") != "1" {
		t.Skip("requires explicit " + configEnv + " and SBX_TEST_DATABASE_EMPTY=1 for a dedicated empty test database")
	}
	cfg, err := readDatabaseConfig(config)
	if err != nil || cfg.Driver != driver {
		t.Fatal("dedicated test database driver mismatch", err)
	}
	check, err := CheckDatabase(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if !check.SingleWriterVerified || !check.ContractVerified || !check.EmptyTarget {
		t.Fatal("database contract not verified")
	}
	target, err := openCloudStore(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if err = targetEmpty(target.db); err != nil {
		_ = target.close()
		t.Fatal("requires empty test database", err)
	}
	if other, err := openCloudStore(context.Background(), config); err == nil {
		_ = other.close()
		_ = target.close()
		t.Fatal("two remote writers admitted")
	}
	// Connection loss must leave this store unusable; a pooled replacement must
	// never bypass the lost advisory lock.
	_ = target.db.conn.Close()
	if _, err = target.db.Exec("UPDATE settings SET value='8' WHERE key='policy_revision'"); err == nil {
		t.Fatal("closed pinned connection silently replaced")
	}
	_ = target.close()
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	op := f.create(n, "pg-vm", f.bob, "pg-create")
	// Preserve opaque bytes, Unicode, quoting, case, and trailing spaces through
	// the real wire driver and its parameter interpolation, not only JSON models.
	for _, id := range []string{"Case", "case", "Case "} {
		raw := []byte("{\n  \"future\": \"量化 ' \\\\ \\\"\", \"generation\": 17\n}")
		if _, err = f.s.store.db.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3)", "future-kind", id, raw); err != nil {
			t.Fatal(err)
		}
	}
	f.http.Close()
	_ = f.s.Close()
	// Reject accidental empty-cloud startup before persisting any trust-domain
	// settings; otherwise the subsequent explicit migration would be poisoned.
	accidental := f.cfg
	accidental.DatabaseConfigFile = config
	if server, err := New(accidental); err == nil {
		_ = server.Close()
		t.Fatal("existing SQLite controller adopted an empty remote database")
	}
	stillEmpty, err := openCloudStore(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if err = targetEmpty(stillEmpty.db); err != nil {
		_ = stillEmpty.close()
		t.Fatal("rejected startup changed target data", err)
	}
	_ = stillEmpty.close()
	backup := filepath.Join(t.TempDir(), "migration")
	manifest, err := MigrateDatabase(f.cfg.StateDir, config, backup)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SourceDriver != driver || manifest.Counts["objects/future-kind"] != 3 {
		t.Fatal("migration lost exact keys or actual driver")
	}
	t.Cleanup(func() {
		f.http.Close()
		_ = f.s.Close()
		st, err := openCloudStore(context.Background(), config)
		if err != nil {
			t.Error("test data cleanup failed", err)
			return
		}
		defer st.close()
		for _, table := range []string{"objects", "enrollments", "idempotency", "settings", "audit", "control_identity"} {
			if _, err = st.db.Exec("DELETE FROM " + table); err != nil {
				t.Error(err)
			}
		}
		_, err = st.db.Exec("INSERT INTO settings(key,value) VALUES('policy_revision','1')")
		if err != nil {
			t.Error(err)
		}
	})
	populatedCheck, err := CheckDatabase(context.Background(), config)
	if err != nil || !populatedCheck.ContractVerified || populatedCheck.EmptyTarget {
		t.Fatal("populated healthy target reported empty", err)
	}
	verified, err := VerifyDatabase(f.cfg.StateDir, config)
	if err != nil || !sameManifest(manifest, verified) {
		t.Fatal("migration verify failed", err)
	}
	if _, err = MigrateDatabase(f.cfg.StateDir, config, filepath.Join(t.TempDir(), "overwrite")); err == nil {
		t.Fatal("populated PG database overwritten")
	}
	f.cfg.DatabaseConfigFile = config
	f.start()
	actual, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || actual.ID != op.ID {
		t.Fatal("migrated operation lost", err)
	}
	// A migrated control process must perform its normal multi-table lifecycle
	// transaction, continuing audit IDs and idempotency on the same writer.
	var previousAudit int64
	if err = f.s.store.db.QueryRow("SELECT MAX(seq) FROM audit").Scan(&previousAudit); err != nil {
		t.Fatal(err)
	}
	resumed := f.create(n, "resumed-vm", f.bob, "resumed-create")
	if resumed.ID == op.ID {
		t.Fatal("new control operation reused migrated identity")
	}
	var nextAudit int64
	if err = f.s.store.db.QueryRow("SELECT MAX(seq) FROM audit").Scan(&nextAudit); err != nil || nextAudit <= previousAudit {
		t.Fatal("migrated audit sequence failed to continue", err)
	}
	f.http.Close()
	_ = f.s.Close()
	exported := filepath.Join(t.TempDir(), "pg-export")
	if _, err = ExportDatabase(f.cfg.StateDir, config, exported); err != nil {
		t.Fatal(err)
	}
	if _, err = RestoreDatabaseToSQLite(exported, filepath.Join(t.TempDir(), "pg-rollback")); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedRestoreCannotStartOrExport(t *testing.T) {
	f := newFixture(t, "operator")
	// Model an interrupted transaction after old identity files have been copied:
	// the SQL inventory is empty but the trusted CA/grant/server keys are valid.
	state := t.TempDir()
	if err := writePrivate(filepath.Join(state, "RESTORE_IN_PROGRESS"), []byte("pending\n")); err != nil {
		t.Fatal(err)
	}
	st, err := openSQLiteStore(state, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.close()
	for _, name := range identityFiles {
		raw, err := os.ReadFile(filepath.Join(f.cfg.StateDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = writePrivate(filepath.Join(state, name), raw); err != nil {
			t.Fatal(err)
		}
	}
	cfg := f.cfg
	cfg.StateDir = state
	if s, err := New(cfg); err == nil {
		_ = s.Close()
		t.Fatal("incomplete restored state started with empty inventory")
	}
	if s, err := openConfiguredStore(state, "unused-config"); err == nil {
		_ = s.close()
		t.Fatal("PG startup bypassed restore guard")
	} else if !strings.Contains(err.Error(), "restore is incomplete") {
		t.Fatal("PG startup did not check local restore guard first", err)
	}
	if _, err := ExportDatabase(state, "", filepath.Join(t.TempDir(), "export")); err == nil {
		t.Fatal("incomplete state exported as authoritative")
	}
	// A completion marker alone cannot override a still-present guard.
	if err = writePrivate(filepath.Join(state, "RESTORE_COMPLETE"), []byte("pending\n")); err != nil {
		t.Fatal(err)
	}
	if s, err := New(cfg); err == nil {
		_ = s.Close()
		t.Fatal("completion marker bypassed interrupted restore guard")
	}
}

func TestConfiguredTransferSourceDoesNotFallBackToStaleSQLite(t *testing.T) {
	source := DatabaseConfig{Driver: "postgres", Host: "pg.example", Port: 4000, Database: "old", User: "u", Password: "secret", SSLMode: "verify-full"}
	target := source
	target.Driver = "mysql"
	target.Host = "mysql.example"
	target.Database = "new"
	state := t.TempDir()
	sourceFile, targetFile := configFile(t, source), configFile(t, target)
	if err := validateTransferSource(state, sourceFile, targetFile); err != nil {
		t.Fatal("cloud transfer incorrectly depends on local SQLite", err)
	}
	if err := validateTransferSource(state, "", targetFile); err == nil {
		t.Fatal("missing SQLite silently created as source")
	}
	same := source
	same.Host = "PG.EXAMPLE."
	same.User = "another-user"
	if err := validateTransferSource(state, sourceFile, configFile(t, same)); err == nil {
		t.Fatal("same source accepted under another user/host spelling")
	}
	if _, err := MigrateConfiguredDatabase(state, sourceFile, sourceFile, filepath.Join(state, "backup")); err == nil {
		t.Fatal("same database migration accepted")
	}
	if _, err := os.Stat(filepath.Join(state, "backup")); !os.IsNotExist(err) {
		t.Fatal("same database migration touched backup")
	}
}

// SQLite hosts this contract fixture; it proves dialect-boundary dump/import
// and identity semantics only, not MySQL server wire compatibility.
func TestConfiguredTransferManifestAndOpaqueRowsContract(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	f.create(n, "preserved", f.bob, "preserved")
	if err := put(f.s.store.db, "future", "Case ", map[string]any{"unicode": "量化", "generation": 77}); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "future", "case", map[string]any{"unknown": true}); err != nil {
		t.Fatal(err)
	}
	dump, err := readDump(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	target, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
	target.db.mysql = true
	if _, err = target.db.Exec("CREATE TABLE control_identity(name TEXT PRIMARY KEY,sha256 TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	tx, err := target.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = importDump(tx, dump); err != nil {
		t.Fatal(err)
	}
	m, err := makeManifest(dump, f.cfg.StateDir, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	for name, digest := range m.IdentitySHA256 {
		if _, err = tx.Exec("INSERT INTO control_identity(name,sha256) VALUES($1,$2)", name, digest); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	f.s.store.db.postgres = true
	actual, err := compareStores(f.s.store, target, f.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if actual.SourceDriver != "mysql" || !sameManifest(m, actual) || actual.Counts["objects/future"] != 2 {
		t.Fatalf("transfer lost opaque rows or driver: %+v", actual)
	}
	exported, err := exportStore(f.s.store, f.cfg.StateDir, filepath.Join(t.TempDir(), "pg-export"))
	if err != nil {
		t.Fatal(err)
	}
	if exported.SourceDriver != "postgres" {
		t.Fatal("export did not retain actual source driver")
	}
	if _, err = target.db.Exec("UPDATE control_identity SET sha256=$1 WHERE name=$2", "changed", "ca.pem"); err != nil {
		t.Fatal(err)
	}
	if _, err = compareStores(f.s.store, target, f.cfg.StateDir); err == nil {
		t.Fatal("changed target CA identity accepted")
	}
}
