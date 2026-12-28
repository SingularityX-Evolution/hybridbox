package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/testutil/pgtest"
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
func TestUnsupportedDatabaseNeverFallsBack(t *testing.T) {
	for _, driver := range []string{"mysql", "mysql2", "MySQL", "unknown"} {
		t.Run(driver, func(t *testing.T) {
			dsn := driver + "://user:never-print-this@localhost/db"
			path := configFile(t, DatabaseConfig{Driver: driver, Password: "never-print-this"})
			for _, config := range []string{path, dsn} {
				state := filepath.Join(t.TempDir(), "state")
				if st, err := openConfiguredStore(state, config); err != errDatabaseDriver {
					if st != nil {
						_ = st.close()
					}
					t.Fatalf("unexpected database open result: %v", err)
				}
				if _, err := os.Stat(state); !os.IsNotExist(err) {
					t.Fatal("unexpected local state directory")
				}
				if _, err := CheckDatabase(t.Context(), config); err != errDatabaseDriver {
					t.Fatal("database check", err)
				}
				target := configFile(t, DatabaseConfig{Driver: "postgresql", Host: "db.example", Port: 5432, User: "u", Password: "p", Database: "db", SSLMode: "verify-full"})
				if err := validateTransferSource(state, config, target); err != errDatabaseDriver {
					t.Fatal("migration source", err)
				}
				if err := validateTransferSource(state, "", config); err != errDatabaseDriver {
					t.Fatal("migration target", err)
				}
			}
			if _, err := NewSupervisor(t.Context(), Config{DatabaseConfigFile: dsn}); err != errDatabaseDriver {
				t.Fatal("supervisor accepted DSN", err)
			}
			if _, err := openStore(dsn); err != errDatabaseDriver {
				t.Fatal("DSN treated as a local directory", err)
			}
		})
	}
}

func TestDatabasePathPatterns(t *testing.T) {
	for _, path := range []string{
		"name@tcp(server)/db", "name@TCP4(server)/db", "name@Tcp6(server)/db",
		"name@Unix(/tmp/db)/db", "name@UNIXGRAM(/tmp/db)/db", "name@(server)/db",
		"dir/user:private-value@host/db", "local?key=private-value",
		"HOST=server", "port=5432", "User=admin", "password=private-value",
		"prefix PASSFILE=private-value", "prefix\tdbname=db", "prefix\nSslMode=disable",
	} {
		if CheckDatabasePath(path) != errDatabaseDriver {
			t.Fatal("connection string accepted as a path")
		}
	}
	for _, path := range []string{"", "workspace@2", "dir:name/workspace@2", "user@host/data", "myhost=server"} {
		if err := CheckDatabasePath(path); err != nil {
			t.Fatalf("ordinary path %q rejected: %v", path, err)
		}
	}
	st, err := openStore(filepath.Join(t.TempDir(), "workspace@2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
}

func TestDatabasePathsRejectConnectionStringsBeforeIO(t *testing.T) {
	t.Chdir(t.TempDir())
	for i, dsn := range []string{
		"user:private-value@tcp(127.0.0.1:3306)/db?tls=true",
		"user:private-value@tcp(127.0.0.1:3306)/db",
		"user:private-value@unix(/tmp/mysql.sock)/db",
		"MYSQL://user:private-value@localhost/db",
		"host=127.0.0.1 user=admin password=private-value dbname=db",
	} {
		rejected := func(operation string, err error) {
			t.Helper()
			if err != errDatabaseDriver || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("case %d: %s did not reject the connection string safely", i, operation)
			}
		}
		_, err := openStore(dsn)
		rejected("openStore", err)
		_, err = openConfiguredStore("state", dsn)
		rejected("openConfiguredStore", err)
		_, err = CheckDatabase(t.Context(), dsn)
		rejected("db-check", err)
		for _, cfg := range []Config{{StateDir: dsn}, {StateDir: "state", DatabaseConfigFile: dsn}} {
			_, err = New(cfg)
			rejected("New", err)
			_, err = NewSupervisor(t.Context(), cfg)
			rejected("NewSupervisor", err)
		}
		rejected("backup state", BackupState(dsn, "backup"))
		rejected("backup destination", BackupState("state", dsn))
		_, err = ExportDatabase(dsn, "", "backup")
		rejected("export state", err)
		_, err = ExportDatabase("state", dsn, "backup")
		rejected("export config", err)
		_, err = ExportDatabase("state", "", dsn)
		rejected("export destination", err)
		for _, tc := range []struct{ state, source, target string }{
			{dsn, "", "target.json"}, {"state", dsn, "target.json"}, {"state", "", dsn},
		} {
			_, err = MigrateConfiguredDatabase(tc.state, tc.source, tc.target, "backup")
			rejected("db-migrate", err)
			_, err = VerifyConfiguredDatabase(tc.state, tc.source, tc.target)
			rejected("db-verify", err)
		}
		_, err = MigrateDatabase("state", "target.json", dsn)
		rejected("migration destination", err)
		_, err = VerifyBackup(dsn)
		rejected("verify backup", err)
		_, err = RestoreDatabaseToSQLite("backup", dsn)
		rejected("restore", err)
		if files, err := os.ReadDir("."); err != nil || len(files) != 0 {
			t.Fatalf("case %d: rejected connection string left files or directories", i)
		}
	}
}

func TestDatabasePathErrorsOmitInput(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "private-value")
	_, configErr := readDatabaseConfig(missing)
	_, exportErr := ExportDatabase(missing, "", "backup")
	for _, err := range []error{configErr, exportErr, BackupState(missing, "backup")} {
		if err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatal("expected a path-free diagnostic")
		}
	}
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

// The legacy file entry point requires explicit consent for a dedicated empty
// database. The DSN entry point creates and drops private databases instead.
func TestPostgresMigrationContract(t *testing.T) {
	config := os.Getenv("SBX_TEST_DATABASE_CONFIG")
	isolated := os.Getenv("POSTGRES_DSN") != ""
	if isolated {
		config = pgtest.New(t)
	} else if config == "" || os.Getenv("SBX_TEST_DATABASE_EMPTY") != "1" {
		t.Skip("requires POSTGRES_DSN or SBX_TEST_DATABASE_CONFIG with SBX_TEST_DATABASE_EMPTY=1")
	}
	check, err := CheckDatabase(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if !check.SingleWriterVerified || !check.ContractVerified || !check.EmptyTarget {
		t.Fatal("database contract not verified")
	}
	target, err := openPostgres(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if err = targetEmpty(target.db); err != nil {
		_ = target.close()
		t.Fatal("requires empty test database", err)
	}
	if other, err := openPostgres(context.Background(), config); err == nil {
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
	f, _ := newSnapshotFixture(t, "operator", 8, 1024)
	f.cfg.DefaultQuota = protocol.QuotaSpec{MaxActiveVCPU: 20}
	restartTenant(t, f)
	mgr := f.s.snapshots.(*snapshotManagerImpl)
	n, device := f.readyNode()
	op := f.create(n, "pg-vm", f.bob, "pg-create")
	status, raw := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: op.ID, State: "succeeded",
			Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-pg"},
		}},
	})
	decode[protocol.ReportReceipt](t, status, raw, 200)
	tenantCall(t, f, f.alice, "poc", "POST", "/v1/metering/adjustments", map[string]any{
		"subject": "bob", "metric_kind": "vcpu_seconds", "delta": 17, "reason": "correction",
	}, 201)
	status, raw = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+op.SandboxID+"/snapshots", "pg-snapshot", protocol.SnapshotCreateRequest{Name: "portable"})
	snap := decode[snapshotCreateResponse](t, status, raw, 202)
	status, opened, raw, _ := openAttemptViaNode(t, f, device, snap.Operation.ID)
	if status != 200 {
		t.Fatal(status, string(raw))
	}
	prefix, err := mgr.chunkKeyPrefix("poc")
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	chunk := protocol.SnapshotChunkRef{ChunkKey: prefix + digest, CipherSHA256: digest, PlainSHA256: strings.Repeat("b", 64), SizeBytes: 64}
	if code, data := presignChunkViaNode(t, f, device, snap.Operation.ID, chunk.ChunkKey, chunk.SizeBytes); code != 200 {
		t.Fatal(code, string(data))
	}
	result := stageManifestViaNode(t, f, device, snap.Operation.ID, opened, -1, []protocol.SnapshotChunkRef{chunk})
	mustCommitAttemptViaNode(t, f, device, snap.Operation.ID, opened, result)
	if _, err := f.s.store.db.Exec(setQuotaSQL, "project", "poc", 10, 20, 40960, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.store.db.Exec(sqlUpsertSnapshotQuotaLimit, "project", "poc", 8, 1024, 1); err != nil {
		t.Fatal(err)
	}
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
	stillEmpty, err := openPostgres(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if err = targetEmpty(stillEmpty.db); err != nil {
		_ = stillEmpty.close()
		t.Fatal("rejected startup changed target data", err)
	}
	_ = stillEmpty.close()
	if isolated {
		config = pgtest.New(t)
	}
	backup := filepath.Join(t.TempDir(), "migration")
	manifest, err := MigrateDatabase(f.cfg.StateDir, config, backup)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SourceDriver != "postgres" || manifest.Counts["objects/future-kind"] != 3 {
		t.Fatal("migration lost exact keys or actual driver")
	}
	for _, table := range schemaTables {
		if manifest.Counts[table.name] == 0 {
			t.Fatalf("migration fixture did not exercise %s", table.name)
		}
	}
	t.Cleanup(func() {
		f.http.Close()
		_ = f.s.Close()
		if isolated {
			return
		}
		st, err := openPostgres(context.Background(), config)
		if err != nil {
			t.Error("test data cleanup failed", err)
			return
		}
		defer st.close()
		tables := []string{"objects", "enrollments", "idempotency", "settings", "audit", "control_identity"}
		for _, table := range schemaTables {
			tables = append(tables, table.name)
		}
		for _, table := range tables {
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
	dump, err := readDump(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := makeManifest(dump, f.cfg.StateDir, "postgres")
	if err != nil || !sameManifest(manifest, reopened) {
		t.Fatal("reopened database changed migrated data", err)
	}
	status, raw = f.request(f.client, f.bob, "GET", "/v1/snapshots/"+snap.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, status, raw, 200); got.State != protocol.SnapshotStateReady || got.ChunkCount != 1 {
		t.Fatal("migrated snapshot missing")
	}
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
	pg, err := ExportDatabase(f.cfg.StateDir, config, exported)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.StateDir = filepath.Join(t.TempDir(), "pg-rollback")
	if _, err = RestoreDatabaseToSQLite(exported, f.cfg.StateDir); err != nil {
		t.Fatal(err)
	}
	f.cfg.DatabaseConfigFile = ""
	f.start()
	recovered, err := readDump(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	local, err := makeManifest(recovered, f.cfg.StateDir, "sqlite")
	if err != nil || !sameManifest(pg, local) {
		t.Fatal("reopened SQLite state differs from PostgreSQL export", err)
	}
	t.Logf("round trip verified %d schema tables, %d identities, audit %d -> %d", len(recovered.Tables), len(local.IdentitySHA256), previousAudit, nextAudit)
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
	target.Driver = "postgresql"
	target.Host = "another.example"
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

// Exercise remote manifest and identity semantics using a local fixture.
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
	target.db.postgres = true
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
	if actual.SourceDriver != "postgres" || !sameManifest(m, actual) || actual.Counts["objects/future"] != 2 {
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
