package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

var identityFiles = []string{"ca.pem", "ca-key.pem", "server.pem", "server-key.pem", "grant-key.pem"}

type DatabaseManifest struct {
	FormatVersion  int               `json:"format_version"`
	SchemaVersion  int               `json:"schema_version"`
	CreatedAt      string            `json:"created_at"`
	SourceDriver   string            `json:"source_driver"`
	Counts         map[string]int    `json:"counts"`
	SHA256         string            `json:"sha256"`
	IdentitySHA256 map[string]string `json:"identity_sha256"`
	TrustDomain    map[string]string `json:"trust_domain"`
}
type objectRow struct {
	Kind string
	ID   string
	Data []byte
}
type enrollmentRow struct {
	Hash    string
	Owner   string
	Expires int64
	Used    int
}
type idempotencyRow struct {
	Actor       string
	Scope       string
	Key         string
	RequestHash string
	OperationID string
}
type settingRow struct {
	Key   string
	Value string
}
type auditRow struct {
	Seq    int64
	Time   string
	Actor  string
	Action string
	Target string
}
type databaseDump struct {
	Version     int                   `json:"version"`
	Objects     []objectRow           `json:"objects"`
	Enrollments []enrollmentRow       `json:"enrollments"`
	Idempotency []idempotencyRow      `json:"idempotency"`
	Settings    []settingRow          `json:"settings"`
	Audit       []auditRow            `json:"audit"`
	Tables      map[string][][]string `json:"tables,omitempty"`
}

func readDump(q querier) (databaseDump, error) {
	d := databaseDump{Version: schemaVersion, Tables: make(map[string][][]string), Objects: []objectRow{}, Enrollments: []enrollmentRow{}, Idempotency: []idempotencyRow{}, Settings: []settingRow{}, Audit: []auditRow{}}
	queries := []struct {
		query string
		scan  func(interface{ Scan(...any) error }) error
	}{
		{"SELECT kind,id,data FROM objects ORDER BY kind,id", func(r interface{ Scan(...any) error }) error {
			var v objectRow
			if err := r.Scan(&v.Kind, &v.ID, &v.Data); err != nil {
				return err
			}
			if !json.Valid(v.Data) {
				return rollbackFailure("objects", "state_unreadable")
			}
			d.Objects = append(d.Objects, v)
			return nil
		}},
		{"SELECT hash,owner,expires,used FROM enrollments ORDER BY hash", func(r interface{ Scan(...any) error }) error {
			var v enrollmentRow
			if err := r.Scan(&v.Hash, &v.Owner, &v.Expires, &v.Used); err != nil {
				return err
			}
			d.Enrollments = append(d.Enrollments, v)
			return nil
		}},
		{"SELECT actor,scope,key,request_hash,operation_id FROM idempotency ORDER BY actor,scope,key", func(r interface{ Scan(...any) error }) error {
			var v idempotencyRow
			if err := r.Scan(&v.Actor, &v.Scope, &v.Key, &v.RequestHash, &v.OperationID); err != nil {
				return err
			}
			d.Idempotency = append(d.Idempotency, v)
			return nil
		}},
		{"SELECT key,value FROM settings ORDER BY key", func(r interface{ Scan(...any) error }) error {
			var v settingRow
			if err := r.Scan(&v.Key, &v.Value); err != nil {
				return err
			}
			d.Settings = append(d.Settings, v)
			return nil
		}},
		{"SELECT seq,time,actor,action,target FROM audit ORDER BY seq", func(r interface{ Scan(...any) error }) error {
			var v auditRow
			if err := r.Scan(&v.Seq, &v.Time, &v.Actor, &v.Action, &v.Target); err != nil {
				return err
			}
			d.Audit = append(d.Audit, v)
			return nil
		}},
	}
	for _, task := range queries {
		rows, err := q.Query(task.query)
		if err != nil {
			return d, err
		}
		for rows.Next() {
			if err = task.scan(rows); err != nil {
				_ = rows.Close()
				return d, err
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return d, err
		}
	}
	for _, table := range schemaTables {
		data, err := readTable(q, table)
		if err != nil {
			return d, err
		}
		d.Tables[table.name] = data
	}
	// Portable dumps never carry usable SSH streams. Normalize on both sides
	// of the migration comparison so verification is still byte-exact.
	if e := retireDumpSSH(&d); e != nil {
		return d, e
	}
	// Database collations can differ. Sort in Go for byte-exact portable hashes.
	sort.Slice(d.Objects, func(i, j int) bool {
		a, b := d.Objects[i], d.Objects[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.ID < b.ID
	})
	sort.Slice(d.Enrollments, func(i, j int) bool { return d.Enrollments[i].Hash < d.Enrollments[j].Hash })
	sort.Slice(d.Idempotency, func(i, j int) bool {
		a, b := d.Idempotency[i], d.Idempotency[j]
		if a.Actor != b.Actor {
			return a.Actor < b.Actor
		}
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		return a.Key < b.Key
	})
	sort.Slice(d.Settings, func(i, j int) bool { return d.Settings[i].Key < d.Settings[j].Key })
	return d, nil
}

// Use decimal strings for BIGINT so a portable dump never rounds a unit.
func readTable(q querier, table schemaTable) ([][]string, error) {
	rows, err := q.Query("SELECT " + table.columns() + " FROM " + table.name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	data := [][]string{}
	dest := make([]any, strings.Count(table.columns(), ",")+1)
	for rows.Next() {
		row := make([]string, len(dest))
		for i := range row {
			dest[i] = &row[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		data = append(data, row)
	}
	slices.SortFunc(data, slices.Compare[[]string])
	return data, rows.Err()
}

func (d databaseDump) validateTables() error {
	if d.Version == 1 && d.Tables == nil {
		return nil
	}
	tables := schemaTables
	if d.Version == 2 {
		tables = schemaV2
	} else if d.Version != schemaVersion {
		return errors.New("unsupported database dump version")
	}
	if len(d.Tables) != len(tables) {
		return errors.New("unsupported or incomplete database dump")
	}
	for _, t := range tables {
		rows, ok := d.Tables[t.name]
		if !ok || rows == nil {
			return errors.New("missing database table")
		}
		for _, row := range rows {
			if len(row) != strings.Count(t.columns(), ",")+1 {
				return errors.New("invalid database row")
			}
			for _, v := range row[strings.Count(t.textCols, ",")+1:] {
				if _, err := strconv.ParseInt(v, 10, 64); err != nil {
					return errors.New("invalid database integer")
				}
			}
		}
	}
	return nil
}

func dumpBytes(d databaseDump) ([]byte, error) { return json.Marshal(d) }
func digestBytes(b []byte) string              { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func makeManifest(d databaseDump, state, driver string) (DatabaseManifest, error) {
	raw, err := dumpBytes(d)
	if err != nil {
		return DatabaseManifest{}, err
	}
	m := DatabaseManifest{FormatVersion: 1, SchemaVersion: d.Version, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), SourceDriver: driver, SHA256: digestBytes(raw), Counts: map[string]int{"objects": len(d.Objects), "enrollments": len(d.Enrollments), "idempotency": len(d.Idempotency), "settings": len(d.Settings), "audit": len(d.Audit)}, IdentitySHA256: map[string]string{}, TrustDomain: map[string]string{}}
	for name, rows := range d.Tables {
		m.Counts[name] = len(rows)
	}
	for _, v := range d.Objects {
		m.Counts["objects/"+v.Kind]++
	}
	for _, v := range d.Settings {
		if v.Key == "project" || v.Key == "oidc_issuer" || v.Key == "oidc_client" {
			m.TrustDomain[v.Key] = v.Value
		}
	}
	for _, name := range identityFiles {
		raw, err := os.ReadFile(filepath.Join(state, name))
		if err != nil {
			return m, fmt.Errorf("identity file %s is required for database transfer", name)
		}
		m.IdentitySHA256[name] = digestBytes(raw)
	}
	if len(m.TrustDomain) != 3 {
		return m, errors.New("database transfer requires an initialized control trust domain")
	}
	return m, nil
}
func sameManifest(a, b DatabaseManifest) bool {
	return a.SHA256 == b.SHA256 && reflect.DeepEqual(a.Counts, b.Counts) && reflect.DeepEqual(a.IdentitySHA256, b.IdentitySHA256) && reflect.DeepEqual(a.TrustDomain, b.TrustDomain)
}

func exportStore(st *store, state, destination string) (DatabaseManifest, error) {
	var m DatabaseManifest
	tx, err := st.db.Begin()
	if err != nil {
		return m, err
	}
	defer tx.Rollback()
	dump, err := readDump(tx)
	if err != nil {
		return m, rollbackFailure("control", "state_unreadable")
	}
	if err = checkPortable(dump); err != nil {
		return m, err
	}
	m, err = makeManifest(dump, state, st.db.driverName())
	if err != nil {
		return m, err
	}
	if err = tx.Commit(); err != nil {
		return m, err
	}
	if err = os.Mkdir(destination, 0700); err != nil {
		return m, fmt.Errorf("export destination must be new: %w", err)
	}
	raw, err := dumpBytes(dump)
	if err != nil {
		return m, err
	}
	if err = writePrivate(filepath.Join(destination, "database.json"), raw); err != nil {
		return m, err
	}
	for _, name := range identityFiles {
		raw, err = os.ReadFile(filepath.Join(state, name))
		if err != nil {
			return m, err
		}
		if digestBytes(raw) != m.IdentitySHA256[name] {
			return m, errors.New("identity files changed during export")
		}
		if err = writePrivate(filepath.Join(destination, name), raw); err != nil {
			return m, err
		}
	}
	raw, err = json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	if err = writePrivate(filepath.Join(destination, "manifest.json"), append(raw, '\n')); err != nil {
		return m, err
	}
	if err = writePrivate(filepath.Join(destination, "BACKUP_COMPLETE"), []byte("hybridbox portable control backup v1\n")); err != nil {
		return m, err
	}
	dir, err := os.Open(destination)
	if err != nil {
		return m, err
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return m, err
	}
	return m, nil
}

// ExportDatabase creates a portable, private logical backup under an exclusive
// local/remote writer lock. Empty configFile selects SQLite. Nodes and VMs are
// never contacted. A BACKUP_COMPLETE marker is written only after all data/keys.
func ExportDatabase(stateDir, configFile, destination string) (DatabaseManifest, error) {
	if err := checkDatabasePaths(stateDir, configFile, destination); err != nil {
		return DatabaseManifest{}, err
	}
	if configFile == "" {
		if err := requireSQLiteState(stateDir); err != nil {
			return DatabaseManifest{}, err
		}
	}
	st, err := openRollbackStore(stateDir, configFile)
	if err != nil {
		return DatabaseManifest{}, err
	}
	defer st.close()
	if err = st.verifyIdentityFiles(stateDir, false); err != nil {
		return DatabaseManifest{}, err
	}
	return exportStore(st, stateDir, destination)
}

var errTargetNotEmpty = errors.New("target database already contains control state; refusing overwrite")

func targetEmpty(q querier) error {
	tables := []string{"objects", "enrollments", "idempotency", "audit"}
	for _, t := range schemaTables {
		tables = append(tables, t.name)
	}
	for _, table := range tables {
		var count int
		if err := q.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errTargetNotEmpty
		}
	}
	var count int
	if err := q.QueryRow("SELECT COUNT(*) FROM settings WHERE key <> 'policy_revision' OR value <> '1'").Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return errTargetNotEmpty
	}
	return nil
}
func importDump(q querier, d databaseDump) error {
	if e := retireDumpSSH(&d); e != nil {
		return e
	}
	if err := d.validateTables(); err != nil {
		return err
	}
	if err := targetEmpty(q); err != nil {
		return err
	}
	if _, err := q.Exec("DELETE FROM settings"); err != nil {
		return err
	}
	for _, v := range d.Objects {
		if !json.Valid(v.Data) {
			return errors.New("invalid persisted object JSON")
		}
		if _, err := q.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3)", v.Kind, v.ID, v.Data); err != nil {
			return err
		}
	}
	for _, v := range d.Enrollments {
		if _, err := q.Exec("INSERT INTO enrollments(hash,owner,expires,used) VALUES($1,$2,$3,$4)", v.Hash, v.Owner, v.Expires, v.Used); err != nil {
			return err
		}
	}
	for _, v := range d.Idempotency {
		if _, err := q.Exec("INSERT INTO idempotency(actor,scope,key,request_hash,operation_id) VALUES($1,$2,$3,$4,$5)", v.Actor, v.Scope, v.Key, v.RequestHash, v.OperationID); err != nil {
			return err
		}
	}
	for _, v := range d.Settings {
		if _, err := q.Exec("INSERT INTO settings(key,value) VALUES($1,$2)", v.Key, v.Value); err != nil {
			return err
		}
	}
	for _, v := range d.Audit {
		if _, err := q.Exec("INSERT INTO audit(seq,time,actor,action,target) VALUES($1,$2,$3,$4,$5)", v.Seq, v.Time, v.Actor, v.Action, v.Target); err != nil {
			return err
		}
	}
	for _, t := range schemaTables {
		params := make([]string, strings.Count(t.columns(), ",")+1)
		for i := range params {
			params[i] = "$" + strconv.Itoa(i+1)
		}
		stmt := "INSERT INTO " + t.name + "(" + t.columns() + ") VALUES(" + strings.Join(params, ",") + ")"
		for _, row := range d.Tables[t.name] {
			args := make([]any, len(row))
			for i, value := range row {
				if i <= strings.Count(t.textCols, ",") {
					args[i] = value
				} else {
					args[i], _ = strconv.ParseInt(value, 10, 64)
				}
			}
			if _, err := q.Exec(stmt, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// MigrateDatabase preserves the original SQLite-source migration entry point.
func MigrateDatabase(stateDir, configFile, destination string) (DatabaseManifest, error) {
	return MigrateConfiguredDatabase(stateDir, "", configFile, destination)
}

// MigrateConfiguredDatabase holds both writer locks, backs up the authoritative
// source and its original keys, imports into an empty cloud target atomically,
// and compares every persisted byte. Empty source configuration means SQLite.
// It never changes service configuration, nodes, or VM processes.
func MigrateConfiguredDatabase(stateDir, sourceConfigFile, targetConfigFile, destination string) (DatabaseManifest, error) {
	var m DatabaseManifest
	if err := CheckDatabasePath(destination); err != nil {
		return m, err
	}
	if err := validateTransferSource(stateDir, sourceConfigFile, targetConfigFile); err != nil {
		return m, err
	}
	source, err := openRollbackStore(stateDir, sourceConfigFile)
	if err != nil {
		return m, err
	}
	defer source.close()
	if err = source.verifyIdentityFiles(stateDir, false); err != nil {
		return m, err
	}
	m, err = exportStore(source, stateDir, destination)
	if err != nil {
		return m, err
	}
	d, err := readDump(source.db)
	if err != nil {
		return m, err
	}
	sourceRaw, err := dumpBytes(d)
	if err != nil || digestBytes(sourceRaw) != m.SHA256 {
		return m, errors.New("source changed after backup; refusing migration")
	}
	target, err := openPostgres(context.Background(), targetConfigFile)
	if err != nil {
		return m, err
	}
	defer target.close()
	tx, err := target.db.Begin()
	if err != nil {
		return m, safeDatabaseError("migration transaction", err)
	}
	defer tx.Rollback()
	var identities int
	if err = tx.QueryRow("SELECT COUNT(*) FROM control_identity").Scan(&identities); err != nil {
		return m, safeDatabaseError("target identity check", err)
	}
	if identities != 0 {
		return m, errTargetNotEmpty
	}
	if err = importDump(tx, d); err != nil {
		return m, safeDatabaseError("migration import (target must be empty)", err)
	}
	actual, err := readDump(tx)
	if err != nil {
		return m, safeDatabaseError("migration comparison", err)
	}
	expectedRaw, _ := dumpBytes(d)
	actualRaw, _ := dumpBytes(actual)
	if string(expectedRaw) != string(actualRaw) {
		return m, errors.New("migration content verification failed; transaction rolled back")
	}
	for name, sha := range m.IdentitySHA256 {
		if _, err = tx.Exec("INSERT INTO control_identity(name,sha256) VALUES($1,$2)", name, sha); err != nil {
			return m, safeDatabaseError("migration identity binding", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return m, errors.New("migration commit outcome is unknown; keep the source stopped and run db-verify before retrying or switching")
	}
	verified, err := compareStores(source, target, stateDir)
	if err != nil {
		return m, err
	}
	return verified, nil
}
func compareStores(source, target *store, state string) (DatabaseManifest, error) {
	a, err := readDump(source.db)
	if err != nil {
		return DatabaseManifest{}, err
	}
	b, err := readDump(target.db)
	if err != nil {
		return DatabaseManifest{}, safeDatabaseError("target verification", err)
	}
	am, err := makeManifest(a, state, source.db.driverName())
	if err != nil {
		return am, err
	}
	bm, err := makeManifest(b, state, target.db.driverName())
	if err != nil {
		return am, err
	}
	if !sameManifest(am, bm) {
		return am, errors.New("source and target differ; do not start either controller until authority is reconciled")
	}
	if err = target.verifyIdentityFiles(state, false); err != nil {
		return am, err
	}
	return bm, nil
}

// VerifyDatabase preserves the original SQLite-source verification entry point.
func VerifyDatabase(stateDir, configFile string) (DatabaseManifest, error) {
	return VerifyConfiguredDatabase(stateDir, "", configFile)
}

// VerifyConfiguredDatabase compares offline source and target, including keys,
// trust domain, audit sequence, and unknown/opaque resource bytes.
func VerifyConfiguredDatabase(stateDir, sourceConfigFile, targetConfigFile string) (DatabaseManifest, error) {
	if err := validateTransferSource(stateDir, sourceConfigFile, targetConfigFile); err != nil {
		return DatabaseManifest{}, err
	}
	source, err := openConfiguredStore(stateDir, sourceConfigFile)
	if err != nil {
		return DatabaseManifest{}, err
	}
	defer source.close()
	if err = source.verifyIdentityFiles(stateDir, false); err != nil {
		return DatabaseManifest{}, err
	}
	target, err := openPostgres(context.Background(), targetConfigFile)
	if err != nil {
		return DatabaseManifest{}, err
	}
	defer target.close()
	return compareStores(source, target, stateDir)
}

func requireSQLiteState(stateDir string) error {
	if _, err := os.Stat(filepath.Join(stateDir, "control.sqlite")); err != nil {
		return errors.New("cannot access existing SQLite control database")
	}
	return nil
}

func validateTransferSource(stateDir, sourceFile, targetFile string) error {
	if err := checkDatabasePaths(stateDir, sourceFile, targetFile); err != nil {
		return err
	}
	if targetFile == "" {
		return errors.New("target database configuration is required")
	}
	target, err := readDatabaseConfig(targetFile)
	if err != nil {
		return err
	}
	if sourceFile == "" {
		return requireSQLiteState(stateDir)
	}
	source, err := readDatabaseConfig(sourceFile)
	if err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSuffix(source.Host, "."), strings.TrimSuffix(target.Host, ".")) && source.Port == target.Port && strings.EqualFold(source.Database, target.Database) {
		return errors.New("source and target database must be different")
	}
	return nil
}

// The cloud database is bound to the original device CA and grant signing
// identity. An empty/new local state directory must never adopt existing nodes.
func (st *store) verifyIdentityFiles(state string, initialize bool) error {
	if !st.db.cloud() {
		return nil
	}
	rows, err := st.db.Query("SELECT name,sha256 FROM control_identity ORDER BY name")
	if err != nil {
		return safeDatabaseError("identity verification", err)
	}
	saved := map[string]string{}
	for rows.Next() {
		var name, sha string
		if err = rows.Scan(&name, &sha); err != nil {
			_ = rows.Close()
			return safeDatabaseError("identity verification", err)
		}
		saved[name] = sha
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return safeDatabaseError("identity verification", err)
	}
	if len(saved) == 0 {
		var count int
		if err = st.db.QueryRow("SELECT COUNT(*) FROM objects").Scan(&count); err != nil {
			return safeDatabaseError("identity verification", err)
		}
		if count != 0 {
			return errors.New("populated cloud database lacks identity binding; use verified migration")
		}
		// Switching a populated local controller to an empty remote database
		// would orphan its enrolled nodes. Require the explicit migration first.
		if !initialize {
			if _, statErr := os.Stat(filepath.Join(state, "control.sqlite")); statErr == nil {
				return errors.New("cloud database is empty while local SQLite state exists; run db-migrate before switching")
			} else if !os.IsNotExist(statErr) {
				return errors.New("cannot verify existing local control state")
			}
			return nil
		}
		tx, err := st.db.Begin()
		if err != nil {
			return safeDatabaseError("identity binding", err)
		}
		defer tx.Rollback()
		for _, name := range identityFiles {
			raw, err := os.ReadFile(filepath.Join(state, name))
			if err != nil {
				return fmt.Errorf("identity file %s is missing", name)
			}
			if _, err = tx.Exec("INSERT INTO control_identity(name,sha256) VALUES($1,$2)", name, digestBytes(raw)); err != nil {
				return safeDatabaseError("identity binding", err)
			}
		}
		if err = tx.Commit(); err != nil {
			return safeDatabaseError("identity binding commit", err)
		}
		return nil
	}
	if len(saved) != len(identityFiles) {
		return errors.New("incomplete cloud database identity binding")
	}
	for _, name := range identityFiles {
		raw, err := os.ReadFile(filepath.Join(state, name))
		if err != nil || digestBytes(raw) != saved[name] {
			return fmt.Errorf("identity file %s does not match cloud database; restore the original state keys", name)
		}
	}
	return nil
}

// VerifyBackup validates a completed private portable backup without opening a
// database. The bundle contains private keys and must not be published.
func VerifyBackup(bundle string) (DatabaseManifest, error) {
	var m DatabaseManifest
	if err := CheckDatabasePath(bundle); err != nil {
		return m, err
	}
	if _, err := os.Stat(filepath.Join(bundle, "BACKUP_COMPLETE")); err != nil {
		return m, errors.New("backup is incomplete (completion marker missing)")
	}
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(raw, &m); err != nil || m.FormatVersion != 1 || (m.SchemaVersion < 1 || m.SchemaVersion > schemaVersion) {
		return m, errors.New("invalid or unsupported backup manifest")
	}
	raw, err = os.ReadFile(filepath.Join(bundle, "database.json"))
	if err != nil {
		return m, err
	}
	if digestBytes(raw) != m.SHA256 {
		return m, errors.New("backup database checksum mismatch")
	}
	var d databaseDump
	if err = json.Unmarshal(raw, &d); err != nil || d.Version != m.SchemaVersion || d.validateTables() != nil {
		return m, errors.New("invalid or unsupported logical database backup")
	}
	actual, err := makeManifest(d, bundle, m.SourceDriver)
	if err != nil {
		return m, err
	}
	if !sameManifest(m, actual) {
		return m, errors.New("backup manifest, trust domain or identity checksum mismatch")
	}
	return m, nil
}

// RestoreDatabaseToSQLite is an offline rollback/recovery path. It restores the
// latest exported authoritative state into a NEW directory and preserves all
// identifiers and keys. It never overwrites an older state directory.
func RestoreDatabaseToSQLite(bundle, stateDir string) (DatabaseManifest, error) {
	if err := CheckDatabasePath(stateDir); err != nil {
		return DatabaseManifest{}, err
	}
	m, err := VerifyBackup(bundle)
	if err != nil {
		return m, err
	}
	raw, err := os.ReadFile(filepath.Join(bundle, "database.json"))
	var d databaseDump
	if err != nil || digestBytes(raw) != m.SHA256 || json.Unmarshal(raw, &d) != nil || d.Version != m.SchemaVersion {
		return m, rollbackFailure("control", "snapshot_changed")
	}
	if err = checkPortable(d); err != nil {
		return m, err
	}
	if err = os.Mkdir(stateDir, 0700); err != nil {
		return m, fmt.Errorf("restore state directory must be new: %w", err)
	}
	if err = writePrivate(filepath.Join(stateDir, "RESTORE_IN_PROGRESS"), []byte(m.SHA256+"\n")); err != nil {
		return m, err
	}
	// Persist the guard before copying any original trust identity into this
	// directory. A crash must never expose old keys with an empty inventory.
	if err = syncDirectory(stateDir); err != nil {
		return m, err
	}
	st, err := openSQLiteStore(stateDir, true)
	if err != nil {
		return m, err
	}
	defer st.close()
	tx, err := st.db.Begin()
	if err != nil {
		return m, err
	}
	defer tx.Rollback()
	if err = importDump(tx, d); err != nil {
		return m, err
	}
	check, err := readDump(tx)
	if err != nil {
		return m, err
	}
	// Check newly added tables before comparing the original wire format.
	for name, rows := range check.Tables {
		if _, existed := d.Tables[name]; !existed {
			if len(rows) != 0 {
				return m, errors.New("unexpected rows in upgraded backup")
			}
			delete(check.Tables, name)
		}
	}
	check.Version = d.Version
	if d.Version == 1 {
		check.Tables = nil
	}
	checkRaw, _ := dumpBytes(check)
	if digestBytes(checkRaw) != m.SHA256 {
		return m, errors.New("restored database checksum mismatch")
	}
	for _, name := range identityFiles {
		raw, err = os.ReadFile(filepath.Join(bundle, name))
		if err != nil {
			return m, err
		}
		if digestBytes(raw) != m.IdentitySHA256[name] {
			return m, errors.New("backup identity changed during restore")
		}
		if err = writePrivate(filepath.Join(stateDir, name), raw); err != nil {
			return m, err
		}
	}
	if err = tx.Commit(); err != nil {
		return m, err
	}
	if err = writePrivate(filepath.Join(stateDir, "RESTORE_COMPLETE"), []byte(m.SHA256+"\n")); err != nil {
		return m, err
	}
	if err = syncDirectory(stateDir); err != nil {
		return m, err
	}
	if err = os.Remove(filepath.Join(stateDir, "RESTORE_IN_PROGRESS")); err != nil {
		return m, err
	}
	if err = syncDirectory(stateDir); err != nil {
		return m, err
	}
	return m, nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func retireDumpSSH(d *databaseDump) error {
	revoked := map[string]bool{}
	for _, o := range d.Objects {
		if o.Kind == "revoked-grant" {
			revoked[o.ID] = true
		}
	}
	var keep []objectRow
	for _, o := range d.Objects {
		if o.Kind == "ssh-use" {
			continue
		}
		keep = append(keep, o)
		if o.Kind == "grant" && !revoked[o.ID] {
			var g struct{ Action string }
			if err := json.Unmarshal(o.Data, &g); err != nil {
				return err
			}
			if g.Action == "ssh-tunnel" {
				raw, _ := json.Marshal(o.ID)
				keep = append(keep, objectRow{"revoked-grant", o.ID, raw})
			}
		}
	}
	if keep == nil {
		keep = []objectRow{}
	}
	d.Objects = keep
	return nil
}
