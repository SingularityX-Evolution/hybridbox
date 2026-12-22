package control

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSchemaV1Upgrade(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.close() }()
	for _, table := range schemaTables {
		if _, err := st.db.Exec("DROP TABLE " + table.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec("INSERT INTO settings(key,value) VALUES('project','legacy')"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	if err = st.close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st = upgraded
	var version int
	if err := st.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != schemaVersion {
		t.Fatal(version, err)
	}
	var project string
	if err := st.db.QueryRow("SELECT value FROM settings WHERE key='project'").Scan(&project); err != nil || project != "legacy" {
		t.Fatal(project, err)
	}
	if err := validateTables(st.db, schemaTables); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("PRAGMA user_version=4"); err != nil {
		t.Fatal(err)
	}
	if err = st.close(); err != nil {
		t.Fatal(err)
	}
	if future, err := openStore(dir); err == nil {
		future.close()
		t.Fatal("future version accepted")
	}
}

func TestSchemaV2PortableRows(t *testing.T) {
	f := newFixture(t, "operator")
	db := f.s.store.db
	for _, table := range schemaV2 {
		values := strings.Repeat("'x',", strings.Count(table.textCols, ",")+1) + strings.Repeat("-1,", strings.Count(table.intCols, ",")) + "-9223372036854775807"
		insert := "INSERT INTO " + table.name + "(" + table.columns() + ") VALUES(" + values + ")"
		if _, err := db.Exec(insert); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(insert); err == nil {
			t.Fatal("duplicate accepted", table.name)
		}
	}
	before, err := readDump(db)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "bundle")
	m, err := exportStore(f.s.store, f.cfg.StateDir, bundle)
	if err != nil || m.SchemaVersion != schemaVersion {
		t.Fatal(m, err)
	}
	for _, table := range schemaV2 {
		if m.Counts[table.name] != 1 {
			t.Fatal(table.name)
		}
	}
	restored := filepath.Join(t.TempDir(), "state")
	if _, err := RestoreDatabaseToSQLite(bundle, restored); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	after, err := readDump(st.db)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("v2 rows changed", err)
	}
}

func TestSchemaV1BackupImport(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	f.create(n, "legacy", f.bob, "legacy-create")
	bundle := filepath.Join(t.TempDir(), "bundle")
	if _, err := exportStore(f.s.store, f.cfg.StateDir, bundle); err != nil {
		t.Fatal(err)
	}
	d, err := readDump(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	d.Version, d.Tables = 1, nil
	m, err := makeManifest(d, bundle, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	for file, v := range map[string]any{"database.json": d, "manifest.json": m} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(bundle, file), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := RestoreDatabaseToSQLite(bundle, dir); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	got, err := readDump(st.db)
	if err != nil || got.Version != schemaVersion || len(got.Tables) != len(schemaTables) {
		t.Fatal(err)
	}
	for name, rows := range got.Tables {
		if len(rows) != 0 {
			t.Fatal(name)
		}
	}
	got.Version, got.Tables = 1, nil
	if !reflect.DeepEqual(got, d) {
		t.Fatal("legacy rows changed")
	}
}

func TestSchemaV2NonemptyTarget(t *testing.T) {
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	if _, err = st.db.Exec("INSERT INTO metering_balances VALUES('user','a','relay_bytes',-4)"); err != nil {
		t.Fatal(err)
	}
	if err = importDump(st.db, databaseDump{Version: 1}); !errors.Is(err, errTargetNotEmpty) {
		t.Fatal(err)
	}
}
