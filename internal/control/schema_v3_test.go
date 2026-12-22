package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSchemaV3Migration(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			dir := t.TempDir()
			st, err := openStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.close() }()
			for _, table := range schemaV3 {
				if _, err := st.db.Exec("DROP TABLE " + table.name); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.db.Exec("INSERT INTO metering_balances VALUES('project','p','relay_bytes',-9223372036854775807)"); err != nil {
				t.Fatal(err)
			}
			marker := "PRAGMA user_version"
			if dialect == "sqlite" {
				if _, err := st.db.Exec("PRAGMA user_version=2"); err != nil {
					t.Fatal(err)
				}
				if err := st.close(); err != nil {
					t.Fatal(err)
				}
				upgraded, err := openStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				st = upgraded
			} else {
				// Exercise the cloud marker path with the common SQL dialect.
				if _, err := st.db.Exec("CREATE TABLE control_schema(version INTEGER PRIMARY KEY); INSERT INTO control_schema VALUES(2)"); err != nil {
					t.Fatal(err)
				}
				st.db.postgres = true
				marker = "SELECT version FROM control_schema"
				if err := migrateSchema(st.db, 2); err != nil {
					t.Fatal(err)
				}
			}
			if err := migrateSchema(st.db, 3); err != nil {
				t.Fatal(err)
			}
			var version int
			if err := st.db.QueryRow(marker).Scan(&version); err != nil || version != 3 {
				t.Fatal(version, err)
			}
			var balance int64
			if err := st.db.QueryRow("SELECT balance_units FROM metering_balances").Scan(&balance); err != nil || balance != -9223372036854775807 {
				t.Fatal(balance, err)
			}
			var indexes int
			if err := st.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name LIKE 'idx_snapshot%'").Scan(&indexes); err != nil || indexes != 5 {
				t.Fatal(indexes, err)
			}
		})
	}
}

func TestSchemaV3MySQLDDL(t *testing.T) {
	want := map[string][]string{
		"snapshots":             {"snapshot_id VARBINARY(255)", "source_sandbox_id VARBINARY(255)", "INDEX idx_snapshots(project_id,state,created_at)", "INDEX idx_snapshots_2(source_sandbox_id)"},
		"snapshot_chunks":       {"chunk_key VARBINARY(1024)", "INDEX idx_snapshot_chunks(ref_count,unreferenced_at)", "INDEX idx_snapshot_chunks_2(project_id)"},
		"snapshot_chunk_refs":   {"chunk_key VARBINARY(1024)", "PRIMARY KEY(snapshot_id,chunk_key)", "INDEX idx_snapshot_chunk_refs(chunk_key)"},
		"snapshot_quota_limits": {"scope_id VARBINARY(1024)", "max_snapshot_mib BIGINT", "PRIMARY KEY(scope_kind,scope_id)"},
	}
	for _, table := range schemaV3 {
		ddl := table.ddl(true)
		if len(ddl) != 1 {
			t.Fatal(ddl)
		}
		query, _ := mysqlStatement(ddl[0], nil)
		if query != ddl[0] {
			t.Fatal(query)
		}
		for _, part := range want[table.name] {
			if !strings.Contains(query, part) {
				t.Fatal(query, part)
			}
		}
	}
}

func TestSchemaV3PortableBackup(t *testing.T) {
	f := newFixture(t, "operator")
	db := f.s.store.db
	for _, stmt := range []string{
		"INSERT INTO metering_balances VALUES('project','p','relay_bytes',-7)",
		"INSERT INTO snapshots VALUES('snap','org','p','alice','sbx','','name','filetree-cdc-v1','ready','','amd64','digest','wrapped','signed',9223372036854775807,123,1,2,3,0)",
		"INSERT INTO snapshot_chunks VALUES('object','p','cipher',123,1,2,0)",
		"INSERT INTO snapshot_chunk_refs VALUES('snap','object')",
		"INSERT INTO snapshot_quota_limits VALUES('project','p',8,1024,1)",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO snapshot_chunk_refs VALUES('snap','object')"); err == nil {
		t.Fatal("duplicate reference accepted")
	}
	before, err := readDump(db)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "backup")
	m, err := exportStore(f.s.store, f.cfg.StateDir, bundle)
	if err != nil || m.SchemaVersion != 3 || len(before.Tables) != 12 {
		t.Fatal(m, err)
	}
	for _, version := range []int{3, 2} {
		if version == 2 {
			before.Version = 2
			for _, table := range schemaV3 {
				delete(before.Tables, table.name)
			}
			m, err = makeManifest(before, bundle, "sqlite")
			if err != nil {
				t.Fatal(err)
			}
			for name, v := range map[string]any{"database.json": before, "manifest.json": m} {
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(bundle, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		state := filepath.Join(t.TempDir(), "state")
		if _, err := RestoreDatabaseToSQLite(bundle, state); err != nil {
			t.Fatal(err)
		}
		st, err := openStore(state)
		if err != nil {
			t.Fatal(err)
		}
		after, err := readDump(st.db)
		_ = st.close()
		if err != nil || after.Version != 3 {
			t.Fatal(err)
		}
		if version == 2 {
			before.Version = 3
			for _, table := range schemaV3 {
				before.Tables[table.name] = [][]string{}
			}
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("changed rows restoring version %d", version)
		}
	}
	delete(before.Tables, "snapshot_chunk_refs")
	if before.validateTables() == nil {
		t.Fatal("incomplete v3 backup accepted")
	}
}
