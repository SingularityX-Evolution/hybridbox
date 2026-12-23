//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
)

func TestControlRejectsDatabaseURLs(t *testing.T) {
	t.Chdir(t.TempDir())
	for i, dsn := range []string{
		"mysql://user:private-value@localhost/db",
		"mysql2://user:private-value@localhost/db",
		"MYSQL://user:private-value@localhost/db",
		"user:private-value@tcp(127.0.0.1:3306)/db?tls=true",
		"user:private-value@tcp(127.0.0.1:3306)/db",
		"user:private-value@unix(/tmp/mysql.sock)/db",
		"host=127.0.0.1 user=admin password=private-value dbname=db",
	} {
		for _, cmd := range []string{"serve", "backup", "db-check", "db-export", "db-migrate", "db-verify", "db-backup-verify", "db-restore-sqlite"} {
			for _, flag := range []string{"", "--state", "--database-config", "--source-database-config", "--input", "--output"} {
				args := []string{"control", cmd}
				if flag != "" {
					args = append(args, flag)
				}
				var stdout, stderr bytes.Buffer
				err := run(t.Context(), append(args, dsn), nil, &stdout, &stderr)
				if err == nil || err != control.CheckDatabasePath(dsn) ||
					!strings.Contains(err.Error(), "sqlite") || !strings.Contains(err.Error(), "postgres/postgresql") ||
					strings.Contains(err.Error()+stdout.String()+stderr.String(), "private-value") {
					t.Fatalf("case %d %s %s: expected a redacted database rejection", i, cmd, flag)
				}
			}
		}
		if files, err := os.ReadDir("."); err != nil || len(files) != 0 {
			t.Fatalf("case %d: rejected database argument left local state", i)
		}
	}
}

func TestDatabaseCommandsRequireExplicitInputs(t *testing.T) {
	for _, command := range []string{"db-check", "db-migrate", "db-verify", "db-export", "db-backup-verify", "db-restore-sqlite"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"control", command}, strings.NewReader(""), &out, &out)
		if err == nil {
			t.Fatalf("%s accepted missing inputs", command)
		}
	}
}

func TestSourceDatabaseConfigurationIsNeverSilentlyIgnored(t *testing.T) {
	for _, command := range []string{"serve", "backup", "db-check", "db-export", "db-backup-verify", "db-restore-sqlite"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"control", command, "--source-database-config", "/private/source.json"}, strings.NewReader(""), &out, &out)
		if err == nil || !strings.Contains(err.Error(), "only valid for db-migrate and db-verify") {
			t.Fatalf("%s did not reject source configuration: %v", command, err)
		}
	}
	for _, command := range []string{"db-migrate", "db-verify"} {
		var out bytes.Buffer
		args := []string{"control", command, "--source-database-config", "/private/source.json", "--output", filepath.Join(t.TempDir(), "backup")}
		err := run(context.Background(), args, strings.NewReader(""), &out, &out)
		if err == nil || !strings.Contains(err.Error(), "requires --database-config") {
			t.Fatalf("%s accepted source without target: %v", command, err)
		}
	}
}

func TestDatabaseCLIConfiguredSourceIsForwardedWithoutSQLite(t *testing.T) {
	dir := t.TempDir()
	config := map[string]any{"driver": "postgres", "host": "db.example.test", "port": 5432,
		"database": "sandbox", "user": "test-user", "password": "do-not-print-this", "sslmode": "verify-full"}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	source, target := filepath.Join(dir, "source.json"), filepath.Join(dir, "target.json")
	for _, path := range []string{source, target} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"db-migrate", "db-verify"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"control", command, "--state", filepath.Join(dir, "no-sqlite"),
			"--source-database-config", source, "--database-config", target,
			"--output", filepath.Join(dir, "new-backup")}, strings.NewReader(""), &out, &out)
		if err == nil || !strings.Contains(err.Error(), "source and target database must be different") {
			t.Fatalf("%s did not forward the configured source: %v", command, err)
		}
		if strings.Contains(err.Error()+out.String(), "do-not-print-this") {
			t.Fatal("database password leaked")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new-backup")); !os.IsNotExist(err) {
		t.Fatal("rejected migration wrote a backup")
	}
}

func TestDatabaseCLIExportVerifyAndRestorePreserveIdentity(t *testing.T) {
	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	state := filepath.Join(t.TempDir(), "workspace@2")
	srv, err := control.New(control.Config{StateDir: state, Issuer: idp.URL, ClientID: "sbx", Project: "poc", Members: map[string]string{"alice": "owner"}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	call := func(args ...string) (control.DatabaseManifest, error) {
		var out, diagnostic bytes.Buffer
		err := run(context.Background(), append([]string{"--json", "control"}, args...), strings.NewReader(""), &out, &diagnostic)
		var result control.DatabaseManifest
		if err == nil {
			err = json.Unmarshal(out.Bytes(), &result)
		}
		return result, err
	}
	bundle := filepath.Join(t.TempDir(), "backup")
	if _, err = call("db-export", "--state", state, "--output", bundle); err == nil {
		t.Fatal("export allowed live controller")
	}
	if err = srv.Close(); err != nil {
		t.Fatal(err)
	}
	original, err := call("db-export", "--state", state, "--output", bundle)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := call("db-backup-verify", "--input", bundle)
	if err != nil || verified.SHA256 != original.SHA256 {
		t.Fatal("backup verification differs", err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	result, err := call("db-restore-sqlite", "--input", bundle, "--state", restored)
	if err != nil || result.SHA256 != original.SHA256 {
		t.Fatal("restored database differs", err)
	}
	for file, sha := range original.IdentitySHA256 {
		if result.IdentitySHA256[file] != sha {
			t.Fatalf("identity changed: %s", file)
		}
	}
	if _, err = call("db-restore-sqlite", "--input", bundle, "--state", restored); err == nil {
		t.Fatal("restore overwrote existing state")
	}
}
