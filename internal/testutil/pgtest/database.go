// Package pgtest provisions isolated PostgreSQL 17 databases for integration tests.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// New returns a private control configuration for a new database. The supplied
// database is used only for administration. Close all controllers before cleanup.
func New(t *testing.T) string {
	t.Helper()
	raw := os.Getenv("POSTGRES_DSN")
	if raw == "" {
		t.Skip("set POSTGRES_DSN for the PostgreSQL 17 integration suite")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") ||
		u.Hostname() != "127.0.0.1" || u.Path != "/hybridbox_test" ||
		u.RawQuery != "sslmode=disable" || u.Fragment != "" {
		t.Fatal("POSTGRES_DSN requires a disposable PostgreSQL URL on 127.0.0.1 with /hybridbox_test?sslmode=disable")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	password, _ := u.User.Password()
	if err != nil || port == 0 || u.User.Username() == "" || password == "" {
		t.Fatal("POSTGRES_DSN requires user, password and an explicit port")
	}
	cfg, err := pgx.ParseConfig("host=127.0.0.1 dbname=hybridbox_test sslmode=disable")
	if err != nil {
		t.Fatal("cannot initialize test database connection")
	}
	cfg.Host, cfg.Port = u.Hostname(), uint16(port)
	cfg.User, cfg.Password = u.User.Username(), password
	cfg.ConnectTimeout = 5 * time.Second
	// Database creation and removal can wait for disk checkpoints on shared
	// runners. This deadline applies only to the test administration connection.
	cfg.RuntimeParams = map[string]string{"statement_timeout": "60s"}
	cfg.Fallbacks = nil
	admin, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal("cannot connect to disposable PostgreSQL cluster")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var version int
	if err := admin.QueryRow(t.Context(), "SELECT current_setting('server_version_num')::integer").Scan(&version); err != nil || version/10000 != 17 {
		t.Fatalf("expected PostgreSQL 17, version=%d err=%v", version, err)
	}
	name := "hb_" + strings.ToLower(rand.Text())
	identifier := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(t.Context(), "CREATE DATABASE "+identifier); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+identifier); err != nil {
			t.Error("release test database", err)
		}
	})
	data, err := json.Marshal(map[string]any{
		"driver": "postgres", "host": cfg.Host, "port": cfg.Port, "database": name,
		"user": cfg.User, "password": cfg.Password, "sslmode": "disable",
		"allow_insecure_loopback_test": true, "connect_timeout_seconds": 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "database.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
