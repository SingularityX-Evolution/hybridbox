package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// DatabaseConfig is read only from a private file; passwords never appear in
// command arguments, diagnostics, manifests, or the normal control API.
type DatabaseConfig struct {
	Driver                string `json:"driver"`
	Host                  string `json:"host"`
	Port                  uint16 `json:"port"`
	Database              string `json:"database"`
	User                  string `json:"user"`
	Password              string `json:"password"`
	SSLMode               string `json:"sslmode"`
	SSLRootCert           string `json:"sslrootcert,omitempty"`
	ConnectTimeoutSeconds int    `json:"connect_timeout_seconds"`
	// Deliberately restricted to an IP loopback endpoint and an explicit test
	// configuration. Cloud deployments always require certificate verification.
	AllowInsecureLoopbackTest bool `json:"allow_insecure_loopback_test,omitempty"`
}

var errDatabaseDriver = errors.New("unsupported database configuration: only sqlite (omit --database-config) and postgres/postgresql (private JSON file) are supported")

var (
	databaseNetwork     = regexp.MustCompile(`(?i)@(tcp[46]?|unix(gram)?)?\(`)
	databaseCredentials = regexp.MustCompile(`:[^/\\]*@`)
	databaseSetting     = regexp.MustCompile(`(?i)(^|[[:space:]])(host|port|user|password|passfile|dbname|sslmode)[[:space:]]*=`)
)

// CheckDatabasePath rejects connection strings before any path resolution,
// logging or filesystem access. A bare @ in a directory name is valid.
func CheckDatabasePath(path string) error {
	if strings.Contains(path, "://") || strings.Contains(path, "?") ||
		databaseNetwork.MatchString(path) || databaseCredentials.MatchString(path) || databaseSetting.MatchString(path) {
		return errDatabaseDriver
	}
	return nil
}

func checkDatabasePaths(paths ...string) error {
	for _, path := range paths {
		if err := CheckDatabasePath(path); err != nil {
			return err
		}
	}
	return nil
}

func readDatabaseConfig(path string) (DatabaseConfig, error) {
	var cfg DatabaseConfig
	if err := CheckDatabasePath(path); err != nil {
		return cfg, err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return cfg, errors.New("cannot access private database configuration file")
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return cfg, errors.New("database configuration must be a regular private file (mode 0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, errors.New("cannot open database configuration")
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("invalid database configuration JSON: %w", errDatabaseDriver)
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return cfg, errors.New("database configuration contains trailing data")
	}
	if cfg.Driver == "postgresql" {
		cfg.Driver = "postgres"
	}
	if cfg.Driver != "postgres" {
		return cfg, errDatabaseDriver
	}
	if cfg.Host == "" || cfg.Port == 0 || cfg.Database == "" || cfg.User == "" || cfg.Password == "" {
		return cfg, errors.New("database host, port, database, user and password are required")
	}
	if strings.ContainsAny(cfg.Host, "/\x00\r\n ") || strings.ContainsAny(cfg.Database+cfg.User, "\x00\r\n") {
		return cfg, errors.New("invalid database connection fields")
	}
	insecure := cfg.AllowInsecureLoopbackTest && net.ParseIP(cfg.Host) != nil && net.ParseIP(cfg.Host).IsLoopback() && cfg.SSLMode == "disable"
	if cfg.SSLMode != "verify-full" && !insecure {
		return cfg, errors.New("database TLS must use sslmode verify-full")
	}
	if cfg.AllowInsecureLoopbackTest && !insecure {
		return cfg, errors.New("insecure test mode requires a numeric loopback host and sslmode disable")
	}
	if cfg.ConnectTimeoutSeconds == 0 {
		cfg.ConnectTimeoutSeconds = 10
	}
	if cfg.ConnectTimeoutSeconds < 1 || cfg.ConnectTimeoutSeconds > 60 {
		return cfg, errors.New("database connection timeout must be between 1 and 60 seconds")
	}
	return cfg, nil
}

func pgPool(cfg DatabaseConfig) (*sql.DB, error) {
	if cfg.Driver != "postgres" && cfg.Driver != "postgresql" {
		return nil, errDatabaseDriver
	}
	// Parse a fixed string, then set every sensitive/endpoint field explicitly.
	// Environment connection defaults cannot override the configured endpoint or TLS.
	c, err := pgx.ParseConfig("host=127.0.0.1 port=5432 user=sbx database=sbx sslmode=disable")
	if err != nil {
		return nil, errors.New("initialize PostgreSQL driver")
	}
	c.Host = cfg.Host
	c.Port = cfg.Port
	c.Database = cfg.Database
	c.User = cfg.User
	c.Password = cfg.Password
	c.Fallbacks = nil
	c.ConnectTimeout = time.Duration(cfg.ConnectTimeoutSeconds) * time.Second
	c.RuntimeParams = map[string]string{"application_name": "hybridbox-control", "statement_timeout": "20000"}
	c.DefaultQueryExecMode = pgx.QueryExecModeExec
	if !cfg.AllowInsecureLoopbackTest {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if cfg.SSLRootCert != "" {
			cert, err := os.ReadFile(cfg.SSLRootCert)
			if err != nil || !roots.AppendCertsFromPEM(cert) {
				return nil, errors.New("database CA certificate could not be loaded")
			}
		}
		c.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Host, RootCAs: roots}
	} else {
		c.TLSConfig = nil
	}
	db := stdlib.OpenDB(*c)
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(0)
	return db, nil
}

// The lock is database-scoped and deliberately constant across projects. This
// schema supports exactly one writer, including offline administrative tools.
const controlWriterLock int64 = 0x4849424354524c31

func safeDatabaseError(operation string, err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s failed (PostgreSQL SQLSTATE %s)", operation, pe.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s timed out", operation)
	}
	return fmt.Errorf("%s failed; check endpoint, TLS, credentials and connectivity", operation)
}

func openPostgres(ctx context.Context, configFile string) (*store, error) {
	return openPostgresChecked(ctx, configFile, nil)
}

func openPostgresChecked(ctx context.Context, configFile string, validate func(*storeDB) error) (*store, error) {
	cfg, err := readDatabaseConfig(configFile)
	if err != nil {
		return nil, err
	}
	return openPostgresConfig(ctx, cfg, validate)
}

func openPostgresConfig(ctx context.Context, cfg DatabaseConfig, validate func(*storeDB) error) (*store, error) {
	return connectPostgres(ctx, cfg, validate, true)
}

func connectPostgres(ctx context.Context, cfg DatabaseConfig, validate func(*storeDB) error, initialize bool) (*store, error) {
	pool, err := pgPool(cfg)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = pool.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.ConnectTimeoutSeconds+30)*time.Second)
	defer cancel()
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, safeDatabaseError("database connection", err)
	}
	connOK := false
	defer func() {
		if !connOK {
			_ = conn.Close()
		}
	}()
	var acquired bool
	if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", controlWriterLock).Scan(&acquired); err != nil {
		return nil, safeDatabaseError("required single-writer advisory lock capability", err)
	}
	if !acquired {
		return nil, errors.New("database is already owned by another control process or migration")
	}
	// Do not accept a server that treats this function as a no-op. Verify actual
	// exclusion from another physical connection before any schema/data write.
	competitor, err := pool.Conn(ctx)
	if err != nil {
		return nil, safeDatabaseError("writer lock verification connection", err)
	}
	var other bool
	err = competitor.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", controlWriterLock).Scan(&other)
	_ = competitor.Close()
	if err != nil {
		return nil, safeDatabaseError("single-writer exclusion verification", err)
	}
	if other {
		return nil, errors.New("database advisory lock does not exclude a second session; refusing unsafe startup")
	}
	db := &storeDB{pool: pool, conn: conn, postgres: true}
	if validate != nil {
		if err = validate(db); err != nil {
			return nil, err
		}
	}
	if initialize {
		if err = initPostgresSchema(db); err != nil {
			return nil, safeDatabaseError("database schema initialization", err)
		}
	}
	// Keep the independent health probe warm; never return the pinned writer
	// to this slot (storeDB.Close physically discards that session).
	pool.SetMaxIdleConns(1)
	ok = true
	connOK = true
	return &store{db: db}, nil
}

func initPostgresSchema(db *storeDB) error {
	// DDL is individual statements: no multi-statement prepared query or reliance
	// on PostgreSQL SERIALIZABLE.
	statements := []string{
		`CREATE TABLE IF NOT EXISTS control_schema(version INTEGER PRIMARY KEY)`,
		`INSERT INTO control_schema(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM control_schema)`,
	}
	for _, q := range statements {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	var min, max, count int
	if err := db.QueryRow("SELECT MIN(version),MAX(version),COUNT(*) FROM control_schema").Scan(&min, &max, &count); err != nil {
		return err
	}
	if min < 1 || min > schemaVersion || max != min || count != 1 {
		return errors.New("unsupported control database schema version")
	}
	statements = []string{
		`CREATE TABLE IF NOT EXISTS control_identity(name TEXT PRIMARY KEY,sha256 TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS objects(kind TEXT NOT NULL,id TEXT NOT NULL,data BYTEA NOT NULL,PRIMARY KEY(kind,id))`,
		`CREATE TABLE IF NOT EXISTS enrollments(hash TEXT PRIMARY KEY,owner TEXT NOT NULL,expires BIGINT NOT NULL,used INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS idempotency(actor TEXT NOT NULL,scope TEXT NOT NULL,key TEXT NOT NULL,request_hash TEXT NOT NULL,operation_id TEXT NOT NULL,PRIMARY KEY(actor,scope,key))`,
		`CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)`,
		`INSERT INTO settings(key,value) VALUES('policy_revision','1') ON CONFLICT(key) DO NOTHING`,
		`CREATE TABLE IF NOT EXISTS audit(seq BIGINT PRIMARY KEY,time TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL)`,
	}
	for _, q := range statements {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return migrateSchema(db, min)
}

type DatabaseCheck struct {
	Driver               string `json:"driver"`
	SchemaVersion        int    `json:"schema_version"`
	TLSVerified          bool   `json:"tls_verified"`
	SingleWriterVerified bool   `json:"single_writer_verified"`
	ContractVerified     bool   `json:"contract_verified"`
	EmptyTarget          bool   `json:"empty_target"`
}

// CheckDatabase verifies the actual endpoint, schema, lock exclusion, binary
// encoding, upsert, policy casting and rollback. It creates empty schema tables,
// but commits no fixture records and refuses a concurrently running controller.
func CheckDatabase(ctx context.Context, configFile string) (DatabaseCheck, error) {
	var result DatabaseCheck
	st, err := openPostgres(ctx, configFile)
	if err != nil {
		return result, err
	}
	defer st.close()
	cfg, err := readDatabaseConfig(configFile)
	if err != nil {
		return result, err
	}
	tx, err := st.db.Begin()
	if err != nil {
		return result, safeDatabaseError("contract transaction", err)
	}
	defer tx.Rollback()
	id := "db-check-" + fmt.Sprint(time.Now().UnixNano())
	raw := []byte{0, 1, 255, 39, 92}
	if _, err = tx.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3)", "db-check", id, raw); err != nil {
		return result, safeDatabaseError("binary contract", err)
	}
	raw = []byte{255, 0, 42}
	if _, err = tx.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data", "db-check", id, raw); err != nil {
		return result, safeDatabaseError("upsert contract", err)
	}
	var actual []byte
	if err = tx.QueryRow("SELECT data FROM objects WHERE kind=$1 AND id=$2", "db-check", id).Scan(&actual); err != nil || string(raw) != string(actual) {
		return result, errors.New("database binary round-trip contract failed")
	}
	if err = bumpPolicy(tx); err != nil {
		return result, safeDatabaseError("policy revision contract", err)
	}
	if err = tx.Rollback(); err != nil {
		return result, safeDatabaseError("rollback contract", err)
	}
	var count int
	if err = st.db.QueryRow("SELECT COUNT(*) FROM objects WHERE kind=$1 AND id=$2", "db-check", id).Scan(&count); err != nil || count != 0 {
		return result, errors.New("database rollback contract failed")
	}
	emptyErr := targetEmpty(st.db)
	if emptyErr != nil && !errors.Is(emptyErr, errTargetNotEmpty) {
		return result, safeDatabaseError("target emptiness check", emptyErr)
	}
	var identities int
	if err = st.db.QueryRow("SELECT COUNT(*) FROM control_identity").Scan(&identities); err != nil {
		return result, safeDatabaseError("target identity emptiness check", err)
	}
	result = DatabaseCheck{Driver: cfg.Driver, SchemaVersion: schemaVersion, TLSVerified: !cfg.AllowInsecureLoopbackTest, SingleWriterVerified: true, ContractVerified: true, EmptyTarget: emptyErr == nil && identities == 0}
	return result, nil
}
