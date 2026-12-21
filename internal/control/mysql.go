package control

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
)

func openCloudStore(ctx context.Context, path string) (*store, error) {
	return openCloudStoreChecked(ctx, path, nil)
}

func openCloudStoreChecked(ctx context.Context, path string, validate func(*storeDB) error) (*store, error) {
	cfg, err := readDatabaseConfig(path)
	if err != nil {
		return nil, err
	}
	if cfg.Driver == "mysql" {
		return openMySQLChecked(ctx, cfg, validate)
	}
	return openPostgresChecked(ctx, path, validate)
}

type silentMySQLLogger struct{}

func (silentMySQLLogger) Print(...any) {} // Driver diagnostics may contain endpoint or query data.

func mysqlConfig(cfg DatabaseConfig) (*mysql.Config, error) {
	c := mysql.NewConfig()
	c.User, c.Passwd, c.DBName = cfg.User, cfg.Password, cfg.Database
	c.Net, c.Addr = "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))
	c.Timeout = time.Duration(cfg.ConnectTimeoutSeconds) * time.Second
	c.ReadTimeout, c.WriteTimeout = 20*time.Second, 20*time.Second
	c.Logger = silentMySQLLogger{}
	// utf8mb4 is safe for driver-side parameter escaping. One COM_QUERY avoids
	// the extra prepare/execute/close round trips for every remote store access.
	if err := c.Apply(mysql.Charset("utf8mb4", "utf8mb4_bin")); err != nil {
		return nil, err
	}
	c.InterpolateParams = true
	c.Params = map[string]string{"sql_mode": "'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'"}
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
		c.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Host, RootCAs: roots}
	}
	return c, nil
}

func mysqlErrorCode(err error) (uint16, bool) {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Number, true
	}
	return 0, false
}

func mysqlWriterName(database string) string {
	// Database identifiers can be case insensitive. Case variants must never
	// result in different locks for the same schema.
	sum := sha256.Sum256([]byte(strings.ToLower(database)))
	return "hybridbox:" + hex.EncodeToString(sum[:24])
}

func acquireMySQLWriter(ctx context.Context, pool *sql.DB, conn *sql.Conn, database string) error {
	name := mysqlWriterName(database)
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?,1)", name).Scan(&acquired); err != nil {
		return safeDatabaseError("required single-writer named lock capability", err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("database is already owned by another control process or named locks are unavailable")
	}
	competitor, err := pool.Conn(ctx)
	if err != nil {
		return safeDatabaseError("writer lock verification connection", err)
	}
	defer competitor.Close()
	var other sql.NullInt64
	if err = competitor.QueryRowContext(ctx, "SELECT GET_LOCK(?,1)", name).Scan(&other); err != nil {
		return safeDatabaseError("single-writer exclusion verification", err)
	}
	if !other.Valid || other.Int64 != 0 {
		return errors.New("database named lock does not exclude a second session; refusing unsafe startup")
	}
	return nil
}

func openMySQL(ctx context.Context, cfg DatabaseConfig) (*store, error) {
	return openMySQLChecked(ctx, cfg, nil)
}

func openMySQLChecked(ctx context.Context, cfg DatabaseConfig, validate func(*storeDB) error) (*store, error) {
	c, err := mysqlConfig(cfg)
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(c)
	if err != nil {
		return nil, safeDatabaseError("initialize MySQL driver", err)
	}
	pool := sql.OpenDB(connector)
	pool.SetMaxOpenConns(2)
	pool.SetMaxIdleConns(0)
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
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if err = acquireMySQLWriter(ctx, pool, conn, cfg.Database); err != nil {
		return nil, err
	}
	db := &storeDB{pool: pool, conn: conn, mysql: true}
	if validate != nil {
		if err = validate(db); err != nil {
			return nil, err
		}
	}
	if err = initMySQLSchema(db); err != nil {
		return nil, safeDatabaseError("database schema initialization", err)
	}
	// Only after startup lock/schema checks may the non-writer slot be reused
	// by health probes. The writer remains pinned and is discarded on shutdown.
	pool.SetMaxIdleConns(1)
	ok = true
	return &store{db: db}, nil
}

func initMySQLSchema(db *storeDB) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS control_schema(version INTEGER PRIMARY KEY) ENGINE=InnoDB`,
		`INSERT INTO control_schema(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM control_schema)`,
	} {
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
	// Binary keys preserve case and trailing spaces, independent of database
	// collation. Strict SQL mode rejects oversize keys rather than truncating.
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS control_identity(name VARBINARY(255) PRIMARY KEY,sha256 CHAR(64) NOT NULL) ENGINE=InnoDB`,
		`CREATE TABLE IF NOT EXISTS objects(kind VARBINARY(255) NOT NULL,id VARBINARY(2048) NOT NULL,data LONGBLOB NOT NULL,PRIMARY KEY(kind,id)) ENGINE=InnoDB`,
		`CREATE TABLE IF NOT EXISTS enrollments(hash VARBINARY(64) PRIMARY KEY,owner LONGTEXT NOT NULL,expires BIGINT NOT NULL,used INTEGER NOT NULL DEFAULT 0) ENGINE=InnoDB`,
		"CREATE TABLE IF NOT EXISTS idempotency(actor VARBINARY(1024) NOT NULL,scope VARBINARY(1024) NOT NULL,`key` VARBINARY(1024) NOT NULL,request_hash TEXT NOT NULL,operation_id TEXT NOT NULL,PRIMARY KEY(actor,scope,`key`)) ENGINE=InnoDB",
		"CREATE TABLE IF NOT EXISTS settings(`key` VARBINARY(1024) PRIMARY KEY,value LONGTEXT NOT NULL) ENGINE=InnoDB",
		"INSERT INTO settings(key,value) VALUES('policy_revision','1') ON CONFLICT(key) DO NOTHING",
		`CREATE TABLE IF NOT EXISTS audit(seq BIGINT PRIMARY KEY,time TEXT NOT NULL,actor LONGTEXT NOT NULL,action TEXT NOT NULL,target LONGTEXT NOT NULL) ENGINE=InnoDB`,
	} {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return migrateSchemaV2(db, min)
}

var mysqlConflict = regexp.MustCompile(`(?i)^ON\s+CONFLICT\s*\(\s*([a-z_][a-z0-9_]*)(?:\s*,\s*[a-z_][a-z0-9_]*)*\s*\)\s+DO\s+(NOTHING|UPDATE\s+SET)\b`)

var mysqlAmbiguousConflict = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+(organizations|projects)\b`)

func mysqlIdentifier(name string) string {
	if strings.EqualFold(name, "key") {
		return "`" + name + "`"
	}
	return name
}

// MySQL matches every unique index. Never translate an upsert on
// organizations or projects (a different slug could match), or conditional
// updates with WHERE. Leave unsupported statements untranslated to fail closed.
// Only the store's fixed SQL vocabulary is adapted. Values remain parameters;
// quoted SQL literals/identifiers are copied verbatim and never rewritten.
func mysqlStatement(q string, args []any) (string, []any) {
	original := q
	upsert := false
	q = strings.ReplaceAll(q, "CAST(CAST(value AS BIGINT)+1 AS TEXT)", "CAST(CAST(value AS SIGNED)+1 AS CHAR)")
	var b strings.Builder
	var bound []any
	var previousWord string
	for i := 0; i < len(q); {
		if q[i] == '\'' || q[i] == '"' || q[i] == '`' {
			start, quote := i, q[i]
			i++
			for i < len(q) {
				if q[i] == '\\' {
					i += 2
					continue
				}
				if q[i] == quote {
					i++
					if i < len(q) && q[i] == quote {
						i++
						continue
					}
					break
				}
				i++
			}
			if i > len(q) {
				i = len(q)
			}
			b.WriteString(q[start:i])
			continue
		}
		if q[i] == '$' && i+1 < len(q) && q[i+1] >= '0' && q[i+1] <= '9' {
			start := i + 1
			i++
			for i < len(q) && q[i] >= '0' && q[i] <= '9' {
				i++
			}
			n, err := strconv.Atoi(q[start:i])
			if err != nil || n < 1 || n > len(args) {
				return q, args
			}
			b.WriteByte('?')
			bound = append(bound, args[n-1])
			continue
		}
		if (q[i] >= 'a' && q[i] <= 'z') || (q[i] >= 'A' && q[i] <= 'Z') || q[i] == '_' {
			start := i
			i++
			for i < len(q) && ((q[i] >= 'a' && q[i] <= 'z') || (q[i] >= 'A' && q[i] <= 'Z') || (q[i] >= '0' && q[i] <= '9') || q[i] == '_') {
				i++
			}
			word := q[start:i]
			if upsert && strings.EqualFold(word, "WHERE") {
				return original, args
			}
			if strings.EqualFold(word, "ON") {
				if match := mysqlConflict.FindStringSubmatch(q[start:]); match != nil {
					if mysqlAmbiguousConflict.MatchString(q) {
						return original, args
					}
					i = start + len(match[0])
					b.WriteString("ON DUPLICATE KEY UPDATE")
					if strings.EqualFold(match[2], "NOTHING") {
						// A self-assignment keeps strict-mode errors visible.
						name := mysqlIdentifier(match[1])
						b.WriteString(" " + name + "=" + name)
					} else {
						upsert = true
					}
					continue
				}
			}
			if upsert && strings.EqualFold(word, "excluded") && i < len(q) && q[i] == '.' {
				i++
				col := i
				for i < len(q) && (q[i] >= 'a' && q[i] <= 'z' || q[i] >= 'A' && q[i] <= 'Z' || q[i] >= '0' && q[i] <= '9' || q[i] == '_') {
					i++
				}
				b.WriteString("VALUES(" + mysqlIdentifier(q[col:i]) + ")")
				continue
			}
			// Preserve KEY in constraints and native upserts while quoting the settings column.
			if strings.EqualFold(word, "key") && (strings.EqualFold(previousWord, "PRIMARY") ||
				strings.EqualFold(previousWord, "DUPLICATE") || strings.EqualFold(previousWord, "UNIQUE") ||
				strings.EqualFold(previousWord, "FOREIGN")) {
				b.WriteString(word)
			} else {
				b.WriteString(mysqlIdentifier(word))
			}
			previousWord = word
			continue
		}
		b.WriteByte(q[i])
		i++
	}
	if bound == nil {
		bound = args
	}
	return b.String(), bound
}
