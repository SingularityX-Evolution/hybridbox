package control

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type generation interface {
	Handler() http.Handler
	stopCreatorSessions()
	Close() error
	writerLost(context.Context) (bool, error)
}

type supervisorOptions struct {
	interval, checkTimeout, retryMin, retryMax time.Duration
	requestTimeout                             time.Duration
}

// Supervisor keeps the HTTP/TLS listener stable across cloud writer failures.
// It replaces whole verified server generations, never a connection beneath a
// request and never a failed SQL statement or uncertain commit.
type Supervisor struct {
	ctx       context.Context
	cancel    context.CancelFunc
	tls       *tls.Config
	mu        sync.Mutex
	current   generation
	accepting bool
	closed    bool
	active    sync.WaitGroup
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
	open      func(context.Context) (generation, error)
	opts      supervisorOptions
	logger    *log.Logger
}

func NewSupervisor(ctx context.Context, cfg Config) (*Supervisor, error) {
	if err := checkDatabasePaths(cfg.StateDir, cfg.DatabaseConfigFile); err != nil {
		return nil, err
	}
	var before map[string]string
	var err error
	if cfg.DatabaseConfigFile != "" {
		// Cloud identities must already exist or be generated during the first
		// startup. Pin the private database configuration before that startup reads it.
		raw, readErr := os.ReadFile(cfg.DatabaseConfigFile)
		if readErr != nil {
			return nil, errors.New("cannot verify control recovery database configuration")
		}
		before = map[string]string{cfg.DatabaseConfigFile: digestBytes(raw)}
	}
	initial, err := newServer(ctx, cfg, false)
	if err != nil {
		return nil, err
	}
	// Freeze the validated audience list across writer recovery generations.
	cfg.ExtraClientIDs = initial.cfg.ExtraClientIDs
	tc, err := initial.TLSConfig()
	if err != nil {
		_ = initial.Close()
		return nil, err
	}
	cloud := initial.store.db.cloud()
	var seal map[string]string
	if cloud {
		seal, err = generationFiles(cfg)
		if err == nil && seal[cfg.DatabaseConfigFile] != before[cfg.DatabaseConfigFile] {
			err = errors.New("database configuration changed during startup")
		}
		if err != nil {
			_ = initial.Close()
			return nil, err
		}
	}
	open := func(ctx context.Context) (generation, error) {
		if err := verifyGenerationFiles(cfg, seal); err != nil {
			return nil, err
		}
		candidate, err := newServer(ctx, cfg, true)
		if err != nil {
			return nil, err
		}
		// Re-read after startup too: files must not drift during validation.
		_, tlsErr := candidate.TLSConfig()
		err = errors.Join(tlsErr, verifyGenerationFiles(cfg, seal), ctx.Err())
		if err != nil {
			_ = candidate.Close()
			return nil, err
		}
		return candidate, nil
	}
	if err := ctx.Err(); err != nil {
		_ = initial.Close()
		return nil, err
	}
	return newSupervisor(ctx, initial, tc, cloud, open, supervisorOptions{
		interval: 2 * time.Second, checkTimeout: 5 * time.Second,
		retryMin: time.Second, retryMax: 30 * time.Second, requestTimeout: 30 * time.Second,
	}), nil
}

func newSupervisor(parent context.Context, initial generation, tc *tls.Config, cloud bool,
	open func(context.Context) (generation, error), opts supervisorOptions) *Supervisor {
	ctx, cancel := context.WithCancel(parent)
	s := &Supervisor{ctx: ctx, cancel: cancel, tls: tc, current: initial, accepting: true,
		done: make(chan struct{}), open: open, opts: opts, logger: log.Default()}
	if cloud {
		go s.run()
	} else {
		// SQLite retains the original lifecycle and has no recovery monitor.
		close(s.done)
	}
	return s
}

func (s *Supervisor) TLSConfig() *tls.Config { return s.tls }
func (s *Supervisor) Handler() http.Handler  { return s }

// HTTPServer applies the same HTTP limits to the public and device listeners.
func (s *Supervisor) HTTPServer(tc *tls.Config) *http.Server {
	return &http.Server{
		Handler: s.Handler(), TLSConfig: tc,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second,
	}
}

func (s *Supervisor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if !s.accepting || s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "1")
		if r.URL.Path == "/healthz" {
			write(w, http.StatusServiceUnavailable, map[string]string{"status": "database_unavailable"})
		} else {
			writeError(w, databaseUnavailable())
		}
		return
	}
	g := s.current
	// Add and the gate transition share this mutex. Once retirement starts,
	// no request can be added to the generation whose handlers we are draining.
	s.active.Add(1)
	s.mu.Unlock()
	defer s.active.Done()
	// The creator handshake and each subsequent frame have their own
	// budgets. A whole-request deadline would also kill healthy streams.
	if isCreatorSession(r) {
		g.Handler().ServeHTTP(w, r)
		return
	}
	// Bound authentication/JWKS waits and abandoned HTTP requests. Store SQL
	// deliberately retains its own driver deadlines and is never replayed.
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.requestTimeout)
	defer cancel()
	g.Handler().ServeHTTP(w, r.WithContext(ctx))
}

func (s *Supervisor) retire() error {
	s.mu.Lock()
	s.accepting = false
	g := s.current
	s.current = nil
	s.mu.Unlock()
	// Close waits for active handlers before releasing the writer. Interrupt
	// long-lived sessions first, including those still registering.
	if g != nil {
		g.stopCreatorSessions()
	}
	s.active.Wait()
	if g != nil {
		return g.Close()
	}
	return nil
}

func (s *Supervisor) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.accepting = false
		s.cancel()
		s.mu.Unlock()
		// Join an in-progress constructor; do not abandon a goroutine that may
		// subsequently acquire the writer lock. run closes unpublishable candidates.
		<-s.done
		s.closeErr = s.retire()
	})
	return s.closeErr
}

func (s *Supervisor) run() {
	defer close(s.done)
	for waitSupervisor(s.ctx, s.opts.interval) {
		s.mu.Lock()
		g := s.current
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(s.ctx, s.opts.checkTimeout)
		lost, err := g.writerLost(ctx)
		cancel()
		if err != nil || !lost {
			continue // Busy/cancelled checks and failed independent probes are not loss.
		}
		s.logger.Print("control_recovery stage=writer_lost")
		if err := s.retire(); err != nil {
			// A subsequent New must still prove both local and database exclusion.
			s.logger.Print("control_recovery stage=retire_failed")
		}
		backoff := s.opts.retryMin
		for s.ctx.Err() == nil {
			candidate, err := s.open(s.ctx)
			if err == nil {
				s.mu.Lock()
				if s.closed || s.ctx.Err() != nil {
					s.mu.Unlock()
					_ = candidate.Close()
					return
				}
				s.current = candidate
				s.accepting = true
				s.mu.Unlock()
				s.logger.Print("control_recovery stage=ready")
				break
			}
			s.logger.Print("control_recovery stage=startup_failed")
			if !waitSupervisor(s.ctx, backoff) {
				return
			}
			backoff = min(backoff*2, s.opts.retryMax)
		}
	}
}

func waitSupervisor(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

// This is a local driver-state check, not a SQL Ping. Only a confirmed closed
// writer triggers recovery; waiting for a busy server is not evidence of loss.
func (s *Server) writerLost(ctx context.Context) (bool, error) {
	if !s.store.db.cloud() {
		return false, nil
	}
	if err := s.mu.LockContext(ctx); err != nil {
		return false, err
	}
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	err := s.store.db.writerAvailable()
	if errors.Is(err, errWriterUnavailable) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, driver.ErrBadConn) {
		s.identityPolicy.invalidate()
		return true, nil
	}
	return false, err
}

func generationFiles(cfg Config) (map[string]string, error) {
	files := make(map[string]string, len(identityFiles)+1)
	for _, name := range identityFiles {
		path := filepath.Join(cfg.StateDir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("cannot verify control recovery identity")
		}
		files[path] = digestBytes(raw)
	}
	// Deliberate configuration changes (including password rotation) require a
	// normal restart, never silently switching database authority during recovery.
	raw, err := os.ReadFile(cfg.DatabaseConfigFile)
	if err != nil {
		return nil, errors.New("cannot verify control recovery database configuration")
	}
	files[cfg.DatabaseConfigFile] = digestBytes(raw)
	return files, nil
}

func verifyGenerationFiles(cfg Config, expected map[string]string) error {
	current, err := generationFiles(cfg)
	if err != nil {
		return err
	}
	for path, hash := range expected {
		if current[path] != hash {
			return errors.New("control recovery identity or database configuration changed; explicit restart required")
		}
	}
	return nil
}

// Called after acquiring and checking the writer lock, before any startup DDL
// or binding writes. A lost connection must never turn a missing/empty database
// into a new workspace or silently adopt a different trust domain.
func validateRecoveryStore(db *storeDB, cfg Config) error {
	for _, query := range []string{
		"SELECT kind,id,data FROM objects WHERE 1=0",
		"SELECT hash,owner,expires,used FROM enrollments WHERE 1=0",
		"SELECT actor,scope,key,request_hash,operation_id FROM idempotency WHERE 1=0",
		"SELECT key,value FROM settings WHERE 1=0",
		"SELECT seq,time,actor,action,target FROM audit WHERE 1=0",
		"SELECT name,sha256 FROM control_identity WHERE 1=0",
	} {
		rows, err := db.Query(query)
		if err != nil {
			return errors.New("control recovery requires complete existing tables")
		}
		err = errors.Join(rows.Err(), rows.Close())
		if err != nil {
			return errors.New("control recovery could not validate existing tables")
		}
	}
	if err := validateTables(db, schemaTables); err != nil {
		return errors.New("control recovery requires all current schema tables")
	}
	var minimum, maximum, count int
	if err := db.QueryRow("SELECT MIN(version),MAX(version),COUNT(*) FROM control_schema").Scan(&minimum, &maximum, &count); err != nil || minimum != schemaVersion || maximum != schemaVersion || count != 1 {
		return errors.New("control recovery requires the existing supported schema")
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM control_identity").Scan(&count); err != nil || count != len(identityFiles) {
		return errors.New("control recovery requires complete existing identity binding")
	}
	for key, value := range map[string]string{"project": cfg.Project, "oidc_issuer": cfg.Issuer, "oidc_client": cfg.ClientID} {
		var existing string
		if err := db.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&existing); err != nil || existing != value {
			return errors.New("control recovery requires the original persisted trust domain")
		}
	}
	if revision, err := policyRevision(db); err != nil || revision < 1 {
		return errors.New("control recovery requires an existing valid policy revision")
	}
	validProjects := map[string]bool{cfg.Project: true}
	rows, err := db.Query("SELECT project_id FROM projects")
	if err != nil {
		return errors.New("control recovery could not read existing projects")
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil || !protocol.ValidID(id) {
			_ = rows.Close()
			return errors.New("control recovery found invalid project identity")
		}
		validProjects[id] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return errors.New("control recovery could not validate projects")
	}
	objects, err := listKinds(db, "node", "sandbox", "operation")
	if err != nil {
		return errors.New("control recovery could not read existing resources")
	}
	nodes, nodeErr := decodeKind[protocol.Node](objects, "node")
	sandboxes, sandboxErr := decodeKind[protocol.Sandbox](objects, "sandbox")
	operations, operationErr := decodeKind[protocol.Operation](objects, "operation")
	if errors.Join(nodeErr, sandboxErr, operationErr) != nil {
		return errors.New("control recovery found invalid persisted resources")
	}
	for _, node := range nodes {
		if !protocol.ValidID(node.ID) || !protocol.ValidID(node.Project) || !validProjects[node.Project] || node.Owner == "" {
			return errors.New("control recovery found invalid persisted node identity")
		}
	}
	for _, sandbox := range sandboxes {
		if sandbox.Validate() != nil || !protocol.ValidID(sandbox.Project) || !validProjects[sandbox.Project] || sandbox.Owner == "" {
			return errors.New("control recovery found invalid persisted sandbox identity")
		}
	}
	for _, operation := range operations {
		if !protocol.ValidID(operation.ID) || !protocol.ValidID(operation.Project) || !validProjects[operation.Project] || operation.Actor == "" {
			return errors.New("control recovery found invalid persisted operation identity")
		}
	}
	return (&store{db: db}).verifyIdentityFiles(cfg.StateDir, false)
}
