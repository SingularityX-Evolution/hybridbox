package control

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

const (
	snapshotTicketTTL         = 10 * time.Minute
	defaultSnapshotGCInterval = 1 * time.Minute
	defaultSnapshotGCGrace    = 1 * time.Hour
	snapshotControlHost       = "https://control.internal"
	snapshotSessionChunkKey   = "__control_session__"
	snapshotKeyChunkKey       = "__control_key__"
	kindSnapshotOp            = "snapshot-op"
	kindSnapshotRestorePin    = "snapshot-restore-pin"
	kindSnapshotMeterCursor   = "snapshot-meter-cursor"
	maxPresignBatch           = 1024
)

func init() {
	newSnapshotManager = buildSnapshotManager
}

type restorePin struct {
	OperationID string    `json:"operation_id"`
	SnapshotID  string    `json:"snapshot_id"`
	SandboxID   string    `json:"sandbox_id"`
	Project     string    `json:"project"`
	CreatedAt   time.Time `json:"created_at"`
}

type snapshotMeterCursor struct {
	SnapshotID    string `json:"snapshot_id"`
	LastSettledMS int64  `json:"last_settled_ms"`
}

type activeTransferSession struct {
	TokenID     string
	SnapshotID  string
	Project     string
	NodeID      string
	OperationID string
	Action      string // "export" or "restore"
	WrappedDEK  string
	ExpiresAt   time.Time
}

type snapshotCreateResponse struct {
	Operation  protocol.Operation `json:"operation"`
	Snapshot   protocol.Snapshot  `json:"snapshot"`
	SnapshotID string             `json:"snapshot_id"`
}

type snapshotManagerImpl struct {
	s             *Server
	kek           *snapshot.KEKRing
	store         snapshot.ObjectStore
	localStore    *snapshot.LocalStore
	explicitBase  string
	sessionHMAC   []byte
	gcInterval    time.Duration
	gcGracePeriod time.Duration

	originMu       sync.RWMutex
	observedOrigin string

	sessMu   sync.RWMutex
	sessions map[string]activeTransferSession

	gcCancel context.CancelFunc
	gcWG     sync.WaitGroup
	closeMu  sync.Once
	closeErr error
}

func snapshotConfigured(cfg Config) bool {
	return cfg.SnapshotStoreURL != "" || cfg.SnapshotStoreBucket != "" ||
		cfg.SnapshotStorePrefix != "" || cfg.SnapshotStoreRegion != "" ||
		cfg.SnapshotStoreLocalDir != "" || cfg.SnapshotKEKPath != ""
}

func buildSnapshotManager(ctx context.Context, s *Server) (snapshotManager, error) {
	cfg := s.cfg
	if !snapshotConfigured(cfg) {
		return unavailableSnapshots{}, nil
	}
	if cfg.SnapshotKEKPath == "" {
		return nil, errors.New("snapshot KEK path is required when snapshot storage is configured")
	}
	kek, err := snapshot.LoadKEKRing(cfg.SnapshotKEKPath)
	if err != nil {
		return nil, err
	}

	var objStore snapshot.ObjectStore
	var localStore *snapshot.LocalStore
	var explicitBase string

	switch {
	case cfg.SnapshotStoreLocalDir != "":
		if cfg.SnapshotStoreBucket != "" {
			return nil, errors.New("configure either local snapshot directory or S3 bucket, not both")
		}
		if cfg.SnapshotStoreURL != "" {
			explicitBase, err = snapshot.ValidateOriginURL(cfg.SnapshotStoreURL)
			if err != nil {
				return nil, fmt.Errorf("invalid local snapshot base URL: %w", err)
			}
		}
		localStore, err = snapshot.NewLocalStore(cfg.SnapshotStoreLocalDir, cfg.SnapshotStorePrefix, kek.DeriveSigningKey("local-store"))
		if err != nil {
			return nil, err
		}
		objStore = localStore
	case cfg.SnapshotStoreURL != "":
		accessKey := firstNonEmptyEnv("HBX_SNAPSHOT_S3_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID")
		secretKey := firstNonEmptyEnv("HBX_SNAPSHOT_S3_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY")
		sessionToken := firstNonEmptyEnv("HBX_SNAPSHOT_S3_SESSION_TOKEN", "AWS_SESSION_TOKEN")
		s3Store, err := snapshot.NewS3Store(snapshot.S3Config{
			EndpointURL:     cfg.SnapshotStoreURL,
			Bucket:          cfg.SnapshotStoreBucket,
			Prefix:          cfg.SnapshotStorePrefix,
			Region:          cfg.SnapshotStoreRegion,
			AccessKeyID:     accessKey,
			SecretAccessKey: secretKey,
			SessionToken:    sessionToken,
		})
		if err != nil {
			return nil, err
		}
		objStore = s3Store
	default:
		return nil, errors.New("snapshot storage backend (--snapshot-store-local-dir or --snapshot-store-url) is required")
	}

	gcCtx, gcCancel := context.WithCancel(ctx)
	mgr := &snapshotManagerImpl{
		s:             s,
		kek:           kek,
		store:         objStore,
		localStore:    localStore,
		explicitBase:  explicitBase,
		sessionHMAC:   kek.DeriveSigningKey("control-session"),
		gcInterval:    defaultSnapshotGCInterval,
		gcGracePeriod: defaultSnapshotGCGrace,
		sessions:      make(map[string]activeTransferSession),
		gcCancel:      gcCancel,
	}
	mgr.gcWG.Add(1)
	go mgr.gcLoop(gcCtx)
	return mgr, nil
}

func firstNonEmptyEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

func (m *snapshotManagerImpl) Close() error {
	m.closeMu.Do(func() {
		if m.gcCancel != nil {
			m.gcCancel()
		}
		m.gcWG.Wait()
		if m.localStore != nil {
			m.closeErr = m.localStore.Close()
		}
	})
	return m.closeErr
}

func (m *snapshotManagerImpl) setObservedOrigin(r *http.Request) {
	if r == nil || r.Host == "" {
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	origin, err := snapshot.ValidateOriginURL(scheme + "://" + r.Host)
	if err != nil {
		return
	}
	m.originMu.Lock()
	m.observedOrigin = origin
	m.originMu.Unlock()
}

func (m *snapshotManagerImpl) controlBaseURL() string {
	if m.explicitBase != "" {
		return m.explicitBase
	}
	m.originMu.RLock()
	obs := m.observedOrigin
	m.originMu.RUnlock()
	if obs != "" {
		return obs
	}
	return snapshotControlHost
}

func (m *snapshotManagerImpl) manifestObjectKey(projectID, snapshotID string) (string, error) {
	scope := m.kek.ProjectScopeHMAC(projectID)
	return snapshot.JoinObjectKey(m.store.Prefix(), "manifests", scope, snapshotID+".json")
}

func (m *snapshotManagerImpl) chunkKeyPrefix(projectID string) (string, error) {
	scope := m.kek.ProjectScopeHMAC(projectID)
	k, err := snapshot.JoinObjectKey(m.store.Prefix(), "chunks", scope)
	if err != nil {
		return "", err
	}
	return k + "/", nil
}

func (m *snapshotManagerImpl) signSession(action, tokenID, snapshotID, nodeID string, exp int64) string {
	mac := hmac.New(sha256.New, m.sessionHMAC)
	_, _ = mac.Write([]byte("hybridbox-snap-sess-v1\n"))
	_, _ = mac.Write([]byte(action))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(tokenID))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(snapshotID))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(nodeID))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(strconv.FormatInt(exp, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *snapshotManagerImpl) registerSession(sess activeTransferSession) (string, error) {
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	sess.TokenID = hex.EncodeToString(rnd[:])
	now := m.s.now()
	m.sessMu.Lock()
	for id, existing := range m.sessions {
		if !existing.ExpiresAt.After(now) {
			delete(m.sessions, id)
		}
	}
	m.sessions[sess.TokenID] = sess
	m.sessMu.Unlock()
	return sess.TokenID, nil
}

func (m *snapshotManagerImpl) revokeOperationSessions(opID string) {
	m.sessMu.Lock()
	for id, sess := range m.sessions {
		if sess.OperationID == opID {
			delete(m.sessions, id)
		}
	}
	m.sessMu.Unlock()
}

func (m *snapshotManagerImpl) revokeProjectSessions(projectID string) {
	m.sessMu.Lock()
	for id, sess := range m.sessions {
		if sess.Project == projectID {
			delete(m.sessions, id)
		}
	}
	m.sessMu.Unlock()
}

// ServeObjectTransfer runs completely outside Server.mu and API body limits.
func (m *snapshotManagerImpl) ServeObjectTransfer(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, snapshotObjectPrefix) {
		return false
	}
	rel := strings.TrimPrefix(r.URL.Path, snapshotObjectPrefix)
	switch {
	case strings.HasPrefix(rel, "obj/"):
		if m.localStore == nil {
			http.Error(w, "local object storage disabled", http.StatusNotFound)
			return true
		}
		objectKey := strings.TrimPrefix(rel, "obj/")
		m.localStore.ServeObject(w, r, objectKey, m.s.now())
		return true
	case strings.HasPrefix(rel, "session/"):
		m.serveTransferSession(w, r, strings.TrimPrefix(rel, "session/"))
		return true
	case strings.HasPrefix(rel, "key/"):
		m.serveRestoreKey(w, r, strings.TrimPrefix(rel, "key/"))
		return true
	default:
		http.Error(w, "unknown snapshot transfer endpoint", http.StatusNotFound)
		return true
	}
}

func (m *snapshotManagerImpl) verifyNodeTLS(r *http.Request, expectedNodeID string) error {
	if r.TLS == nil {
		return nil
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return errors.New("node mTLS certificate required")
	}
	leaf := r.TLS.PeerCertificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(m.s.ca)
	inter := x509.NewCertPool()
	for _, c := range r.TLS.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   m.s.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return errors.New("device certificate verification failed")
	}
	if leaf.Subject.CommonName != expectedNodeID {
		return errors.New("device identity mismatch")
	}
	return nil
}

func (m *snapshotManagerImpl) authenticateSession(r *http.Request, action, snapshotID string) (activeTransferSession, error) {
	if !protocol.ValidID(snapshotID) {
		return activeTransferSession{}, errors.New("invalid snapshot ID")
	}
	q := r.URL.Query()
	tokenID := q.Get("tok")
	nodeID := q.Get("node")
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	if err != nil || tokenID == "" || !protocol.ValidID(nodeID) || m.s.now().Unix() > exp {
		return activeTransferSession{}, errors.New("transfer session expired or malformed")
	}
	expectedSig := m.signSession(action, tokenID, snapshotID, nodeID, exp)
	gotSig := q.Get("sig")
	if len(gotSig) != len(expectedSig) || subtle.ConstantTimeCompare([]byte(gotSig), []byte(expectedSig)) != 1 {
		return activeTransferSession{}, errors.New("invalid transfer session signature")
	}
	if err := m.verifyNodeTLS(r, nodeID); err != nil {
		return activeTransferSession{}, err
	}
	m.sessMu.RLock()
	sess, ok := m.sessions[tokenID]
	m.sessMu.RUnlock()
	if !ok || sess.Action != action || sess.SnapshotID != snapshotID || sess.NodeID != nodeID || !sess.ExpiresAt.After(m.s.now()) {
		return activeTransferSession{}, errors.New("transfer session revoked or expired")
	}
	return sess, nil
}

func (m *snapshotManagerImpl) serveTransferSession(w http.ResponseWriter, r *http.Request, snapshotID string) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess, err := m.authenticateSession(r, "export", snapshotID)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Action string `json:"action"`
		Chunks []struct {
			ChunkKey  string `json:"chunk_key"`
			SizeBytes int64  `json:"size_bytes"`
		} `json:"chunks,omitempty"`
	}
	if err := read(r, &req); err != nil {
		writeError(w, err)
		return
	}
	switch req.Action {
	case "open":
		bundle, err := m.kek.UnwrapDEKBundle(sess.Project, sess.SnapshotID, sess.WrappedDEK)
		if err != nil {
			http.Error(w, "unable to unwrap snapshot key", http.StatusInternalServerError)
			return
		}
		write(w, http.StatusOK, map[string]any{
			"dek_bundle":         bundle,
			"project_scope_hmac": m.kek.ProjectScopeHMAC(sess.Project),
			"chunk_prefix":       m.store.Prefix(),
		})
	case "presign":
		if len(req.Chunks) == 0 || len(req.Chunks) > maxPresignBatch {
			writeError(w, fail(400, "invalid_request", "invalid chunk presign batch size"))
			return
		}
		prefix, err := m.chunkKeyPrefix(sess.Project)
		if err != nil {
			http.Error(w, "chunk prefix unavailable", http.StatusInternalServerError)
			return
		}
		now := m.s.now()
		ttl := sess.ExpiresAt.Sub(now)
		if ttl <= 0 {
			http.Error(w, "transfer session expired", http.StatusForbidden)
			return
		}
		baseURL := m.controlBaseURL()
		urls := make([]protocol.SnapshotPresignedURL, 0, len(req.Chunks))
		for _, item := range req.Chunks {
			if err := snapshot.ValidateObjectKey(item.ChunkKey); err != nil || !strings.HasPrefix(item.ChunkKey, prefix) {
				writeError(w, fail(403, "forbidden", "chunk key outside project scope"))
				return
			}
			digest := path.Base(item.ChunkKey)
			if len(digest) != 64 || !validDigest(digest) || item.SizeBytes <= 0 || item.SizeBytes > snapshot.MaxChunkCipherBytes {
				writeError(w, fail(400, "invalid_request", "invalid chunk digest or size"))
				return
			}
			signed, err := m.store.PresignPut(baseURL, item.ChunkKey, now, ttl, item.SizeBytes)
			if err != nil {
				http.Error(w, "failed to presign chunk upload", http.StatusInternalServerError)
				return
			}
			urls = append(urls, signed)
		}
		write(w, http.StatusOK, map[string]any{"chunks": urls})
	default:
		writeError(w, fail(400, "invalid_request", "unsupported session action"))
	}
}

func (m *snapshotManagerImpl) serveRestoreKey(w http.ResponseWriter, r *http.Request, snapshotID string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess, err := m.authenticateSession(r, "restore", snapshotID)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	bundle, err := m.kek.UnwrapDEKBundle(sess.Project, sess.SnapshotID, sess.WrappedDEK)
	if err != nil {
		http.Error(w, "unable to unwrap restore key", http.StatusInternalServerError)
		return
	}
	write(w, http.StatusOK, map[string]any{"dek_bundle": bundle})
}

func (m *snapshotManagerImpl) HandleSnapshotRoute(w http.ResponseWriter, r *http.Request, a actor) error {
	m.setObservedOrigin(r)
	p := r.URL.Path
	parts := strings.Split(strings.TrimPrefix(p, "/v1/"), "/")
	switch {
	case len(parts) == 3 && parts[0] == "sandboxes" && parts[2] == "snapshots":
		if r.Method != http.MethodPost {
			return fail(405, "method", "unsupported method")
		}
		return m.createSnapshot(w, r, a, parts[1])
	case p == "/v1/snapshots":
		if r.Method != http.MethodGet {
			return fail(405, "method", "unsupported method")
		}
		return m.listSnapshots(w, r, a)
	case len(parts) == 2 && parts[0] == "snapshots":
		switch r.Method {
		case http.MethodGet:
			return m.getSnapshot(w, r, a, parts[1])
		case http.MethodDelete:
			return m.deleteSnapshot(w, r, a, parts[1])
		default:
			return fail(405, "method", "unsupported method")
		}
	default:
		return fail(404, "not_found", "endpoint not found")
	}
}

func validSnapshotName(name string) bool {
	if len(name) > 128 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (m *snapshotManagerImpl) canReadSnapshot(q querier, a actor, snap protocol.Snapshot) (bool, error) {
	if !m.s.inProject(a, snap.Project) {
		return false, nil
	}
	if canRead(a, snap.Owner) {
		return true, nil
	}
	b, err := get[protocol.Sandbox](q, "sandbox", snap.SourceSandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, databaseUnavailable()
	}
	access, err := m.s.sandboxAccess(q, a, b)
	if err != nil {
		return false, err
	}
	return access.View, nil
}

func (m *snapshotManagerImpl) createSnapshot(w http.ResponseWriter, r *http.Request, a actor, sandboxID string) error {
	if !protocol.ValidID(sandboxID) {
		return fail(404, "not_found", "sandbox not found")
	}
	if a.role == "viewer" {
		return fail(403, "forbidden", "write role required")
	}
	b, err := get[protocol.Sandbox](m.s.store.db, "sandbox", sandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "sandbox not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	allowed, err := m.s.allowsProject(a, b.Project)
	if err != nil {
		return err
	}
	if !allowed {
		return fail(404, "not_found", "sandbox not found")
	}
	access, err := m.s.sandboxAccess(m.s.store.db, a, b)
	if err != nil {
		return err
	}
	if !access.View {
		return fail(404, "not_found", "sandbox not found")
	}
	if !access.Manage {
		return fail(403, "forbidden", "sandbox management permission required")
	}
	var req protocol.SnapshotCreateRequest
	if err := readJSON(r, &req, true); err != nil {
		return err
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validSnapshotName(req.Name) {
		return fail(400, "invalid_request", "invalid snapshot name")
	}
	if req.ParentSnapshotID != "" && !protocol.ValidID(req.ParentSnapshotID) {
		return fail(400, "invalid_request", "invalid parent snapshot ID")
	}
	scope := "snapshot-create/" + b.ID
	if a.project != m.s.cfg.Project {
		scope += "/" + a.project
	}
	key, digest, oldOp, err := m.s.idempotency(a, r, scope, req)
	if err != nil {
		return err
	}
	if oldOp != nil {
		snapID, err := get[string](m.s.store.db, kindSnapshotOp, oldOp.ID)
		if err != nil {
			return databaseUnavailable()
		}
		snap, found, err := getSnapshotByID(m.s.store.db, snapID)
		if err != nil || !found {
			return databaseUnavailable()
		}
		w.Header().Set("Location", "/v1/operations/"+oldOp.ID)
		write(w, http.StatusAccepted, snapshotCreateResponse{Operation: *oldOp, Snapshot: snap, SnapshotID: snap.SnapshotID})
		return nil
	}
	if b.Desired == "deleted" {
		return fail(409, "invalid_state", "sandbox compute is deleted")
	}
	if b.AccessRevoked {
		return fail(403, "access_revoked", "sandbox access is revoked")
	}
	node, err := get[protocol.Node](m.s.store.db, "node", b.NodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if err != nil || node.Revoked || !m.s.inProject(a, node.Project) {
		return fail(409, "invalid_node", "sandbox node unavailable")
	}
	ops, err := list[queuedOperation](m.s.store.db, "operation")
	if err != nil {
		return err
	}
	for _, op := range ops {
		if op.SandboxID == b.ID && op.active() {
			return fail(409, "operation_pending", "reconcile outstanding operation before taking a snapshot")
		}
	}
	var parentSnap *protocol.Snapshot
	if req.ParentSnapshotID != "" {
		ps, found, err := getSnapshotByID(m.s.store.db, req.ParentSnapshotID)
		if err != nil {
			return databaseUnavailable()
		}
		if !found || !ps.DeletedAt.IsZero() || !m.s.inProject(a, ps.Project) {
			return fail(404, "not_found", "parent snapshot not found")
		}
		canReadParent, err := m.canReadSnapshot(m.s.store.db, a, ps)
		if err != nil {
			return err
		}
		if !canReadParent {
			return fail(404, "not_found", "parent snapshot not found")
		}
		if ps.State != protocol.SnapshotStateReady {
			return fail(409, "invalid_state", "parent snapshot must be ready")
		}
		parentSnap = &ps
	}

	name := req.Name
	if name == "" {
		name = b.Name + "-snapshot"
	}
	arch := b.Environment.Arch
	if arch != "amd64" && arch != "arm64" {
		return fail(400, "invalid_request", "unsupported sandbox architecture for snapshot")
	}

	var createdSnap protocol.Snapshot
	var createdOp protocol.Operation
	err = m.s.tx(func(tx *storeTx) error {
		active, err := m.s.tenant.ProjectActive(tx, a.project)
		if err != nil {
			return err
		}
		if !active {
			return fail(403, "forbidden", "project is disabled")
		}
		orgID := b.OrgID
		if orgID == "" {
			orgID = a.orgID
		}
		if err := m.checkSnapshotQuota(tx, orgID, a.project, a.subject, 1, 0); err != nil {
			return err
		}
		now := m.s.now().UTC()
		snapID := protocol.NewID("snap")
		dek, err := snapshot.GenerateDEK()
		if err != nil {
			return err
		}
		bundle := snapshot.DEKBundle{Primary: dek}
		if parentSnap != nil {
			parentBundle, err := m.kek.UnwrapDEKBundle(parentSnap.Project, parentSnap.SnapshotID, parentSnap.WrappedDEK)
			if err != nil {
				return errors.New("parent snapshot key unavailable")
			}
			ancestors := make(map[string][]byte, len(parentBundle.Ancestors)+1)
			for k, v := range parentBundle.Ancestors {
				ancestors[k] = v
			}
			ancestors[parentSnap.SnapshotID] = parentBundle.Primary
			bundle.Ancestors = ancestors
		}
		wrappedDEK, err := m.kek.WrapDEKBundle(a.project, snapID, bundle)
		if err != nil {
			return err
		}
		snap := protocol.Snapshot{
			SnapshotID:       snapID,
			OrgID:            orgID,
			Project:          a.project,
			Owner:            a.subject,
			SourceSandboxID:  b.ID,
			ParentSnapshotID: req.ParentSnapshotID,
			Name:             name,
			Format:           protocol.SnapshotFormatFileTreeCDC,
			State:            protocol.SnapshotStateCreating,
			Arch:             arch,
			WrappedDEK:       wrappedDEK,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := snap.Validate(); err != nil {
			return fail(400, "invalid_request", err.Error())
		}
		nowMS := now.UnixMilli()
		if _, err := tx.Exec(sqlInsertSnapshot,
			snap.SnapshotID, snap.OrgID, snap.Project, snap.Owner, snap.SourceSandboxID,
			snap.ParentSnapshotID, snap.Name, snap.Format, snap.State, snap.Reason,
			snap.Arch, snap.ManifestSHA256, snap.WrappedDEK, snap.Signature,
			snap.LogicalBytes, snap.StoredBytes, snap.ChunkCount,
			nowMS, nowMS, int64(0),
		); err != nil {
			return err
		}
		op := protocol.Operation{
			ID:               protocol.NewID("op"),
			IdempotencyKey:   key,
			Actor:            a.subject,
			Project:          a.project,
			OrgID:            orgID,
			NodeID:           b.NodeID,
			SandboxID:        b.ID,
			Action:           "snapshot-create",
			ExpectedRevision: b.Revision,
			State:            "pending",
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := put(tx, "operation", op.ID, queuedOperation{Operation: op}); err != nil {
			return err
		}
		if err := put(tx, kindSnapshotOp, op.ID, snap.SnapshotID); err != nil {
			return err
		}
		if err := saveIdempotency(tx, a, scope, key, digest, op.ID); err != nil {
			return err
		}
		if err := m.s.audit(tx, a.subject, "snapshot.create", snap.SnapshotID); err != nil {
			return err
		}
		createdSnap = snap
		createdOp = op
		return nil
	})
	if err != nil {
		return err
	}
	w.Header().Set("Location", "/v1/operations/"+createdOp.ID)
	write(w, http.StatusAccepted, snapshotCreateResponse{Operation: createdOp, Snapshot: createdSnap, SnapshotID: createdSnap.SnapshotID})
	return nil
}

func (m *snapshotManagerImpl) listSnapshots(w http.ResponseWriter, r *http.Request, a actor) error {
	sandboxID := strings.TrimSpace(r.URL.Query().Get("sandbox_id"))
	if sandboxID != "" && !protocol.ValidID(sandboxID) {
		return fail(400, "invalid_request", "invalid sandbox_id filter")
	}
	all, err := listLiveSnapshots(m.s.store.db, a.project, sandboxID)
	if err != nil {
		return databaseUnavailable()
	}
	out := make([]protocol.Snapshot, 0, len(all))
	for _, snap := range all {
		ok, err := m.canReadSnapshot(m.s.store.db, a, snap)
		if err != nil {
			return err
		}
		if ok {
			out = append(out, snap)
		}
	}
	write(w, http.StatusOK, out)
	return nil
}

func (m *snapshotManagerImpl) getSnapshot(w http.ResponseWriter, _ *http.Request, a actor, id string) error {
	if !protocol.ValidID(id) {
		return fail(404, "not_found", "snapshot not found")
	}
	snap, found, err := getSnapshotByID(m.s.store.db, id)
	if err != nil {
		return databaseUnavailable()
	}
	if !found || !snap.DeletedAt.IsZero() {
		return fail(404, "not_found", "snapshot not found")
	}
	ok, err := m.canReadSnapshot(m.s.store.db, a, snap)
	if err != nil {
		return err
	}
	if !ok {
		return fail(404, "not_found", "snapshot not found")
	}
	write(w, http.StatusOK, snap)
	return nil
}

func (m *snapshotManagerImpl) deleteSnapshot(w http.ResponseWriter, _ *http.Request, a actor, id string) error {
	if !protocol.ValidID(id) {
		return fail(404, "not_found", "snapshot not found")
	}
	if a.role == "viewer" {
		return fail(403, "forbidden", "write role required")
	}
	var deleted protocol.Snapshot
	err := m.s.tx(func(tx *storeTx) error {
		snap, found, err := getSnapshotByID(tx, id)
		if err != nil {
			return databaseUnavailable()
		}
		if !found || !snap.DeletedAt.IsZero() || !m.s.inProject(a, snap.Project) {
			return fail(404, "not_found", "snapshot not found")
		}
		canView, err := m.canReadSnapshot(tx, a, snap)
		if err != nil {
			return err
		}
		if !canView {
			return fail(404, "not_found", "snapshot not found")
		}
		if !canWrite(a, snap.Owner) {
			return fail(403, "forbidden", "snapshot owner or project owner required")
		}
		if snap.State == protocol.SnapshotStateCreating {
			return fail(409, "snapshot_creating", "snapshot creation is still in progress")
		}
		pins, err := list[restorePin](tx, kindSnapshotRestorePin)
		if err != nil {
			return err
		}
		for _, pin := range pins {
			if pin.SnapshotID == snap.SnapshotID {
				return fail(409, "snapshot_in_use", "snapshot has active restore operations")
			}
		}
		now := m.s.now().UTC()
		nowMS := now.UnixMilli()
		if snap.State == protocol.SnapshotStateReady && snap.StoredBytes > 0 {
			if err := m.settleSnapshotStorageMetering(tx, snap, now); err != nil {
				return err
			}
		}
		res, err := tx.Exec(sqlMarkSnapshotDeleting, nowMS, snap.SnapshotID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fail(409, "snapshot_conflict", "snapshot state changed")
		}
		chunkKeys, err := listSnapshotChunkKeys(tx, snap.SnapshotID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(sqlDeleteSnapshotChunkRefs, snap.SnapshotID); err != nil {
			return err
		}
		for _, ck := range chunkKeys {
			if _, err := tx.Exec(sqlDecrementSnapshotChunkRef, ck); err != nil {
				return err
			}
			if _, err := tx.Exec(sqlMarkSnapshotChunkUnreferenced, nowMS, ck); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotMeterCursor, snap.SnapshotID); err != nil {
			return err
		}
		if err := m.s.audit(tx, a.subject, "snapshot.delete", snap.SnapshotID); err != nil {
			return err
		}
		snap.State = protocol.SnapshotStateDeleting
		snap.DeletedAt = now
		snap.UpdatedAt = now
		deleted = snap
		return nil
	})
	if err != nil {
		return err
	}
	write(w, http.StatusOK, deleted)
	return nil
}

func (m *snapshotManagerImpl) ReserveRestore(tx *storeTx, a actor, b protocol.Sandbox, op protocol.Operation) error {
	if !protocol.ValidID(b.FromSnapshotID) {
		return fail(400, "invalid_request", "invalid source snapshot ID")
	}
	active, err := m.s.tenant.ProjectActive(tx, a.project)
	if err != nil {
		return err
	}
	if !active {
		return fail(403, "forbidden", "project is disabled")
	}
	snap, found, err := getSnapshotByID(tx, b.FromSnapshotID)
	if err != nil {
		return databaseUnavailable()
	}
	if !found || !snap.DeletedAt.IsZero() || !m.s.inProject(a, snap.Project) {
		return fail(404, "not_found", "snapshot not found")
	}
	if snap.OrgID != b.OrgID {
		return fail(404, "not_found", "snapshot not found")
	}
	canView, err := m.canReadSnapshot(tx, a, snap)
	if err != nil {
		return err
	}
	if !canView {
		return fail(404, "not_found", "snapshot not found")
	}
	if snap.State != protocol.SnapshotStateReady {
		return fail(409, "invalid_state", "snapshot is not ready")
	}
	diskBytes := int64(b.Resources.DiskGiB) << 30
	if snap.LogicalBytes > diskBytes {
		return fail(409, "disk_too_small", "target workspace disk is smaller than snapshot logical size")
	}
	pin := restorePin{
		OperationID: op.ID,
		SnapshotID:  snap.SnapshotID,
		SandboxID:   b.ID,
		Project:     a.project,
		CreatedAt:   m.s.now().UTC(),
	}
	return put(tx, kindSnapshotRestorePin, op.ID, pin)
}

func (m *snapshotManagerImpl) Transfer(tx *storeTx, a actor, b protocol.Sandbox, op protocol.Operation) (protocol.Snapshot, protocol.SnapshotTransferTicket, error) {
	active, err := m.s.tenant.ProjectActive(tx, a.project)
	if err != nil {
		return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
	}
	if !active {
		return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(403, "forbidden", "project is disabled")
	}
	now := m.s.now().UTC()
	exp := now.Add(snapshotTicketTTL).UTC().Truncate(time.Second)
	if !exp.After(now) {
		exp = now.Add(time.Second).UTC().Truncate(time.Second)
	}
	ttl := exp.Sub(now)
	baseURL := m.controlBaseURL()

	switch op.Action {
	case "snapshot-create":
		access, err := m.s.sandboxAccess(tx, a, b)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if !access.Manage {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(403, "forbidden", "snapshot export permission revoked")
		}
		snapID, err := get[string](tx, kindSnapshotOp, op.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(404, "not_found", "snapshot operation not found")
		}
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		snap, found, err := getSnapshotByID(tx, snapID)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if !found || !snap.DeletedAt.IsZero() || snap.State != protocol.SnapshotStateCreating || snap.Project != a.project || snap.SourceSandboxID != b.ID {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(409, "snapshot_conflict", "snapshot is no longer creating")
		}
		manifestKey, err := m.manifestObjectKey(snap.Project, snap.SnapshotID)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		manifestURL, err := m.store.PresignPut(baseURL, manifestKey, now, ttl, snapshot.MaxManifestBytes)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if manifestURL.ExpiresAt.After(exp) {
			manifestURL.ExpiresAt = exp
		}
		var parentURL *protocol.SnapshotPresignedURL
		var parentSHA string
		if snap.ParentSnapshotID != "" {
			parent, pFound, err := getSnapshotByID(tx, snap.ParentSnapshotID)
			if err != nil {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
			}
			if !pFound || !parent.DeletedAt.IsZero() || parent.State != protocol.SnapshotStateReady || parent.Project != a.project {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(409, "snapshot_conflict", "parent snapshot unavailable")
			}
			canReadParent, err := m.canReadSnapshot(tx, a, parent)
			if err != nil {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
			}
			if !canReadParent {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(403, "forbidden", "parent snapshot access revoked")
			}
			pKey, err := m.manifestObjectKey(parent.Project, parent.SnapshotID)
			if err != nil {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
			}
			pu, err := m.store.PresignGet(baseURL, pKey, now, ttl)
			if err != nil {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
			}
			if pu.ExpiresAt.After(exp) {
				pu.ExpiresAt = exp
			}
			parentURL = &pu
			parentSHA = parent.ManifestSHA256
		}
		tokID, err := m.registerSession(activeTransferSession{
			SnapshotID:  snap.SnapshotID,
			Project:     snap.Project,
			NodeID:      b.NodeID,
			OperationID: op.ID,
			Action:      "export",
			WrappedDEK:  snap.WrappedDEK,
			ExpiresAt:   exp,
		})
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		sig := m.signSession("export", tokID, snap.SnapshotID, b.NodeID, exp.Unix())
		q := url.Values{
			"tok":  {tokID},
			"node": {b.NodeID},
			"exp":  {strconv.FormatInt(exp.Unix(), 10)},
			"sig":  {sig},
		}
		sessURL := protocol.SnapshotPresignedURL{
			ChunkKey:  snapshotSessionChunkKey,
			Method:    http.MethodPut,
			URL:       baseURL + snapshotObjectPrefix + "session/" + snap.SnapshotID + "?" + q.Encode(),
			ExpiresAt: exp,
		}
		ticket := protocol.SnapshotTransferTicket{
			SnapshotID:           snap.SnapshotID,
			ExpiresAt:            exp,
			WrappedDEK:           snap.WrappedDEK,
			ParentManifestSHA256: parentSHA,
			ManifestURL:          &manifestURL,
			ParentManifestURL:    parentURL,
			Chunks:               []protocol.SnapshotPresignedURL{sessURL},
		}
		return snap, ticket, nil

	case "create":
		pin, err := get[restorePin](tx, kindSnapshotRestorePin, op.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(409, "snapshot_conflict", "restore pin missing")
		}
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if pin.SnapshotID != b.FromSnapshotID || pin.Project != a.project {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(403, "forbidden", "restore pin mismatch")
		}
		snap, found, err := getSnapshotByID(tx, b.FromSnapshotID)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if !found || !snap.DeletedAt.IsZero() || snap.State != protocol.SnapshotStateReady || snap.Project != a.project {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(404, "not_found", "snapshot unavailable")
		}
		canView, err := m.canReadSnapshot(tx, a, snap)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if !canView {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(403, "forbidden", "snapshot access revoked")
		}
		manifestKey, err := m.manifestObjectKey(snap.Project, snap.SnapshotID)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		manifestURL, err := m.store.PresignGet(baseURL, manifestKey, now, ttl)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		if manifestURL.ExpiresAt.After(exp) {
			manifestURL.ExpiresAt = exp
		}
		tokID, err := m.registerSession(activeTransferSession{
			SnapshotID:  snap.SnapshotID,
			Project:     snap.Project,
			NodeID:      b.NodeID,
			OperationID: op.ID,
			Action:      "restore",
			WrappedDEK:  snap.WrappedDEK,
			ExpiresAt:   exp,
		})
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		sig := m.signSession("restore", tokID, snap.SnapshotID, b.NodeID, exp.Unix())
		q := url.Values{
			"tok":  {tokID},
			"node": {b.NodeID},
			"exp":  {strconv.FormatInt(exp.Unix(), 10)},
			"sig":  {sig},
		}
		chunkKeys, err := listSnapshotChunkKeys(tx, snap.SnapshotID)
		if err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		chunks := make([]protocol.SnapshotPresignedURL, 0, len(chunkKeys)+1)
		chunks = append(chunks, protocol.SnapshotPresignedURL{
			ChunkKey:  snapshotKeyChunkKey,
			Method:    http.MethodGet,
			URL:       baseURL + snapshotObjectPrefix + "key/" + snap.SnapshotID + "?" + q.Encode(),
			ExpiresAt: exp,
		})
		for _, ck := range chunkKeys {
			cu, err := m.store.PresignGet(baseURL, ck, now, ttl)
			if err != nil {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
			}
			if cu.ExpiresAt.After(exp) {
				cu.ExpiresAt = exp
			}
			chunks = append(chunks, cu)
		}
		ticket := protocol.SnapshotTransferTicket{
			SnapshotID:     snap.SnapshotID,
			ExpiresAt:      exp,
			WrappedDEK:     snap.WrappedDEK,
			ManifestSHA256: snap.ManifestSHA256,
			ManifestURL:    &manifestURL,
			Chunks:         chunks,
		}
		return snap, ticket, nil

	default:
		return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(400, "invalid_request", "unexpected snapshot transfer action")
	}
}

func (m *snapshotManagerImpl) OnSnapshotResult(tx *storeTx, b protocol.Sandbox, op protocol.Operation, res protocol.OperationResult) error {
	snapID, err := get[string](tx, kindSnapshotOp, op.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "snapshot operation not found")
	}
	if err != nil {
		return err
	}
	snap, found, err := getSnapshotByID(tx, snapID)
	if err != nil {
		return err
	}
	if !found || snap.Project != m.s.projectOf(b.Project) || snap.SourceSandboxID != b.ID {
		return fail(403, "forbidden", "snapshot result mismatch")
	}
	if res.State == "running" || res.State == "unknown" {
		return nil
	}
	m.revokeOperationSessions(op.ID)
	now := m.s.now().UTC()
	nowMS := now.UnixMilli()

	if res.State != "succeeded" {
		reason := res.Error
		if reason == "" {
			reason = "snapshot creation failed"
		}
		if _, err := tx.Exec(sqlMarkSnapshotFailed, reason, nowMS, snap.SnapshotID); err != nil {
			return err
		}
		return nil
	}
	if res.Snapshot == nil || res.Snapshot.SnapshotID != snap.SnapshotID {
		return fail(400, "invalid_request", "snapshot result identity mismatch")
	}
	if err := res.Snapshot.Validate(); err != nil {
		return fail(400, "invalid_request", err.Error())
	}
	if snap.State != protocol.SnapshotStateCreating || !snap.DeletedAt.IsZero() {
		return nil
	}

	prefix, err := m.chunkKeyPrefix(snap.Project)
	if err != nil {
		return err
	}
	seenKeys := make(map[string]bool, len(res.Snapshot.Chunks))
	var sumStored int64
	for _, c := range res.Snapshot.Chunks {
		if seenKeys[c.ChunkKey] {
			return fail(400, "invalid_request", "duplicate chunk key in snapshot result")
		}
		seenKeys[c.ChunkKey] = true
		if snapshot.ValidateObjectKey(c.ChunkKey) != nil || !strings.HasPrefix(c.ChunkKey, prefix) || path.Base(c.ChunkKey) != c.CipherSHA256 {
			return fail(403, "forbidden", "chunk key outside project scope")
		}
		sumStored, err = checkedAddInt64(sumStored, c.SizeBytes)
		if err != nil {
			return fail(400, "invalid_request", "stored byte overflow")
		}
	}
	if sumStored != res.Snapshot.StoredBytes {
		return fail(400, "invalid_request", "stored bytes total does not match chunk sizes")
	}

	// Re-check storage quota with final actual StoredBytes (count already reserved by creating row).
	if err := m.checkSnapshotQuota(tx, snap.OrgID, snap.Project, snap.Owner, 0, res.Snapshot.StoredBytes); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.code == "quota_exceeded" {
			// Record uploaded chunks as immediately unreferenced so async GC reclaims them.
			for _, c := range res.Snapshot.Chunks {
				if _, e := tx.Exec(sqlInsertOrphanSnapshotChunk, c.ChunkKey, snap.Project, c.CipherSHA256, c.SizeBytes, nowMS, nowMS); e != nil {
					return e
				}
			}
			_, e := tx.Exec(sqlMarkSnapshotFailed, "snapshot_quota_exceeded", nowMS, snap.SnapshotID)
			return e
		}
		return err
	}

	for _, c := range res.Snapshot.Chunks {
		refRes, err := tx.Exec(sqlInsertSnapshotChunkRef, snap.SnapshotID, c.ChunkKey)
		if err != nil {
			return err
		}
		affected, err := refRes.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 1 {
			if _, err := tx.Exec(sqlUpsertSnapshotChunk, c.ChunkKey, snap.Project, c.CipherSHA256, c.SizeBytes, int64(1), nowMS, int64(0)); err != nil {
				return err
			}
		}
	}

	snap.State = protocol.SnapshotStateReady
	snap.Reason = ""
	snap.ManifestSHA256 = res.Snapshot.ManifestSHA256
	snap.LogicalBytes = res.Snapshot.LogicalBytes
	snap.StoredBytes = res.Snapshot.StoredBytes
	snap.ChunkCount = res.Snapshot.ChunkCount
	snap.UpdatedAt = now
	sig, err := snapshot.SignSnapshot(m.s.grantKey, snap)
	if err != nil {
		return err
	}
	snap.Signature = sig

	if _, err := tx.Exec(sqlMarkSnapshotReady,
		snap.State, snap.Reason, snap.ManifestSHA256, snap.Signature,
		snap.LogicalBytes, snap.StoredBytes, snap.ChunkCount,
		nowMS, snap.SnapshotID,
	); err != nil {
		return err
	}
	if err := put(tx, kindSnapshotMeterCursor, snap.SnapshotID, snapshotMeterCursor{
		SnapshotID:    snap.SnapshotID,
		LastSettledMS: nowMS,
	}); err != nil {
		return err
	}
	return m.s.audit(tx, b.NodeID, "snapshot.ready", snap.SnapshotID)
}

func (m *snapshotManagerImpl) ReleaseRestore(tx *storeTx, op protocol.Operation) error {
	m.revokeOperationSessions(op.ID)
	_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotRestorePin, op.ID)
	return err
}

func (m *snapshotManagerImpl) CancelOperation(tx *storeTx, op protocol.Operation) error {
	m.revokeOperationSessions(op.ID)
	switch op.Action {
	case "create":
		_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotRestorePin, op.ID)
		return err
	case "snapshot-create":
		snapID, err := get[string](tx, kindSnapshotOp, op.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(sqlMarkSnapshotFailed, "cancelled", m.s.now().UnixMilli(), snapID)
		return err
	default:
		return nil
	}
}

func (m *snapshotManagerImpl) OnProjectDisabled(tx *storeTx, projectID string) error {
	m.revokeProjectSessions(projectID)
	if _, err := tx.Exec(sqlFailCreatingSnapshotsByProject, "project disabled", m.s.now().UnixMilli(), projectID); err != nil {
		return err
	}
	pins, err := list[restorePin](tx, kindSnapshotRestorePin)
	if err != nil {
		return err
	}
	for _, pin := range pins {
		if pin.Project == projectID {
			if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotRestorePin, pin.OperationID); err != nil {
				return err
			}
		}
	}
	return nil
}

// bytesToMiBCeil converts bytes to ceiling MiB using pure int64 arithmetic (zero floats).
func bytesToMiBCeil(n int64) int64 {
	if n <= 0 {
		return 0
	}
	const mib int64 = 1 << 20
	q := n / mib
	if n%mib != 0 {
		q++
	}
	return q
}

func (m *snapshotManagerImpl) readSnapshotQuotaLimits(q querier, orgID, projectID, owner string) (map[string]protocol.SnapshotQuotaSpec, error) {
	rows, err := q.Query(sqlSelectSnapshotQuotaLimits, userQuotaID(projectID, owner), projectID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]protocol.SnapshotQuotaSpec, 3)
	for rows.Next() {
		var kind string
		var spec protocol.SnapshotQuotaSpec
		if err := rows.Scan(&kind, &spec.MaxSnapshots, &spec.MaxSnapshotMiB); err != nil {
			return nil, err
		}
		if err := spec.Validate(); err != nil {
			return nil, err
		}
		out[kind] = spec
	}
	return out, rows.Err()
}

func (m *snapshotManagerImpl) checkSnapshotQuota(tx *storeTx, orgID, projectID, owner string, addCount int, addStoredBytes int64) error {
	limits, err := m.readSnapshotQuotaLimits(tx, orgID, projectID, owner)
	if err != nil {
		return err
	}
	userSpec := limits["user"]
	if userSpec.MaxSnapshots == 0 {
		userSpec.MaxSnapshots = m.s.cfg.DefaultMaxSnapshots
	}
	if userSpec.MaxSnapshotMiB == 0 {
		userSpec.MaxSnapshotMiB = m.s.cfg.DefaultMaxSnapshotMiB
	}
	limits["user"] = userSpec

	checks := []struct {
		kind  string
		query string
		args  []any
	}{
		{"user", sqlSumSnapshotQuotaUser, []any{projectID, owner}},
		{"project", sqlSumSnapshotQuotaProject, []any{projectID}},
	}
	if orgID != "" {
		checks = append(checks, struct {
			kind  string
			query string
			args  []any
		}{"org", sqlSumSnapshotQuotaOrg, []any{orgID}})
	}

	for _, sc := range checks {
		lim := limits[sc.kind]
		if lim == (protocol.SnapshotQuotaSpec{}) {
			continue
		}
		var count int
		var usedBytes int64
		if err := tx.QueryRow(sc.query, sc.args...).Scan(&count, &usedBytes); err != nil {
			return err
		}
		if lim.MaxSnapshots > 0 && (count < 0 || count > lim.MaxSnapshots || addCount > lim.MaxSnapshots-count) {
			return fail(409, "quota_exceeded", "snapshot count quota exceeded")
		}
		if lim.MaxSnapshotMiB > 0 {
			totalBytes, err := checkedAddInt64(usedBytes, addStoredBytes)
			if err != nil {
				return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
			}
			usedMiB := bytesToMiBCeil(totalBytes)
			if addCount > 0 && addStoredBytes == 0 {
				if usedMiB >= int64(lim.MaxSnapshotMiB) {
					return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
				}
			} else if usedMiB > int64(lim.MaxSnapshotMiB) {
				return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
			}
		}
	}
	return nil
}

// settleSnapshotStorageMetering records pure int64 storage_mib_seconds usage.
func (m *snapshotManagerImpl) settleSnapshotStorageMetering(tx *storeTx, snap protocol.Snapshot, now time.Time) error {
	mib := bytesToMiBCeil(snap.StoredBytes)
	if mib <= 0 {
		return nil
	}
	cursor, err := get[snapshotMeterCursor](tx, kindSnapshotMeterCursor, snap.SnapshotID)
	if errors.Is(err, sql.ErrNoRows) {
		cursor = snapshotMeterCursor{SnapshotID: snap.SnapshotID, LastSettledMS: snap.CreatedAt.UnixMilli()}
	} else if err != nil {
		return err
	}
	nowUTC := now.UTC()
	nowMS := nowUTC.UnixMilli()
	if nowMS <= cursor.LastSettledMS {
		return nil
	}
	deltaSeconds := (nowMS - cursor.LastSettledMS) / 1000
	if deltaSeconds <= 0 {
		return nil
	}
	advanceMS, err := checkedMulInt64(deltaSeconds, 1000)
	if err != nil {
		return err
	}
	windowEndMS, err := checkedAddInt64(cursor.LastSettledMS, advanceMS)
	if err != nil {
		return err
	}
	deltaUnits, err := checkedMulInt64(mib, deltaSeconds)
	if err != nil {
		return err
	}
	entry := protocol.MeteringLedgerEntry{
		IdempotencyKey: fmt.Sprintf("snap:%s:%d", snap.SnapshotID, windowEndMS),
		OrgID:          snap.OrgID,
		ProjectID:      snap.Project,
		Subject:        snap.Owner,
		SandboxID:      snap.SourceSandboxID,
		MetricKind:     protocol.MetricStorageMiBSeconds,
		Delta:          deltaUnits,
		WindowStart:    time.UnixMilli(cursor.LastSettledMS).UTC(),
		WindowEnd:      time.UnixMilli(windowEndMS).UTC(),
		Source:         "snapshot_storage",
		RecordedAt:     nowUTC,
	}
	if _, _, err := appendMeteringEntry(tx, entry); err != nil {
		return err
	}
	cursor.LastSettledMS = windowEndMS
	return put(tx, kindSnapshotMeterCursor, snap.SnapshotID, cursor)
}

func (m *snapshotManagerImpl) gcLoop(ctx context.Context) {
	defer m.gcWG.Done()
	interval := m.gcInterval
	if interval <= 0 {
		interval = defaultSnapshotGCInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = m.runGCOnce(ctx)
		}
	}
}

// runGCOnce deletes orphan chunks with ref_count == 0 past gcGracePeriod and
// deleted snapshot manifest objects. Object deletion happens outside Server.mu.
func (m *snapshotManagerImpl) runGCOnce(ctx context.Context) error {
	if err := m.s.mu.LockContext(ctx); err != nil {
		return err
	}
	now := m.s.now().UTC()
	cutoffMS := now.Add(-m.gcGracePeriod).UnixMilli()
	var orphanChunks []string
	type deadManifest struct {
		snapshotID string
		projectID  string
	}
	var deadManifests []deadManifest

	rows, err := m.s.store.db.Query(sqlSelectExpiredOrphanChunks, cutoffMS)
	if err == nil {
		for rows.Next() {
			var ck string
			if scanErr := rows.Scan(&ck); scanErr == nil {
				orphanChunks = append(orphanChunks, ck)
			}
		}
		_ = rows.Close()
	}
	mrows, merr := m.s.store.db.Query(sqlSelectDeletedSnapshotsForGC, cutoffMS)
	if merr == nil {
		for mrows.Next() {
			var dm deadManifest
			if scanErr := mrows.Scan(&dm.snapshotID, &dm.projectID); scanErr == nil {
				deadManifests = append(deadManifests, dm)
			}
		}
		_ = mrows.Close()
	}
	m.s.mu.Unlock()

	if err != nil {
		return err
	}
	if merr != nil {
		return merr
	}

	deletedChunks := make([]string, 0, len(orphanChunks))
	for _, ck := range orphanChunks {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if delErr := m.store.DeleteObject(ctx, ck); delErr == nil {
			deletedChunks = append(deletedChunks, ck)
		}
	}
	deletedManifestIDs := make([]string, 0, len(deadManifests))
	for _, dm := range deadManifests {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		mk, kerr := m.manifestObjectKey(dm.projectID, dm.snapshotID)
		if kerr == nil {
			if delErr := m.store.DeleteObject(ctx, mk); delErr == nil {
				deletedManifestIDs = append(deletedManifestIDs, dm.snapshotID)
			}
		}
	}

	if len(deletedChunks) == 0 && len(deletedManifestIDs) == 0 {
		return nil
	}
	if err := m.s.mu.LockContext(ctx); err != nil {
		return err
	}
	defer m.s.mu.Unlock()
	return m.s.tx(func(tx *storeTx) error {
		for _, ck := range deletedChunks {
			if _, err := tx.Exec(sqlDeleteExpiredOrphanChunk, ck, cutoffMS); err != nil {
				return err
			}
		}
		nowMS := m.s.now().UTC().UnixMilli()
		for _, id := range deletedManifestIDs {
			if _, err := tx.Exec(sqlMarkSnapshotGCComplete, nowMS, id); err != nil {
				return err
			}
		}
		return nil
	})
}
