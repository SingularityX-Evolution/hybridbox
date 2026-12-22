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
	"sync/atomic"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

const (
	snapshotTicketTTL         = 10 * time.Minute
	defaultSnapshotGCInterval = 1 * time.Minute
	defaultSnapshotGCGrace    = 1 * time.Hour
	defaultOpAbandonTimeout   = 30 * time.Minute
	defaultDeleteSafetyMargin = 1 * time.Minute
	snapshotControlHost       = "https://control.internal"
	snapshotSessionChunkKey   = "__control_session__"
	snapshotKeyChunkKey       = "__control_key__"

	kindSnapshotOp           = "snapshot-op"
	kindSnapshotOpAttempt    = "snapshot-op-attempt"
	kindSnapshotRestorePin   = "snapshot-restore-pin"
	kindSnapshotExportPin    = "snapshot-export-pin"
	kindSnapshotGCClaim      = "snapshot-gc-claim"
	kindSnapshotCandidate    = "snapshot-candidate"
	kindSnapshotStagedChunks = "snapshot-staged-chunks"
	kindSnapshotStagedMeta   = "snapshot-staged-meta"
	kindSnapshotMeterCursor  = "snapshot-meter-cursor"

	maxPresignBatch        = 256
	maxChunkRegisterBatch  = 256
	maxRestoreURLPageSize  = 256
	commitBatchSize        = 128
	gcBatchLimit           = 100
	gcBaseRetryBackoff     = 30 * time.Second
	gcMaxRetryBackoff      = 30 * time.Minute
	maxStagedChunksPerSnap = 200_000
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

type exportPin struct {
	OperationID      string    `json:"operation_id"`
	SnapshotID       string    `json:"snapshot_id"`
	ParentSnapshotID string    `json:"parent_snapshot_id"`
	Project          string    `json:"project"`
	CreatedAt        time.Time `json:"created_at"`
}

type gcClaim struct {
	ObjectKey        string `json:"object_key"`
	IsChunk          bool   `json:"is_chunk"`
	CandidateID      string `json:"candidate_id,omitempty"`
	ClaimedAtMS      int64  `json:"claimed_at_ms"`
	UnreferencedAtMS int64  `json:"unreferenced_at_ms,omitempty"`
}

type candidateObject struct {
	ID            string `json:"id"`
	OperationID   string `json:"operation_id"`
	AttemptID     string `json:"attempt_id"`
	SnapshotID    string `json:"snapshot_id"`
	OrgID         string `json:"org_id,omitempty"`
	Project       string `json:"project"`
	Owner         string `json:"owner"`
	ObjectKey     string `json:"object_key"`
	IsChunk       bool   `json:"is_chunk"`
	CipherSHA256  string `json:"cipher_sha256,omitempty"`
	SizeBytes     int64  `json:"size_bytes"`
	URLExpiresMS  int64  `json:"url_expires_ms"`
	DeleteAfterMS int64  `json:"delete_after_ms"`
	Superseded    bool   `json:"superseded,omitempty"`
	CreatedAtMS   int64  `json:"created_at_ms"`
}

type snapshotOpAttempt struct {
	OperationID    string `json:"operation_id"`
	SnapshotID     string `json:"snapshot_id"`
	SandboxID      string `json:"sandbox_id"`
	OrgID          string `json:"org_id,omitempty"`
	Project        string `json:"project"`
	Owner          string `json:"owner"`
	Action         string `json:"action"` // "snapshot-create" or "create"
	AttemptID      string `json:"attempt_id"`
	LastProgressMS int64  `json:"last_progress_ms"`
	AbandonAtMS    int64  `json:"abandon_at_ms"`
	ReservedBytes  int64  `json:"reserved_bytes"`
	Closed         bool   `json:"closed,omitempty"`
}

type stagedChunkMeta struct {
	OperationID    string `json:"operation_id"`
	AttemptID      string `json:"attempt_id"`
	SnapshotID     string `json:"snapshot_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	TotalChunks    int    `json:"total_chunks"`
	PageCount      int    `json:"page_count"`
}

type stagedChunkPage struct {
	OperationID    string                      `json:"operation_id"`
	ManifestSHA256 string                      `json:"manifest_sha256"`
	Page           int                         `json:"page"`
	Chunks         []protocol.SnapshotChunkRef `json:"chunks"`
}

type snapshotMeterCursor struct {
	SnapshotID    string `json:"snapshot_id"`
	LastSettledMS int64  `json:"last_settled_ms"`
}

type activeTransferSession struct {
	TokenID     string
	SnapshotID  string
	OrgID       string
	Project     string
	Owner       string
	NodeID      string
	OperationID string
	AttemptID   string
	Action      string // "export" or "restore"
	WrappedDEK  string
	ExpiresAt   time.Time
}

type snapshotCreateResponse struct {
	Operation  protocol.Operation `json:"operation"`
	Snapshot   protocol.Snapshot  `json:"snapshot"`
	SnapshotID string             `json:"snapshot_id"`
}

type gcRetryEntry struct {
	failures  int
	nextRetry time.Time
}

type snapshotManagerImpl struct {
	s                  *Server
	kek                *snapshot.KEKRing
	store              snapshot.ObjectStore
	localStore         *snapshot.LocalStore
	explicitBase       string
	sessionHMAC        []byte
	gcInterval         time.Duration
	gcGracePeriod      time.Duration
	opAbandonTimeout   time.Duration
	deleteSafetyMargin time.Duration
	gcTickCh           <-chan time.Time

	originMu       sync.RWMutex
	observedOrigin string

	sessMu   sync.RWMutex
	sessions map[string]activeTransferSession

	gcStateMu         sync.Mutex
	gcChunkCursor     string
	gcManifestCursor  string
	gcMeterCursor     string
	gcClaimCursor     string
	gcCandidateCursor string
	gcAttemptCursor   string
	gcBackoff         map[string]gcRetryEntry
	gcFailures        atomic.Int64

	gcCtx    context.Context
	gcCancel context.CancelFunc
	gcWG     sync.WaitGroup
	gcDone   chan struct{}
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
		s:                  s,
		kek:                kek,
		store:              objStore,
		localStore:         localStore,
		explicitBase:       explicitBase,
		sessionHMAC:        kek.DeriveSigningKey("control-session"),
		gcInterval:         defaultSnapshotGCInterval,
		gcGracePeriod:      defaultSnapshotGCGrace,
		opAbandonTimeout:   defaultOpAbandonTimeout,
		deleteSafetyMargin: defaultDeleteSafetyMargin,
		sessions:           make(map[string]activeTransferSession),
		gcBackoff:          make(map[string]gcRetryEntry),
		gcCtx:              gcCtx,
		gcCancel:           gcCancel,
		gcDone:             make(chan struct{}),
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

func candidateKey(opID, attemptID, objectKey string) string {
	return opID + "/" + attemptID + "/" + objectKey
}

func stagedPageKey(opID, manifestSHA string, page int) string {
	return opID + "/" + manifestSHA + "/" + strconv.Itoa(page)
}

func maxInt64(a, b int64) int64 {
	if a >= b {
		return a
	}
	return b
}

func (m *snapshotManagerImpl) abandonDeadlineMS(now time.Time) int64 {
	d := m.opAbandonTimeout
	if d <= 0 {
		d = defaultOpAbandonTimeout
	}
	return now.Add(d).UTC().UnixMilli()
}

func (m *snapshotManagerImpl) safeDeleteAfterMS(urlExpMS int64) int64 {
	margin := m.deleteSafetyMargin
	if margin < 0 {
		margin = 0
	}
	return urlExpMS + margin.Milliseconds()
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

// ServeObjectTransfer runs outside Server.mu and API body limits for object
// streaming, while acquiring Server.mu briefly only for bounded metadata writes.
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
		Action         string                      `json:"action"`
		ManifestSHA256 string                      `json:"manifest_sha256,omitempty"`
		Page           int                         `json:"page,omitempty"`
		TotalChunks    int                         `json:"total_chunks,omitempty"`
		Chunks         []protocol.SnapshotChunkRef `json:"chunks,omitempty"`
		Presign        []struct {
			ChunkKey  string `json:"chunk_key"`
			SizeBytes int64  `json:"size_bytes"`
		} `json:"presign,omitempty"`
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
		now := m.s.now().UTC()
		nowMS := now.UnixMilli()
		abandonMS := m.abandonDeadlineMS(now)
		urlExpMS := sess.ExpiresAt.UTC().UnixMilli()
		delAfterMS := maxInt64(abandonMS, m.safeDeleteAfterMS(urlExpMS))
		newAttemptID := protocol.NewID("att")
		manifestKey, err := m.manifestObjectKey(sess.Project, sess.SnapshotID)
		if err != nil {
			http.Error(w, "manifest key unavailable", http.StatusInternalServerError)
			return
		}

		// Start a fresh export attempt atomically: release prior attempt logical quota
		// reservations (P2-1), mark superseded attempt candidates for safe delayed GC
		// after URL expiration (P1-2), and clear stale staged chunk pages.
		if err := m.s.mu.LockContext(r.Context()); err != nil {
			http.Error(w, "request cancelled", http.StatusRequestTimeout)
			return
		}
		txErr := m.s.tx(func(tx *storeTx) error {
			snap, found, err := getSnapshotByID(tx, sess.SnapshotID)
			if err != nil {
				return err
			}
			if !found || !snap.DeletedAt.IsZero() || snap.State != protocol.SnapshotStateCreating {
				return fail(409, "snapshot_conflict", "snapshot is no longer creating")
			}
			attempt, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, sess.OperationID)
			if errors.Is(aerr, sql.ErrNoRows) {
				attempt = snapshotOpAttempt{
					OperationID: sess.OperationID,
					SnapshotID:  sess.SnapshotID,
					SandboxID:   snap.SourceSandboxID,
					OrgID:       sess.OrgID,
					Project:     sess.Project,
					Owner:       sess.Owner,
					Action:      "snapshot-create",
				}
			} else if aerr != nil {
				return aerr
			} else if attempt.Closed {
				return fail(409, "snapshot_conflict", "snapshot operation already closed")
			}
			// Mark prior attempt's candidates superseded for safe post-URL-expiry GC.
			oldCands, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, sess.OperationID+"/")
			if err != nil {
				return err
			}
			for _, item := range oldCands {
				c := item.Value
				if !c.Superseded {
					c.Superseded = true
					c.DeleteAfterMS = m.safeDeleteAfterMS(c.URLExpiresMS)
					if err := put(tx, kindSnapshotCandidate, c.ID, c); err != nil {
						return err
					}
				}
			}
			if err := m.cleanupStagedForOperation(tx, sess.OperationID); err != nil {
				return err
			}
			attempt.AttemptID = newAttemptID
			attempt.ReservedBytes = 0
			attempt.LastProgressMS = nowMS
			attempt.AbandonAtMS = maxInt64(attempt.AbandonAtMS, abandonMS)
			if err := put(tx, kindSnapshotOpAttempt, sess.OperationID, attempt); err != nil {
				return err
			}
			mCandID := candidateKey(sess.OperationID, newAttemptID, manifestKey)
			return put(tx, kindSnapshotCandidate, mCandID, candidateObject{
				ID:            mCandID,
				OperationID:   sess.OperationID,
				AttemptID:     newAttemptID,
				SnapshotID:    sess.SnapshotID,
				OrgID:         sess.OrgID,
				Project:       sess.Project,
				Owner:         sess.Owner,
				ObjectKey:     manifestKey,
				IsChunk:       false,
				URLExpiresMS:  urlExpMS,
				DeleteAfterMS: delAfterMS,
				CreatedAtMS:   nowMS,
			})
		})
		m.s.mu.Unlock()
		if txErr != nil {
			writeError(w, txErr)
			return
		}
		m.sessMu.Lock()
		if cur, ok := m.sessions[sess.TokenID]; ok {
			cur.AttemptID = newAttemptID
			m.sessions[sess.TokenID] = cur
		}
		m.sessMu.Unlock()
		write(w, http.StatusOK, map[string]any{
			"dek_bundle":         bundle,
			"project_scope_hmac": m.kek.ProjectScopeHMAC(sess.Project),
			"chunk_prefix":       m.store.Prefix(),
			"attempt_id":         newAttemptID,
		})
	case "presign":
		if len(req.Presign) == 0 || len(req.Presign) > maxPresignBatch {
			writeError(w, fail(400, "invalid_request", "invalid chunk presign batch size"))
			return
		}
		prefix, err := m.chunkKeyPrefix(sess.Project)
		if err != nil {
			http.Error(w, "chunk prefix unavailable", http.StatusInternalServerError)
			return
		}
		now := m.s.now().UTC()
		ttl := sess.ExpiresAt.Sub(now)
		if ttl <= 0 {
			http.Error(w, "transfer session expired", http.StatusForbidden)
			return
		}
		var batchBytes int64
		for _, item := range req.Presign {
			if err := snapshot.ValidateObjectKey(item.ChunkKey); err != nil || !strings.HasPrefix(item.ChunkKey, prefix) {
				writeError(w, fail(403, "forbidden", "chunk key outside project scope"))
				return
			}
			digest := path.Base(item.ChunkKey)
			if len(digest) != 64 || !validDigest(digest) || item.SizeBytes <= 0 || item.SizeBytes > snapshot.MaxChunkCipherBytes {
				writeError(w, fail(400, "invalid_request", "invalid chunk digest or size"))
				return
			}
			batchBytes, err = checkedAddInt64(batchBytes, item.SizeBytes)
			if err != nil {
				writeError(w, fail(400, "invalid_request", "batch size overflow"))
				return
			}
		}

		// Persist attempt-scoped candidate keys BEFORE issuing presigned PUT URLs so
		// failed/cancelled/restarted uploads are always discoverable by GC, and
		// enforce exact byte reservations against quotas without carrying over old attempts.
		if err := m.s.mu.LockContext(r.Context()); err != nil {
			http.Error(w, "request cancelled", http.StatusRequestTimeout)
			return
		}
		txErr := m.s.tx(func(tx *storeTx) error {
			snap, found, err := getSnapshotByID(tx, sess.SnapshotID)
			if err != nil {
				return err
			}
			if !found || !snap.DeletedAt.IsZero() || snap.State != protocol.SnapshotStateCreating {
				return fail(409, "snapshot_conflict", "snapshot is no longer creating")
			}
			attempt, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, sess.OperationID)
			if errors.Is(aerr, sql.ErrNoRows) {
				attempt = snapshotOpAttempt{
					OperationID: sess.OperationID,
					SnapshotID:  sess.SnapshotID,
					SandboxID:   snap.SourceSandboxID,
					OrgID:       sess.OrgID,
					Project:     sess.Project,
					Owner:       sess.Owner,
					Action:      "snapshot-create",
					AttemptID:   sess.AttemptID,
				}
			} else if aerr != nil {
				return aerr
			} else if attempt.Closed {
				return fail(409, "snapshot_conflict", "snapshot operation already closed")
			}
			activeAttempt := sess.AttemptID
			if activeAttempt == "" {
				activeAttempt = attempt.AttemptID
			}
			if activeAttempt == "" {
				activeAttempt = protocol.NewID("att")
				attempt.AttemptID = activeAttempt
			}
			if attempt.AttemptID != "" && attempt.AttemptID != activeAttempt {
				return fail(409, "snapshot_attempt_superseded", "export attempt was superseded by a newer retry")
			}

			nowMS := now.UnixMilli()
			urlExpMS := sess.ExpiresAt.UTC().UnixMilli()
			abandonMS := maxInt64(attempt.AbandonAtMS, m.abandonDeadlineMS(now))
			delAfterMS := maxInt64(abandonMS, m.safeDeleteAfterMS(urlExpMS))

			var newlyReserved int64
			for _, item := range req.Presign {
				// Reject uploading over a key currently claimed for physical GC deletion.
				if _, claimErr := get[gcClaim](tx, kindSnapshotGCClaim, item.ChunkKey); claimErr == nil {
					return fail(409, "chunk_gc_claimed", "chunk key is currently claimed by GC")
				} else if !errors.Is(claimErr, sql.ErrNoRows) {
					return claimErr
				}
				ckID := candidateKey(sess.OperationID, activeAttempt, item.ChunkKey)
				if _, existErr := get[candidateObject](tx, kindSnapshotCandidate, ckID); errors.Is(existErr, sql.ErrNoRows) {
					newlyReserved, err = checkedAddInt64(newlyReserved, item.SizeBytes)
					if err != nil {
						return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
					}
				} else if existErr != nil {
					return existErr
				}
			}
			if newlyReserved > 0 {
				if err := m.checkSnapshotStorageQuota(tx, sess.OrgID, sess.Project, sess.Owner, newlyReserved, ""); err != nil {
					return err
				}
			}
			for _, item := range req.Presign {
				ckID := candidateKey(sess.OperationID, activeAttempt, item.ChunkKey)
				cand := candidateObject{
					ID:            ckID,
					OperationID:   sess.OperationID,
					AttemptID:     activeAttempt,
					SnapshotID:    sess.SnapshotID,
					OrgID:         sess.OrgID,
					Project:       sess.Project,
					Owner:         sess.Owner,
					ObjectKey:     item.ChunkKey,
					IsChunk:       true,
					CipherSHA256:  path.Base(item.ChunkKey),
					SizeBytes:     item.SizeBytes,
					URLExpiresMS:  urlExpMS,
					DeleteAfterMS: delAfterMS,
					CreatedAtMS:   nowMS,
				}
				if err := put(tx, kindSnapshotCandidate, ckID, cand); err != nil {
					return err
				}
			}
			attempt.AttemptID = activeAttempt
			attempt.LastProgressMS = nowMS
			attempt.AbandonAtMS = abandonMS
			if newlyReserved > 0 {
				attempt.ReservedBytes, err = checkedAddInt64(attempt.ReservedBytes, newlyReserved)
				if err != nil {
					return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
				}
			}
			return put(tx, kindSnapshotOpAttempt, sess.OperationID, attempt)
		})
		m.s.mu.Unlock()
		if txErr != nil {
			writeError(w, txErr)
			return
		}

		baseURL := m.controlBaseURL()
		urls := make([]protocol.SnapshotPresignedURL, 0, len(req.Presign))
		for _, item := range req.Presign {
			signed, err := m.store.PresignPut(baseURL, item.ChunkKey, now, ttl, item.SizeBytes)
			if err != nil {
				http.Error(w, "failed to presign chunk upload", http.StatusInternalServerError)
				return
			}
			urls = append(urls, signed)
		}
		write(w, http.StatusOK, map[string]any{"chunks": urls})

	case "register_chunks":
		if !validDigest(req.ManifestSHA256) || req.Page < 0 || req.TotalChunks < 0 || req.TotalChunks > maxStagedChunksPerSnap || len(req.Chunks) > maxChunkRegisterBatch {
			writeError(w, fail(400, "invalid_request", "invalid chunk registration page"))
			return
		}
		prefix, err := m.chunkKeyPrefix(sess.Project)
		if err != nil {
			http.Error(w, "chunk prefix unavailable", http.StatusInternalServerError)
			return
		}
		for _, c := range req.Chunks {
			if err := c.Validate(); err != nil {
				writeError(w, fail(400, "invalid_request", err.Error()))
				return
			}
			if snapshot.ValidateObjectKey(c.ChunkKey) != nil || !strings.HasPrefix(c.ChunkKey, prefix) || path.Base(c.ChunkKey) != c.CipherSHA256 {
				writeError(w, fail(403, "forbidden", "chunk key outside project scope"))
				return
			}
		}
		now := m.s.now().UTC()
		nowMS := now.UnixMilli()
		if err := m.s.mu.LockContext(r.Context()); err != nil {
			http.Error(w, "request cancelled", http.StatusRequestTimeout)
			return
		}
		txErr := m.s.tx(func(tx *storeTx) error {
			snap, found, err := getSnapshotByID(tx, sess.SnapshotID)
			if err != nil {
				return err
			}
			if !found || !snap.DeletedAt.IsZero() || snap.State != protocol.SnapshotStateCreating {
				return fail(409, "snapshot_conflict", "snapshot is no longer creating")
			}
			attempt, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, sess.OperationID)
			if aerr != nil && !errors.Is(aerr, sql.ErrNoRows) {
				return aerr
			}
			if aerr == nil && attempt.Closed {
				return fail(409, "snapshot_conflict", "snapshot operation already closed")
			}
			activeAttempt := sess.AttemptID
			if activeAttempt == "" {
				activeAttempt = attempt.AttemptID
			}
			if attempt.AttemptID != "" && activeAttempt != "" && attempt.AttemptID != activeAttempt {
				return fail(409, "snapshot_attempt_superseded", "export attempt was superseded by a newer retry")
			}
			// Advance attempt progress & abandonment deadline as chunk pages register.
			if aerr == nil {
				attempt.LastProgressMS = nowMS
				attempt.AbandonAtMS = maxInt64(attempt.AbandonAtMS, m.abandonDeadlineMS(now))
				if err := put(tx, kindSnapshotOpAttempt, sess.OperationID, attempt); err != nil {
					return err
				}
			}

			meta, err := get[stagedChunkMeta](tx, kindSnapshotStagedMeta, sess.OperationID)
			if errors.Is(err, sql.ErrNoRows) || meta.ManifestSHA256 != req.ManifestSHA256 || meta.AttemptID != activeAttempt {
				if err == nil {
					if cerr := m.cleanupStagedForOperation(tx, sess.OperationID); cerr != nil {
						return cerr
					}
				}
				meta = stagedChunkMeta{
					OperationID:    sess.OperationID,
					AttemptID:      activeAttempt,
					SnapshotID:     sess.SnapshotID,
					ManifestSHA256: req.ManifestSHA256,
					TotalChunks:    req.TotalChunks,
					PageCount:      0,
				}
			} else if err != nil {
				return err
			}
			if meta.TotalChunks != req.TotalChunks {
				return fail(400, "invalid_request", "inconsistent total_chunks across registration pages")
			}
			if req.Page+1 > meta.PageCount {
				meta.PageCount = req.Page + 1
			}
			pageRec := stagedChunkPage{
				OperationID:    sess.OperationID,
				ManifestSHA256: req.ManifestSHA256,
				Page:           req.Page,
				Chunks:         req.Chunks,
			}
			if err := put(tx, kindSnapshotStagedChunks, stagedPageKey(sess.OperationID, req.ManifestSHA256, req.Page), pageRec); err != nil {
				return err
			}
			return put(tx, kindSnapshotStagedMeta, sess.OperationID, meta)
		})
		m.s.mu.Unlock()
		if txErr != nil {
			writeError(w, txErr)
			return
		}
		write(w, http.StatusOK, map[string]any{"accepted": true, "page": req.Page})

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
	q := r.URL.Query()
	if q.Get("chunks") == "1" {
		offset, err := strconv.Atoi(q.Get("offset"))
		if err != nil || offset < 0 {
			offset = 0
		}
		limit, err := strconv.Atoi(q.Get("limit"))
		if err != nil || limit <= 0 || limit > maxRestoreURLPageSize {
			limit = maxRestoreURLPageSize
		}
		now := m.s.now().UTC()
		ttl := sess.ExpiresAt.Sub(now)
		if ttl <= 0 {
			http.Error(w, "restore session expired", http.StatusForbidden)
			return
		}
		if err := m.s.mu.LockContext(r.Context()); err != nil {
			http.Error(w, "request cancelled", http.StatusRequestTimeout)
			return
		}
		var total int
		var keys []string
		err = m.s.store.db.QueryRow(sqlCountSnapshotChunkRefs, sess.SnapshotID).Scan(&total)
		if err == nil {
			keys, err = listSnapshotChunkKeysPage(m.s.store.db, sess.SnapshotID, limit, offset)
		}
		m.s.mu.Unlock()
		if err != nil {
			http.Error(w, "unable to list snapshot chunks", http.StatusInternalServerError)
			return
		}
		baseURL := m.controlBaseURL()
		urls := make([]protocol.SnapshotPresignedURL, 0, len(keys))
		for _, ck := range keys {
			cu, err := m.store.PresignGet(baseURL, ck, now, ttl)
			if err != nil {
				http.Error(w, "failed to presign chunk download", http.StatusInternalServerError)
				return
			}
			if cu.ExpiresAt.After(sess.ExpiresAt) {
				cu.ExpiresAt = sess.ExpiresAt
			}
			urls = append(urls, cu)
		}
		nextOffset := offset + len(urls)
		if nextOffset >= total {
			nextOffset = -1
		}
		write(w, http.StatusOK, map[string]any{
			"chunks":      urls,
			"total":       total,
			"next_offset": nextOffset,
		})
		return
	}

	bundle, err := m.kek.UnwrapDEKBundle(sess.Project, sess.SnapshotID, sess.WrappedDEK)
	if err != nil {
		http.Error(w, "unable to unwrap restore key", http.StatusInternalServerError)
		return
	}
	if err := m.s.mu.LockContext(r.Context()); err != nil {
		http.Error(w, "request cancelled", http.StatusRequestTimeout)
		return
	}
	var total int
	err = m.s.store.db.QueryRow(sqlCountSnapshotChunkRefs, sess.SnapshotID).Scan(&total)
	m.s.mu.Unlock()
	if err != nil {
		http.Error(w, "unable to count snapshot chunks", http.StatusInternalServerError)
		return
	}
	write(w, http.StatusOK, map[string]any{"dek_bundle": bundle, "total_chunks": total})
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
		return fail(403, "forbidden", "sandbox belongs to another project or project is disabled")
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
	if errors.Is(err, sql.ErrNoRows) {
		return fail(409, "invalid_node", "sandbox node unavailable")
	}
	if err != nil {
		return databaseUnavailable()
	}
	if node.Revoked {
		return fail(403, "forbidden", "sandbox node is revoked")
	}
	if !m.s.inProject(a, node.Project) {
		return fail(403, "forbidden", "sandbox node belongs to another project")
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
		if err := m.checkSnapshotCountQuota(tx, orgID, a.project, a.subject, 1); err != nil {
			return err
		}
		// Reject pre-admission only if storage quota is already at or above exact byte limit.
		if err := m.checkSnapshotStorageQuota(tx, orgID, a.project, a.subject, 0, ""); err != nil {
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
			// Re-verify parent inside the write transaction and pin it by operation ID
			// so DELETE cannot release parent chunks while incremental export is active.
			liveParent, pFound, err := getSnapshotByID(tx, parentSnap.SnapshotID)
			if err != nil {
				return err
			}
			if !pFound || !liveParent.DeletedAt.IsZero() || liveParent.State != protocol.SnapshotStateReady || liveParent.Project != a.project {
				return fail(409, "invalid_state", "parent snapshot is no longer ready")
			}
			parentBundle, err := m.kek.UnwrapDEKBundle(liveParent.Project, liveParent.SnapshotID, liveParent.WrappedDEK)
			if err != nil {
				return errors.New("parent snapshot key unavailable")
			}
			ancestors := make(map[string][]byte, len(parentBundle.Ancestors)+1)
			for k, v := range parentBundle.Ancestors {
				ancestors[k] = v
			}
			ancestors[liveParent.SnapshotID] = parentBundle.Primary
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
		if err := put(tx, kindSnapshotOpAttempt, op.ID, snapshotOpAttempt{
			OperationID:    op.ID,
			SnapshotID:     snap.SnapshotID,
			SandboxID:      b.ID,
			OrgID:          orgID,
			Project:        a.project,
			Owner:          a.subject,
			Action:         "snapshot-create",
			AttemptID:      protocol.NewID("att"),
			LastProgressMS: nowMS,
			AbandonAtMS:    m.abandonDeadlineMS(now),
		}); err != nil {
			return err
		}
		if parentSnap != nil {
			if err := put(tx, kindSnapshotExportPin, op.ID, exportPin{
				OperationID:      op.ID,
				SnapshotID:       snap.SnapshotID,
				ParentSnapshotID: parentSnap.SnapshotID,
				Project:          a.project,
				CreatedAt:        now,
			}); err != nil {
				return err
			}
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
		exportPins, err := list[exportPin](tx, kindSnapshotExportPin)
		if err != nil {
			return err
		}
		for _, ep := range exportPins {
			if ep.ParentSnapshotID == snap.SnapshotID {
				return fail(409, "snapshot_in_use", "snapshot is pinned by an active incremental snapshot")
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
	now := m.s.now().UTC()
	pin := restorePin{
		OperationID: op.ID,
		SnapshotID:  snap.SnapshotID,
		SandboxID:   b.ID,
		Project:     a.project,
		CreatedAt:   now,
	}
	if err := put(tx, kindSnapshotRestorePin, op.ID, pin); err != nil {
		return err
	}
	return put(tx, kindSnapshotOpAttempt, op.ID, snapshotOpAttempt{
		OperationID:    op.ID,
		SnapshotID:     snap.SnapshotID,
		SandboxID:      b.ID,
		OrgID:          b.OrgID,
		Project:        a.project,
		Owner:          a.subject,
		Action:         "create",
		AttemptID:      protocol.NewID("att"),
		LastProgressMS: now.UnixMilli(),
		AbandonAtMS:    m.abandonDeadlineMS(now),
	})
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
		attempt, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, op.ID)
		if errors.Is(aerr, sql.ErrNoRows) {
			attempt = snapshotOpAttempt{
				OperationID: op.ID,
				SnapshotID:  snap.SnapshotID,
				SandboxID:   b.ID,
				OrgID:       snap.OrgID,
				Project:     snap.Project,
				Owner:       snap.Owner,
				Action:      "snapshot-create",
				AttemptID:   protocol.NewID("att"),
			}
		} else if aerr != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, aerr
		} else if attempt.Closed {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(409, "snapshot_conflict", "snapshot operation already closed")
		}
		if attempt.AttemptID == "" {
			attempt.AttemptID = protocol.NewID("att")
		}
		attempt.LastProgressMS = now.UnixMilli()
		attempt.AbandonAtMS = maxInt64(attempt.AbandonAtMS, m.abandonDeadlineMS(now))
		if err := put(tx, kindSnapshotOpAttempt, op.ID, attempt); err != nil {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
		}
		// Persist manifest candidate key BEFORE issuing PUT URL so abandoned uploads are GC'd.
		urlExpMS := exp.UnixMilli()
		delAfterMS := maxInt64(attempt.AbandonAtMS, m.safeDeleteAfterMS(urlExpMS))
		manifestCandID := candidateKey(op.ID, attempt.AttemptID, manifestKey)
		if err := put(tx, kindSnapshotCandidate, manifestCandID, candidateObject{
			ID:            manifestCandID,
			OperationID:   op.ID,
			AttemptID:     attempt.AttemptID,
			SnapshotID:    snap.SnapshotID,
			OrgID:         snap.OrgID,
			Project:       snap.Project,
			Owner:         snap.Owner,
			ObjectKey:     manifestKey,
			IsChunk:       false,
			SizeBytes:     0,
			URLExpiresMS:  urlExpMS,
			DeleteAfterMS: delAfterMS,
			CreatedAtMS:   now.UnixMilli(),
		}); err != nil {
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
			OrgID:       snap.OrgID,
			Project:     snap.Project,
			Owner:       snap.Owner,
			NodeID:      b.NodeID,
			OperationID: op.ID,
			AttemptID:   attempt.AttemptID,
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
		if attempt, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, op.ID); aerr == nil {
			if attempt.Closed {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(409, "snapshot_conflict", "restore operation already closed")
			}
			attempt.LastProgressMS = now.UnixMilli()
			attempt.AbandonAtMS = maxInt64(attempt.AbandonAtMS, m.abandonDeadlineMS(now))
			if err := put(tx, kindSnapshotOpAttempt, op.ID, attempt); err != nil {
				return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
			}
		} else if !errors.Is(aerr, sql.ErrNoRows) {
			return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, aerr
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
			OrgID:       snap.OrgID,
			Project:     snap.Project,
			Owner:       snap.Owner,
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
		// Keep command response strictly O(1): node pages chunk GET URLs via keyURL.
		keyURL := protocol.SnapshotPresignedURL{
			ChunkKey:  snapshotKeyChunkKey,
			Method:    http.MethodGet,
			URL:       baseURL + snapshotObjectPrefix + "key/" + snap.SnapshotID + "?" + q.Encode(),
			ExpiresAt: exp,
		}
		ticket := protocol.SnapshotTransferTicket{
			SnapshotID:     snap.SnapshotID,
			ExpiresAt:      exp,
			WrappedDEK:     snap.WrappedDEK,
			ManifestSHA256: snap.ManifestSHA256,
			ManifestURL:    &manifestURL,
			Chunks:         []protocol.SnapshotPresignedURL{keyURL},
		}
		return snap, ticket, nil

	default:
		return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, fail(400, "invalid_request", "unexpected snapshot transfer action")
	}
}

func (m *snapshotManagerImpl) OnSnapshotResult(tx *storeTx, b protocol.Sandbox, op protocol.Operation, res protocol.OperationResult) error {
	_, _, err := m.ResolveSnapshotResult(tx, b, op, res)
	return err
}

func (m *snapshotManagerImpl) ResolveSnapshotResult(tx *storeTx, b protocol.Sandbox, op protocol.Operation, res protocol.OperationResult) (string, string, error) {
	snapID, err := get[string](tx, kindSnapshotOp, op.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", fail(404, "not_found", "snapshot operation not found")
	}
	if err != nil {
		return "", "", err
	}
	snap, found, err := getSnapshotByID(tx, snapID)
	if err != nil {
		return "", "", err
	}
	if !found || snap.Project != m.s.projectOf(b.Project) || snap.SourceSandboxID != b.ID {
		return "", "", fail(403, "forbidden", "snapshot result mismatch")
	}
	if res.State == "running" || res.State == "unknown" {
		return res.State, res.Error, nil
	}
	m.revokeOperationSessions(op.ID)
	now := m.s.now().UTC()
	nowMS := now.UnixMilli()

	failSnapshot := func(reason string) (string, string, error) {
		if reason == "" {
			reason = "snapshot creation failed"
		}
		if _, err := tx.Exec(sqlMarkSnapshotFailed, reason, nowMS, snap.SnapshotID); err != nil {
			return "", "", err
		}
		if err := m.releaseExportPin(tx, op.ID); err != nil {
			return "", "", err
		}
		if err := m.closeAttemptAndDeferCandidates(tx, op.ID); err != nil {
			return "", "", err
		}
		if err := m.cleanupStagedForOperation(tx, op.ID); err != nil {
			return "", "", err
		}
		return "failed", reason, nil
	}

	if res.State != "succeeded" {
		return failSnapshot(res.Error)
	}
	if res.Snapshot == nil || res.Snapshot.SnapshotID != snap.SnapshotID {
		return "", "", fail(400, "invalid_request", "snapshot result identity mismatch")
	}
	if err := res.Snapshot.Validate(); err != nil {
		return "", "", fail(400, "invalid_request", err.Error())
	}
	if snap.State != protocol.SnapshotStateCreating || !snap.DeletedAt.IsZero() {
		if snap.State == protocol.SnapshotStateReady {
			return "succeeded", "", nil
		}
		return "failed", snap.Reason, nil
	}

	attempt, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, op.ID)
	if aerr != nil && !errors.Is(aerr, sql.ErrNoRows) {
		return "", "", aerr
	}
	if aerr == nil && attempt.Closed {
		return failSnapshot("snapshot_attempt_expired")
	}
	activeAttemptID := attempt.AttemptID

	chunks, err := m.resolveResultChunks(tx, op.ID, activeAttemptID, *res.Snapshot)
	if err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.status >= 400 && apiErr.status < 500 {
			return failSnapshot(apiErr.code)
		}
		return "", "", err
	}

	prefix, err := m.chunkKeyPrefix(snap.Project)
	if err != nil {
		return "", "", err
	}
	seenKeys := make(map[string]bool, len(chunks))
	var sumStored int64
	for _, c := range chunks {
		if seenKeys[c.ChunkKey] {
			return "", "", fail(400, "invalid_request", "duplicate chunk key in snapshot result")
		}
		seenKeys[c.ChunkKey] = true
		if snapshot.ValidateObjectKey(c.ChunkKey) != nil || !strings.HasPrefix(c.ChunkKey, prefix) || path.Base(c.ChunkKey) != c.CipherSHA256 {
			return "", "", fail(403, "forbidden", "chunk key outside project scope")
		}
		sumStored, err = checkedAddInt64(sumStored, c.SizeBytes)
		if err != nil {
			return "", "", fail(400, "invalid_request", "stored byte overflow")
		}
	}
	if sumStored != res.Snapshot.StoredBytes {
		return "", "", fail(400, "invalid_request", "stored bytes total does not match chunk sizes")
	}

	// P2-4: Load all active GC claims in 1 query and load ONLY this operation's
	// indexed candidates via prefix range query (zero global scans or per-chunk SELECTs).
	activeClaims, err := listObjectIDsByKind(tx, kindSnapshotGCClaim)
	if err != nil {
		return "", "", err
	}
	manifestKey, err := m.manifestObjectKey(snap.Project, snap.SnapshotID)
	if err != nil {
		return "", "", err
	}
	if activeClaims[manifestKey] {
		return failSnapshot("manifest_gc_claimed")
	}

	opCandRows, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, op.ID+"/")
	if err != nil {
		return "", "", err
	}
	freshKeys := make(map[string]candidateObject, len(opCandRows))
	hasLiveManifestCand := false
	for _, row := range opCandRows {
		cand := row.Value
		if cand.Superseded {
			continue
		}
		if activeAttemptID != "" && cand.AttemptID != activeAttemptID {
			continue
		}
		if cand.IsChunk {
			freshKeys[cand.ObjectKey] = cand
		} else if cand.ObjectKey == manifestKey {
			hasLiveManifestCand = true
		}
	}
	// If a non-empty snapshot was staged via Transfer/session, require its manifest
	// candidate to still exist (not swept by GC). For empty 0-chunk snapshots with
	// a Transfer session, manifest candidate is also present.
	if len(chunks) > 0 && !hasLiveManifestCand && len(opCandRows) > 0 {
		return failSnapshot("manifest_unavailable")
	}

	// P0-1 ironclad mutual exclusion check (NO parentless test bypass!):
	// Every chunk MUST either:
	//  (a) be an un-swept fresh candidate belonging to this active attempt, OR
	//  (b) be an already-live chunk in snapshot_chunks (same project, ref_count > 0, unreferenced_at == 0),
	// AND must NEVER be under an active GC claim.
	for _, c := range chunks {
		if activeClaims[c.ChunkKey] {
			return failSnapshot("chunk_gc_claimed")
		}
		if _, isFresh := freshKeys[c.ChunkKey]; !isFresh {
			var chunkProj string
			var refCount, unrefAt int64
			err := tx.QueryRow(sqlSelectSnapshotChunkState, c.ChunkKey).Scan(&chunkProj, &refCount, &unrefAt)
			if errors.Is(err, sql.ErrNoRows) {
				return failSnapshot("chunk_unavailable")
			}
			if err != nil {
				return "", "", err
			}
			if chunkProj != snap.Project || refCount <= 0 || unrefAt > 0 {
				return failSnapshot("chunk_unavailable")
			}
		}
	}

	// P1-3 & P2-1: Check final exact byte storage quota (excluding this operation's
	// own attempt reservation so we don't double-count this snapshot's chunks).
	if err := m.checkSnapshotStorageQuota(tx, snap.OrgID, snap.Project, snap.Owner, res.Snapshot.StoredBytes, op.ID); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.code == "quota_exceeded" {
			return failSnapshot("snapshot_quota_exceeded")
		}
		return "", "", err
	}

	// P2-4: Verify no prior refs exist for this creating snapshot, then batch-insert
	// snapshot_chunk_refs and batch-upsert snapshot_chunks (128 rows per statement)
	// BEFORE releasing the export pin!
	var existingRefCount int
	if err := tx.QueryRow(sqlCountSnapshotChunkRefs, snap.SnapshotID).Scan(&existingRefCount); err != nil {
		return "", "", err
	}
	if existingRefCount == 0 {
		for start := 0; start < len(chunks); start += commitBatchSize {
			end := start + commitBatchSize
			if end > len(chunks) {
				end = len(chunks)
			}
			batch := chunks[start:end]
			refArgs := make([]any, 0, len(batch)*2)
			chunkArgs := make([]any, 0, len(batch)*7)
			for _, c := range batch {
				refArgs = append(refArgs, snap.SnapshotID, c.ChunkKey)
				chunkArgs = append(chunkArgs, c.ChunkKey, snap.Project, c.CipherSHA256, c.SizeBytes, int64(1), nowMS, int64(0))
			}
			if _, err := tx.Exec(batchInsertSnapshotChunkRefsSQL(len(batch)), refArgs...); err != nil {
				return "", "", err
			}
			if _, err := tx.Exec(batchUpsertSnapshotChunksSQL(len(batch)), chunkArgs...); err != nil {
				return "", "", err
			}
		}
	} else {
		for _, c := range chunks {
			refRes, err := tx.Exec(sqlInsertSnapshotChunkRef, snap.SnapshotID, c.ChunkKey)
			if err != nil {
				return "", "", err
			}
			affected, err := refRes.RowsAffected()
			if err != nil {
				return "", "", err
			}
			if affected == 1 {
				if _, err := tx.Exec(sqlUpsertSnapshotChunk, c.ChunkKey, snap.Project, c.CipherSHA256, c.SizeBytes, int64(1), nowMS, int64(0)); err != nil {
					return "", "", err
				}
			}
		}
	}

	// P1-2 & P2-4: Bulk-delete promoted candidate entries of the winning attempt,
	// while preserving any unused/superseded candidates with safe DeleteAfterMS >= URLExpiresMS + margin.
	if activeAttemptID != "" {
		lo, hi := prefixRangeBounds(op.ID + "/" + activeAttemptID + "/")
		if _, err := tx.Exec(sqlDeleteObjectsByPrefix, kindSnapshotCandidate, lo, hi); err != nil {
			return "", "", err
		}
	}
	for _, row := range opCandRows {
		cand := row.Value
		promoted := (!cand.IsChunk && cand.ObjectKey == manifestKey) || (cand.IsChunk && seenKeys[cand.ObjectKey])
		if promoted {
			if activeAttemptID == "" || cand.AttemptID != activeAttemptID {
				if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotCandidate, cand.ID); err != nil {
					return "", "", err
				}
			}
			continue
		}
		// Unused or superseded candidate: keep safe DeleteAfterMS so GC cleans it after PUT window closes.
		cand.Superseded = true
		cand.DeleteAfterMS = m.safeDeleteAfterMS(cand.URLExpiresMS)
		if err := put(tx, kindSnapshotCandidate, cand.ID, cand); err != nil {
			return "", "", err
		}
	}

	snap.State = protocol.SnapshotStateReady
	snap.Reason = ""
	snap.ManifestSHA256 = res.Snapshot.ManifestSHA256
	snap.LogicalBytes = res.Snapshot.LogicalBytes
	snap.StoredBytes = res.Snapshot.StoredBytes
	snap.ChunkCount = len(chunks)
	snap.UpdatedAt = now
	sig, err := snapshot.SignSnapshot(m.s.grantKey, snap)
	if err != nil {
		return "", "", err
	}
	snap.Signature = sig

	markRes, err := tx.Exec(sqlMarkSnapshotReady,
		snap.State, snap.Reason, snap.ManifestSHA256, snap.Signature,
		snap.LogicalBytes, snap.StoredBytes, snap.ChunkCount,
		nowMS, snap.SnapshotID,
	)
	if err != nil {
		return "", "", err
	}
	affected, err := markRes.RowsAffected()
	if err != nil {
		return "", "", err
	}
	if affected != 1 {
		return "", "", fail(409, "snapshot_conflict", "snapshot state changed before completion")
	}
	if err := m.releaseExportPin(tx, op.ID); err != nil {
		return "", "", err
	}
	if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotOpAttempt, op.ID); err != nil {
		return "", "", err
	}
	if err := m.cleanupStagedForOperation(tx, op.ID); err != nil {
		return "", "", err
	}
	if err := put(tx, kindSnapshotMeterCursor, snap.SnapshotID, snapshotMeterCursor{
		SnapshotID:    snap.SnapshotID,
		LastSettledMS: nowMS,
	}); err != nil {
		return "", "", err
	}
	if err := m.s.audit(tx, b.NodeID, "snapshot.ready", snap.SnapshotID); err != nil {
		return "", "", err
	}
	return "succeeded", "", nil
}

func (m *snapshotManagerImpl) resolveResultChunks(tx *storeTx, opID, activeAttemptID string, res protocol.SnapshotOperationResult) ([]protocol.SnapshotChunkRef, error) {
	if len(res.Chunks) > 0 {
		return res.Chunks, nil
	}
	meta, err := get[stagedChunkMeta](tx, kindSnapshotStagedMeta, opID)
	if errors.Is(err, sql.ErrNoRows) {
		if res.StoredBytes == 0 && res.LogicalBytes == 0 {
			return nil, nil
		}
		return nil, fail(400, "missing_staged_chunks", "chunk registration metadata missing for non-empty snapshot")
	}
	if err != nil {
		return nil, err
	}
	if activeAttemptID != "" && meta.AttemptID != "" && meta.AttemptID != activeAttemptID {
		return nil, fail(409, "staged_attempt_mismatch", "registered chunks belong to a superseded attempt")
	}
	if meta.ManifestSHA256 != res.ManifestSHA256 {
		return nil, fail(409, "staged_manifest_mismatch", "registered chunks do not match reported manifest digest")
	}
	if meta.TotalChunks == 0 {
		return nil, nil
	}
	out := make([]protocol.SnapshotChunkRef, 0, meta.TotalChunks)
	for p := 0; p < meta.PageCount; p++ {
		pageRec, err := get[stagedChunkPage](tx, kindSnapshotStagedChunks, stagedPageKey(opID, meta.ManifestSHA256, p))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fail(400, "incomplete_staged_chunks", "missing registered chunk page")
		}
		if err != nil {
			return nil, err
		}
		out = append(out, pageRec.Chunks...)
	}
	if len(out) != meta.TotalChunks {
		return nil, fail(400, "incomplete_staged_chunks", "registered chunk count does not match declared total")
	}
	return out, nil
}

func (m *snapshotManagerImpl) cleanupStagedForOperation(tx *storeTx, opID string) error {
	lo, hi := prefixRangeBounds(opID + "/")
	if _, err := tx.Exec(sqlDeleteObjectsByPrefix, kindSnapshotStagedChunks, lo, hi); err != nil {
		return err
	}
	_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotStagedMeta, opID)
	return err
}

func (m *snapshotManagerImpl) releaseExportPin(tx *storeTx, opID string) error {
	_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotExportPin, opID)
	return err
}

// closeAttemptAndDeferCandidates immediately releases logical quota by closing
// the attempt record, while deferring physical candidate deletion until after
// each presigned PUT URL expires plus deleteSafetyMargin (P1-2).
func (m *snapshotManagerImpl) closeAttemptAndDeferCandidates(tx *storeTx, opID string) error {
	attempt, err := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, opID)
	if err == nil {
		attempt.Closed = true
		attempt.ReservedBytes = 0
		if err := put(tx, kindSnapshotOpAttempt, opID, attempt); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, opID+"/")
	if err != nil {
		return err
	}
	for _, row := range rows {
		c := row.Value
		c.Superseded = true
		c.DeleteAfterMS = m.safeDeleteAfterMS(c.URLExpiresMS)
		if err := put(tx, kindSnapshotCandidate, c.ID, c); err != nil {
			return err
		}
	}
	return nil
}

func (m *snapshotManagerImpl) ReleaseRestore(tx *storeTx, op protocol.Operation) error {
	m.revokeOperationSessions(op.ID)
	if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotOpAttempt, op.ID); err != nil {
		return err
	}
	_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotRestorePin, op.ID)
	return err
}

func (m *snapshotManagerImpl) CancelOperation(tx *storeTx, op protocol.Operation) error {
	m.revokeOperationSessions(op.ID)
	switch op.Action {
	case "create":
		if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotOpAttempt, op.ID); err != nil {
			return err
		}
		_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotRestorePin, op.ID)
		return err
	case "snapshot-create":
		if err := m.releaseExportPin(tx, op.ID); err != nil {
			return err
		}
		if err := m.closeAttemptAndDeferCandidates(tx, op.ID); err != nil {
			return err
		}
		if err := m.cleanupStagedForOperation(tx, op.ID); err != nil {
			return err
		}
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
	exportPins, err := list[exportPin](tx, kindSnapshotExportPin)
	if err != nil {
		return err
	}
	for _, ep := range exportPins {
		if ep.Project == projectID {
			if err := m.releaseExportPin(tx, ep.OperationID); err != nil {
				return err
			}
		}
	}
	attempts, err := list[snapshotOpAttempt](tx, kindSnapshotOpAttempt)
	if err != nil {
		return err
	}
	for _, att := range attempts {
		if att.Project == projectID {
			if err := m.closeAttemptAndDeferCandidates(tx, att.OperationID); err != nil {
				return err
			}
			if err := m.cleanupStagedForOperation(tx, att.OperationID); err != nil {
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

func (m *snapshotManagerImpl) effectiveSnapshotQuotas(q querier, orgID, projectID, owner string) (map[string]protocol.SnapshotQuotaSpec, error) {
	limits, err := m.readSnapshotQuotaLimits(q, orgID, projectID, owner)
	if err != nil {
		return nil, err
	}
	userSpec := limits["user"]
	if userSpec.MaxSnapshots == 0 {
		userSpec.MaxSnapshots = m.s.cfg.DefaultMaxSnapshots
	}
	if userSpec.MaxSnapshotMiB == 0 {
		userSpec.MaxSnapshotMiB = m.s.cfg.DefaultMaxSnapshotMiB
	}
	limits["user"] = userSpec
	return limits, nil
}

func (m *snapshotManagerImpl) checkSnapshotCountQuota(tx *storeTx, orgID, projectID, owner string, addCount int) error {
	if addCount <= 0 {
		return nil
	}
	limits, err := m.effectiveSnapshotQuotas(tx, orgID, projectID, owner)
	if err != nil {
		return err
	}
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
		if lim.MaxSnapshots <= 0 {
			continue
		}
		var count int
		var unusedBytes int64
		if err := tx.QueryRow(sc.query, sc.args...).Scan(&count, &unusedBytes); err != nil {
			return err
		}
		if count < 0 || count > lim.MaxSnapshots || addCount > lim.MaxSnapshots-count {
			return fail(409, "quota_exceeded", "snapshot count quota exceeded")
		}
	}
	return nil
}

// checkSnapshotStorageQuota enforces exact byte totals (zero premature 1B->1MiB
// rounding) across ready snapshots plus active creating candidate reservations.
// excludeOpID omits one operation's own candidate bytes when settling its final size.
func (m *snapshotManagerImpl) checkSnapshotStorageQuota(tx *storeTx, orgID, projectID, owner string, addBytes int64, excludeOpID string) error {
	limits, err := m.effectiveSnapshotQuotas(tx, orgID, projectID, owner)
	if err != nil {
		return err
	}
	hasStorageLimit := false
	for _, kind := range []string{"user", "project", "org"} {
		if limits[kind].MaxSnapshotMiB > 0 {
			hasStorageLimit = true
			break
		}
	}
	if !hasStorageLimit {
		return nil
	}

	nowMS := m.s.now().UTC().UnixMilli()
	attempts, err := list[snapshotOpAttempt](tx, kindSnapshotOpAttempt)
	if err != nil {
		return err
	}
	var userCandBytes, projCandBytes, orgCandBytes int64
	for _, a := range attempts {
		if a.Closed || a.Action != "snapshot-create" || a.ReservedBytes <= 0 || (a.AbandonAtMS > 0 && a.AbandonAtMS <= nowMS) || (excludeOpID != "" && a.OperationID == excludeOpID) {
			continue
		}
		if a.Project == projectID {
			projCandBytes, err = checkedAddInt64(projCandBytes, a.ReservedBytes)
			if err != nil {
				return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
			}
			if a.Owner == owner {
				userCandBytes, err = checkedAddInt64(userCandBytes, a.ReservedBytes)
				if err != nil {
					return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
				}
			}
		}
		if orgID != "" && a.OrgID == orgID {
			orgCandBytes, err = checkedAddInt64(orgCandBytes, a.ReservedBytes)
			if err != nil {
				return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
			}
		}
	}

	checks := []struct {
		kind      string
		query     string
		args      []any
		candBytes int64
	}{
		{"user", sqlSumReadySnapshotBytesUser, []any{projectID, owner}, userCandBytes},
		{"project", sqlSumReadySnapshotBytesProject, []any{projectID}, projCandBytes},
	}
	if orgID != "" {
		checks = append(checks, struct {
			kind      string
			query     string
			args      []any
			candBytes int64
		}{"org", sqlSumReadySnapshotBytesOrg, []any{orgID}, orgCandBytes})
	}
	for _, sc := range checks {
		lim := limits[sc.kind]
		if lim.MaxSnapshotMiB <= 0 {
			continue
		}
		limitBytes, err := checkedMulInt64(int64(lim.MaxSnapshotMiB), 1<<20)
		if err != nil {
			return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
		}
		var readyBytes int64
		if err := tx.QueryRow(sc.query, sc.args...).Scan(&readyBytes); err != nil {
			return err
		}
		usedBytes, err := checkedAddInt64(readyBytes, sc.candBytes)
		if err != nil {
			return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
		}
		if addBytes == 0 && excludeOpID == "" {
			// Pre-admission check: reject only when strictly at or over exact byte ceiling.
			if usedBytes >= limitBytes {
				return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
			}
			continue
		}
		totalBytes, err := checkedAddInt64(usedBytes, addBytes)
		if err != nil || totalBytes > limitBytes {
			return fail(409, "quota_exceeded", "snapshot storage quota exceeded")
		}
	}
	return nil
}

// settleSnapshotStorageMetering records pure int64 storage_mib_seconds usage
// and atomically advances the per-snapshot metering cursor.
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
	// LIFO defer order: close(m.gcDone) runs BEFORE m.gcWG.Done() unblocks Close() (P2-3).
	defer m.gcWG.Done()
	defer close(m.gcDone)
	tickCh := m.gcTickCh
	var ticker *time.Ticker
	if tickCh == nil {
		interval := m.gcInterval
		if interval <= 0 {
			interval = defaultSnapshotGCInterval
		}
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		tickCh = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tickCh:
			if err := m.runMeteringOnce(ctx); err != nil && ctx.Err() == nil {
				m.gcFailures.Add(1)
			}
			if err := m.runGCOnce(ctx); err != nil && ctx.Err() == nil {
				m.gcFailures.Add(1)
			}
		}
	}
}

// runMeteringOnce settles a bounded batch of long-lived ready snapshots so
// storage_mib_seconds is visible in the ledger prior to deletion.
func (m *snapshotManagerImpl) runMeteringOnce(ctx context.Context) error {
	if err := m.s.mu.LockContext(ctx); err != nil {
		return err
	}
	defer m.s.mu.Unlock()

	m.gcStateMu.Lock()
	cursor := m.gcMeterCursor
	m.gcStateMu.Unlock()

	rows, err := m.s.store.db.Query(sqlListReadySnapshotsForMetering, cursor)
	if err != nil {
		return err
	}
	var batch []protocol.Snapshot
	for rows.Next() {
		s, scanErr := scanSnapshotRow(rows.Scan)
		if scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		batch = append(batch, s)
	}
	rowsErr := rows.Err()
	_ = rows.Close()
	if rowsErr != nil {
		return rowsErr
	}

	nextCursor := ""
	if len(batch) == 100 {
		nextCursor = batch[len(batch)-1].SnapshotID
	}
	if len(batch) > 0 {
		now := m.s.now().UTC()
		if err := m.s.tx(func(tx *storeTx) error {
			for _, snap := range batch {
				if err := m.settleSnapshotStorageMetering(tx, snap, now); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}

	m.gcStateMu.Lock()
	m.gcMeterCursor = nextCursor
	m.gcStateMu.Unlock()
	return nil
}

func (m *snapshotManagerImpl) inBackoff(key string, now time.Time) bool {
	m.gcStateMu.Lock()
	defer m.gcStateMu.Unlock()
	entry, ok := m.gcBackoff[key]
	return ok && now.Before(entry.nextRetry)
}

func (m *snapshotManagerImpl) recordGCFailure(key string, now time.Time) {
	m.gcFailures.Add(1)
	m.gcStateMu.Lock()
	defer m.gcStateMu.Unlock()
	entry := m.gcBackoff[key]
	entry.failures++
	shift := entry.failures - 1
	if shift > 6 {
		shift = 6
	}
	delay := gcBaseRetryBackoff << uint(shift)
	if delay > gcMaxRetryBackoff {
		delay = gcMaxRetryBackoff
	}
	entry.nextRetry = now.Add(delay)
	m.gcBackoff[key] = entry
}

func (m *snapshotManagerImpl) clearGCBackoff(key string) {
	m.gcStateMu.Lock()
	delete(m.gcBackoff, key)
	m.gcStateMu.Unlock()
}

// abandonStalledAttempt atomically terminates a stalled snapshot-create or
// restore operation past its AbandonAtMS deadline, releasing pins, quotas,
// staged pages, and deferring candidate deletion past URL expiry (P1-1, P0-1).
func (m *snapshotManagerImpl) abandonStalledAttempt(tx *storeTx, att snapshotOpAttempt, now time.Time) error {
	m.revokeOperationSessions(att.OperationID)
	nowMS := now.UnixMilli()

	qop, err := get[queuedOperation](tx, "operation", att.OperationID)
	if err == nil && qop.active() {
		qop.State = "failed"
		qop.Error = "snapshot_operation_timed_out"
		qop.UpdatedAt = now
		if err := put(tx, "operation", qop.ID, qop); err != nil {
			return err
		}
		if err := m.s.audit(tx, "control-gc", "operation.failed", qop.ID); err != nil {
			return err
		}
		if att.Action == "create" && qop.hasPendingQuota() {
			if err := m.s.tenant.ReleaseQuota(tx, qop.SandboxID, "failed"); err != nil {
				return err
			}
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	switch att.Action {
	case "snapshot-create":
		if _, err := tx.Exec(sqlMarkSnapshotFailed, "snapshot_operation_timed_out", nowMS, att.SnapshotID); err != nil {
			return err
		}
		if err := m.releaseExportPin(tx, att.OperationID); err != nil {
			return err
		}
		if err := m.closeAttemptAndDeferCandidates(tx, att.OperationID); err != nil {
			return err
		}
		if err := m.cleanupStagedForOperation(tx, att.OperationID); err != nil {
			return err
		}
		return m.s.audit(tx, "control-gc", "snapshot.timeout", att.SnapshotID)
	case "create":
		if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotRestorePin, att.OperationID); err != nil {
			return err
		}
		att.Closed = true
		att.ReservedBytes = 0
		return put(tx, kindSnapshotOpAttempt, att.OperationID, att)
	default:
		att.Closed = true
		att.ReservedBytes = 0
		return put(tx, kindSnapshotOpAttempt, att.OperationID, att)
	}
}

// runGCOnce performs bounded abandonment of stalled operations (P1-1),
// persistent conditional claims (P0-1), safe post-URL-expiry candidate sweep
// (P1-2, P1-4), and bounded cursor-rotated batches with backoff (P2-3, P2-4).
func (m *snapshotManagerImpl) runGCOnce(ctx context.Context) error {
	if err := m.s.mu.LockContext(ctx); err != nil {
		return err
	}
	now := m.s.now().UTC()
	nowMS := now.UnixMilli()
	cutoffMS := now.Add(-m.gcGracePeriod).UnixMilli()

	m.gcStateMu.Lock()
	chunkCursor := m.gcChunkCursor
	manifestCursor := m.gcManifestCursor
	claimCursor := m.gcClaimCursor
	candCursor := m.gcCandidateCursor
	attemptCursor := m.gcAttemptCursor
	m.gcStateMu.Unlock()

	type deadManifest struct {
		snapshotID string
		projectID  string
		objectKey  string
	}
	var claimedWork []gcClaim
	var deadManifests []deadManifest
	var nextChunkCursor, nextManifestCursor, nextClaimCursor, nextCandCursor, nextAttemptCursor string

	phase1Err := m.s.tx(func(tx *storeTx) error {
		// 0. P1-1: Bounded scan of stalled export/restore attempts past AbandonAtMS.
		attPage, err := listObjectsPageAfter[snapshotOpAttempt](tx, kindSnapshotOpAttempt, attemptCursor, gcBatchLimit)
		if err != nil {
			return err
		}
		if len(attPage) == gcBatchLimit {
			nextAttemptCursor = attPage[len(attPage)-1].ID
		}
		for _, row := range attPage {
			att := row.Value
			if att.Closed {
				// Reclaim closed attempt metadata once all its candidates are gone.
				rem, rerr := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, att.OperationID+"/")
				if rerr != nil {
					return rerr
				}
				if len(rem) == 0 {
					if _, derr := tx.Exec(sqlDeleteObjectByKey, kindSnapshotOpAttempt, att.OperationID); derr != nil {
						return derr
					}
				}
				continue
			}
			if att.AbandonAtMS > 0 && att.AbandonAtMS <= nowMS {
				if err := m.abandonStalledAttempt(tx, att, now); err != nil {
					return err
				}
			}
		}

		// 1. P2-4: Bounded resume of previously persisted GC claims (crash/restart recovery).
		existingClaims, err := listObjectsPageAfter[gcClaim](tx, kindSnapshotGCClaim, claimCursor, gcBatchLimit)
		if err != nil {
			return err
		}
		if len(existingClaims) == gcBatchLimit {
			nextClaimCursor = existingClaims[len(existingClaims)-1].ID
		}
		claimedSet := make(map[string]bool, len(existingClaims))
		for _, row := range existingClaims {
			cl := row.Value
			claimedSet[cl.ObjectKey] = true
			if !m.inBackoff(cl.ObjectKey, now) {
				claimedWork = append(claimedWork, cl)
			}
		}

		// 2. Select expired zero-ref chunks using rotating cursor and persist claims.
		rows, err := tx.Query(sqlSelectExpiredOrphanChunksAfter, cutoffMS, chunkCursor)
		if err != nil {
			return err
		}
		type chunkCand struct {
			key     string
			unrefAt int64
		}
		var chunkBatch []chunkCand
		for rows.Next() {
			var c chunkCand
			if scanErr := rows.Scan(&c.key, &c.unrefAt); scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			chunkBatch = append(chunkBatch, c)
		}
		rowsErr := rows.Err()
		_ = rows.Close()
		if rowsErr != nil {
			return rowsErr
		}
		if len(chunkBatch) == gcBatchLimit {
			nextChunkCursor = chunkBatch[len(chunkBatch)-1].key
		}
		for _, c := range chunkBatch {
			if claimedSet[c.key] || m.inBackoff(c.key, now) {
				continue
			}
			if _, existsErr := get[gcClaim](tx, kindSnapshotGCClaim, c.key); existsErr == nil {
				claimedSet[c.key] = true
				continue
			} else if !errors.Is(existsErr, sql.ErrNoRows) {
				return existsErr
			}
			cl := gcClaim{
				ObjectKey:        c.key,
				IsChunk:          true,
				ClaimedAtMS:      nowMS,
				UnreferencedAtMS: c.unrefAt,
			}
			if err := put(tx, kindSnapshotGCClaim, c.key, cl); err != nil {
				return err
			}
			claimedSet[c.key] = true
			claimedWork = append(claimedWork, cl)
		}

		// 3. P0-1, P1-2, P2-4: Bounded sweep of candidate objects eligible for physical deletion.
		candPage, err := listObjectsPageAfter[candidateObject](tx, kindSnapshotCandidate, candCursor, gcBatchLimit)
		if err != nil {
			return err
		}
		if len(candPage) == gcBatchLimit {
			nextCandCursor = candPage[len(candPage)-1].ID
		}
		for _, row := range candPage {
			cand := row.Value
			if m.inBackoff(cand.ObjectKey, now) {
				continue
			}
			// P1-2: Never physically delete before URLExpiresMS + deleteSafetyMargin!
			minDelMS := maxInt64(cand.DeleteAfterMS, m.safeDeleteAfterMS(cand.URLExpiresMS))
			if nowMS < minDelMS {
				continue
			}
			// P0-1: Never sweep an active attempt's candidates without atomically
			// closing/abandoning that attempt first in the same write transaction!
			if !cand.Superseded {
				att, aerr := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, cand.OperationID)
				if aerr == nil && !att.Closed {
					if att.AbandonAtMS > nowMS {
						continue
					}
					if err := m.abandonStalledAttempt(tx, att, now); err != nil {
						return err
					}
				} else if aerr != nil && !errors.Is(aerr, sql.ErrNoRows) {
					return aerr
				}
			}
			if cand.IsChunk {
				// Never delete a chunk that is actively referenced by any snapshot.
				var proj string
				var refCount, unrefAt int64
				err := tx.QueryRow(sqlSelectSnapshotChunkState, cand.ObjectKey).Scan(&proj, &refCount, &unrefAt)
				if err == nil && refCount > 0 {
					if _, derr := tx.Exec(sqlDeleteObjectByKey, kindSnapshotCandidate, cand.ID); derr != nil {
						return derr
					}
					continue
				} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			} else {
				// Never delete a manifest owned by a live ready snapshot or an open creating attempt.
				snap, found, err := getSnapshotByID(tx, cand.SnapshotID)
				if err != nil {
					return err
				}
				if found && snap.DeletedAt.IsZero() && snap.State == protocol.SnapshotStateReady {
					if _, derr := tx.Exec(sqlDeleteObjectByKey, kindSnapshotCandidate, cand.ID); derr != nil {
						return derr
					}
					continue
				}
				if found && snap.DeletedAt.IsZero() && snap.State == protocol.SnapshotStateCreating {
					continue
				}
			}
			if claimedSet[cand.ObjectKey] {
				continue
			}
			if _, existsErr := get[gcClaim](tx, kindSnapshotGCClaim, cand.ObjectKey); existsErr == nil {
				claimedSet[cand.ObjectKey] = true
				continue
			} else if !errors.Is(existsErr, sql.ErrNoRows) {
				return existsErr
			}
			cl := gcClaim{
				ObjectKey:   cand.ObjectKey,
				IsChunk:     cand.IsChunk,
				CandidateID: cand.ID,
				ClaimedAtMS: nowMS,
			}
			if err := put(tx, kindSnapshotGCClaim, cand.ObjectKey, cl); err != nil {
				return err
			}
			claimedSet[cand.ObjectKey] = true
			claimedWork = append(claimedWork, cl)
		}

		// 4. Select deleted snapshot manifests past grace period using rotating cursor.
		mrows, err := tx.Query(sqlSelectDeletedSnapshotsForGCAfter, cutoffMS, manifestCursor)
		if err != nil {
			return err
		}
		var mBatch []deadManifest
		for mrows.Next() {
			var dm deadManifest
			if scanErr := mrows.Scan(&dm.snapshotID, &dm.projectID); scanErr != nil {
				_ = mrows.Close()
				return scanErr
			}
			mBatch = append(mBatch, dm)
		}
		mrowsErr := mrows.Err()
		_ = mrows.Close()
		if mrowsErr != nil {
			return mrowsErr
		}
		if len(mBatch) == gcBatchLimit {
			nextManifestCursor = mBatch[len(mBatch)-1].snapshotID
		}
		for _, dm := range mBatch {
			mk, kerr := m.manifestObjectKey(dm.projectID, dm.snapshotID)
			if kerr != nil || m.inBackoff(mk, now) {
				continue
			}
			dm.objectKey = mk
			deadManifests = append(deadManifests, dm)
		}
		return nil
	})
	m.s.mu.Unlock()

	if phase1Err != nil {
		return phase1Err
	}

	m.gcStateMu.Lock()
	m.gcChunkCursor = nextChunkCursor
	m.gcManifestCursor = nextManifestCursor
	m.gcClaimCursor = nextClaimCursor
	m.gcCandidateCursor = nextCandCursor
	m.gcAttemptCursor = nextAttemptCursor
	m.gcStateMu.Unlock()

	// Phase 2: Perform physical object deletions outside Server.mu.
	var completedClaims []gcClaim
	var firstDelErr error
	for _, cl := range claimedWork {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := m.store.DeleteObject(ctx, cl.ObjectKey); err != nil {
			m.recordGCFailure(cl.ObjectKey, m.s.now().UTC())
			if firstDelErr == nil {
				firstDelErr = err
			}
			continue
		}
		m.clearGCBackoff(cl.ObjectKey)
		completedClaims = append(completedClaims, cl)
	}

	var completedManifests []string
	for _, dm := range deadManifests {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := m.store.DeleteObject(ctx, dm.objectKey); err != nil {
			m.recordGCFailure(dm.objectKey, m.s.now().UTC())
			if firstDelErr == nil {
				firstDelErr = err
			}
			continue
		}
		m.clearGCBackoff(dm.objectKey)
		completedManifests = append(completedManifests, dm.snapshotID)
	}

	if len(completedClaims) == 0 && len(completedManifests) == 0 {
		return firstDelErr
	}

	// Phase 3: Finalize DB row cleanup & release claims only after physical delete succeeded.
	if err := m.s.mu.LockContext(ctx); err != nil {
		return err
	}
	defer m.s.mu.Unlock()
	finalErr := m.s.tx(func(tx *storeTx) error {
		for _, cl := range completedClaims {
			if cl.IsChunk {
				if _, err := tx.Exec(sqlDeleteClaimedOrphanChunk, cl.ObjectKey); err != nil {
					return err
				}
			}
			if cl.CandidateID != "" {
				if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotCandidate, cl.CandidateID); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotGCClaim, cl.ObjectKey); err != nil {
				return err
			}
		}
		finMS := m.s.now().UTC().UnixMilli()
		for _, id := range completedManifests {
			if _, err := tx.Exec(sqlMarkSnapshotGCComplete, finMS, id); err != nil {
				return err
			}
		}
		return nil
	})
	if finalErr != nil {
		return finalErr
	}
	return firstDelErr
}
