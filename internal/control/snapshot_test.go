package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

func writeTestKEK(t *testing.T, dir string, perm os.FileMode) string {
	t.Helper()
	sum := sha256.Sum256([]byte("test-snapshot-kek-material"))
	p := filepath.Join(dir, "snapshot.kek")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(sum[:])), perm); err != nil {
		t.Fatal(err)
	}
	return p
}

func newSnapshotFixture(t *testing.T, bobRole string, maxSnaps, maxMiB int) (*fixture, *snapshotManagerImpl) {
	t.Helper()
	dir := t.TempDir()
	kekPath := writeTestKEK(t, dir, 0600)
	storeDir := filepath.Join(dir, "store")
	f := newFixture(t, bobRole)
	f.http.Close()
	_ = f.s.Close()

	f.cfg.SnapshotStoreLocalDir = storeDir
	f.cfg.SnapshotKEKPath = kekPath
	f.cfg.DefaultMaxSnapshots = maxSnaps
	f.cfg.DefaultMaxSnapshotMiB = maxMiB
	f.start()
	f.alice = f.login("alice")
	f.bob = f.login("bob")

	mgr, ok := f.s.snapshots.(*snapshotManagerImpl)
	if !ok {
		t.Fatalf("expected *snapshotManagerImpl, got %T", f.s.snapshots)
	}
	return f, mgr
}

func sessionCallViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID string, payload map[string]any) (int, []byte, string) {
	t.Helper()
	status, raw := f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, raw, 200)
	var sessURL string
	for _, cmd := range desired.Commands {
		if cmd.Operation.ID == opID && cmd.SnapshotTicket != nil {
			for _, ch := range cmd.SnapshotTicket.Chunks {
				if ch.ChunkKey == snapshotSessionChunkKey {
					sessURL = ch.URL
				}
			}
		}
	}
	if sessURL == "" {
		t.Fatalf("session URL not found for operation %s", opID)
	}
	u, err := url.Parse(sessURL)
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(f.http.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Scheme = base.Scheme
	u.Host = base.Host

	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := nodeClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes(), u.String()
}

type openAttemptResp struct {
	DEKBundle        snapshot.DEKBundle             `json:"dek_bundle"`
	ProjectScopeHMAC string                         `json:"project_scope_hmac"`
	ChunkPrefix      string                         `json:"chunk_prefix"`
	AttemptID        string                         `json:"attempt_id"`
	ManifestURL      *protocol.SnapshotPresignedURL `json:"manifest_url"`
	ManifestKey      string                         `json:"manifest_key"`
}

func openAttemptViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID string) (int, openAttemptResp, []byte, string) {
	t.Helper()
	st, raw, sessURL := sessionCallViaNode(t, f, nodeClient, opID, map[string]any{"action": "open"})
	var out openAttemptResp
	if st == 200 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode open response failed: %v %s", err, string(raw))
		}
	}
	return st, out, raw, sessURL
}

func buildValidManifestBytes(t *testing.T, f *fixture, opID string, logicalBytes int64, chunks []protocol.SnapshotChunkRef) ([]byte, *protocol.SnapshotOperationResult) {
	t.Helper()
	snapID, err := get[string](f.s.store.db, kindSnapshotOp, opID)
	if err != nil {
		t.Fatalf("lookup snapshot for op %s: %v", opID, err)
	}
	snap, found, err := getSnapshotByID(f.s.store.db, snapID)
	if err != nil || !found {
		t.Fatalf("load snapshot %s: found=%v err=%v", snapID, found, err)
	}
	var storedBytes int64
	descs := make([]snapshot.ChunkDescriptor, 0, len(chunks))
	digests := make([]string, 0, len(chunks))
	for _, c := range chunks {
		storedBytes += c.SizeBytes
		descs = append(descs, snapshot.ChunkDescriptor{
			PlainSHA256:      c.PlainSHA256,
			CipherSHA256:     c.CipherSHA256,
			ChunkKey:         c.ChunkKey,
			SizeBytes:        c.SizeBytes,
			OriginSnapshotID: snap.SnapshotID,
		})
		digests = append(digests, c.PlainSHA256)
	}
	if logicalBytes < 0 {
		logicalBytes = storedBytes
	}
	var entries []protocol.SnapshotEntry
	if len(chunks) > 0 {
		entries = []protocol.SnapshotEntry{{
			Path:         "data.bin",
			Type:         "file",
			Mode:         0644,
			Size:         logicalBytes,
			ModTimeNS:    1700000000000000000,
			ChunkDigests: digests,
		}}
	} else {
		logicalBytes = 0
	}
	manifest := protocol.SnapshotManifest{
		Version:          1,
		Format:           protocol.SnapshotFormatFileTreeCDC,
		SnapshotID:       snap.SnapshotID,
		OrgID:            snap.OrgID,
		Project:          snap.Project,
		Owner:            snap.Owner,
		SourceSandboxID:  snap.SourceSandboxID,
		ParentSnapshotID: snap.ParentSnapshotID,
		Arch:             snap.Arch,
		RootPath:         "/workspace",
		LogicalBytes:     logicalBytes,
		StoredBytes:      storedBytes,
		ChunkCount:       len(descs),
		Entries:          entries,
		CreatedAt:        f.s.now().UTC(),
	}
	treeSHA, err := manifest.CanonicalTreeSHA256()
	if err != nil {
		t.Fatalf("compute canonical tree sha: %v", err)
	}
	manifest.PlainTreeSHA256 = treeSHA
	env := snapshot.ManifestEnvelope{
		Version:  1,
		Manifest: manifest,
		Chunks:   descs,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal valid manifest: %v", err)
	}
	sum := sha256.Sum256(raw)
	mSHA := hex.EncodeToString(sum[:])
	res := &protocol.SnapshotOperationResult{
		SnapshotID:      snap.SnapshotID,
		ManifestSHA256:  mSHA,
		PlainTreeSHA256: treeSHA,
		LogicalBytes:    logicalBytes,
		StoredBytes:     storedBytes,
		ChunkCount:      len(chunks),
		Chunks:          chunks,
	}
	return raw, res
}

func stageManifestViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID string, openInfo openAttemptResp, logicalBytes int64, chunks []protocol.SnapshotChunkRef) *protocol.SnapshotOperationResult {
	t.Helper()
	manifestBytes, res := buildValidManifestBytes(t, f, opID, logicalBytes, chunks)
	full := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openInfo.ManifestKey))
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, manifestBytes, 0600); err != nil {
		t.Fatal(err)
	}
	regChunks := chunks
	if regChunks == nil {
		regChunks = []protocol.SnapshotChunkRef{}
	}
	st, raw, _ := sessionCallViaNode(t, f, nodeClient, opID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openInfo.AttemptID,
		"manifest_sha256": res.ManifestSHA256,
		"page":            0,
		"total_chunks":    len(regChunks),
		"chunks":          regChunks,
	})
	if st != 200 {
		t.Fatalf("stageManifestViaNode register_chunks failed: %d %s", st, string(raw))
	}
	return res
}

func commitAttemptViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID string, openInfo openAttemptResp, snapRes *protocol.SnapshotOperationResult) (int, []byte) {
	t.Helper()
	st, raw, _ := sessionCallViaNode(t, f, nodeClient, opID, map[string]any{
		"action":     "commit",
		"attempt_id": openInfo.AttemptID,
		"snapshot":   snapRes,
	})
	return st, raw
}

func mustCommitAttemptViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID string, openInfo openAttemptResp, snapRes *protocol.SnapshotOperationResult) {
	t.Helper()
	st, raw := commitAttemptViaNode(t, f, nodeClient, opID, openInfo, snapRes)
	if st != 200 {
		t.Fatalf("mustCommitAttemptViaNode failed: %d %s", st, string(raw))
	}
}

func failActiveAttemptViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID, reason string) {
	t.Helper()
	att, err := get[snapshotOpAttempt](f.s.store.db, kindSnapshotOpAttempt, opID)
	if err != nil {
		t.Fatalf("failActiveAttemptViaNode load attempt %s: %v", opID, err)
	}
	st, raw, _ := sessionCallViaNode(t, f, nodeClient, opID, map[string]any{
		"action":     "fail",
		"attempt_id": att.AttemptID,
		"reason":     reason,
	})
	if st != 200 {
		t.Fatalf("failActiveAttemptViaNode failed: %d %s", st, string(raw))
	}
}

func presignChunkViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID, chunkKey string, sizeBytes int64) (int, []byte) {
	t.Helper()
	att, err := get[snapshotOpAttempt](f.s.store.db, kindSnapshotOpAttempt, opID)
	attID := ""
	if err == nil {
		if att.AttemptCount == 0 {
			stO, openInfo, _, _ := openAttemptViaNode(t, f, nodeClient, opID)
			if stO == 200 {
				attID = openInfo.AttemptID
			}
		} else {
			attID = att.AttemptID
		}
	}
	st, raw, _ := sessionCallViaNode(t, f, nodeClient, opID, map[string]any{
		"action":     "presign",
		"attempt_id": attID,
		"presign": []map[string]any{
			{"chunk_key": chunkKey, "size_bytes": sizeBytes},
		},
	})
	return st, raw
}

type hookObjectStore struct {
	inner    snapshot.ObjectStore
	onDelete func(ctx context.Context, key string) error
	onRead   func(ctx context.Context, key string, maxBytes int64) ([]byte, error)
}

func (h *hookObjectStore) Prefix() string { return h.inner.Prefix() }
func (h *hookObjectStore) PresignPut(baseURL, objectKey string, now time.Time, ttl time.Duration, maxBytes int64) (protocol.SnapshotPresignedURL, error) {
	return h.inner.PresignPut(baseURL, objectKey, now, ttl, maxBytes)
}
func (h *hookObjectStore) PresignGet(baseURL, objectKey string, now time.Time, ttl time.Duration) (protocol.SnapshotPresignedURL, error) {
	return h.inner.PresignGet(baseURL, objectKey, now, ttl)
}
func (h *hookObjectStore) DeleteObject(ctx context.Context, key string) error {
	if h.onDelete != nil {
		return h.onDelete(ctx, key)
	}
	return h.inner.DeleteObject(ctx, key)
}
func (h *hookObjectStore) ReadObject(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	if h.onRead != nil {
		return h.onRead(ctx, key, maxBytes)
	}
	return h.inner.ReadObject(ctx, key, maxBytes)
}

func TestSnapshotMySQLDialectTranslation(t *testing.T) {
	// P2-7: Verify 100% of every SQL constant defined in snapshot_sql.go translates cleanly for MySQL.
	cases := []struct {
		name      string
		query     string
		args      []any
		wantSub   []string
		forbidSub []string
		wantArgs  []any
	}{
		{
			name:      "insert_snapshot",
			query:     sqlInsertSnapshot,
			args:      []any{"s1", "o1", "p1", "alice", "sbx1", "", "n1", "filetree-cdc-v1", "creating", "", "amd64", "", "w", "", int64(0), int64(0), 0, int64(1), int64(1), int64(0)},
			wantSub:   []string{"INSERT INTO snapshots(", "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"},
			forbidSub: []string{"$1", "$20"},
			wantArgs:  []any{"s1", "o1", "p1", "alice", "sbx1", "", "n1", "filetree-cdc-v1", "creating", "", "amd64", "", "w", "", int64(0), int64(0), 0, int64(1), int64(1), int64(0)},
		},
		{
			name:      "select_snapshot_by_id",
			query:     sqlSelectSnapshotByID,
			args:      []any{"s1"},
			wantSub:   []string{"FROM snapshots WHERE snapshot_id=?"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"s1"},
		},
		{
			name:      "list_live_by_project",
			query:     sqlListLiveSnapshotsByProject,
			args:      []any{"p1"},
			wantSub:   []string{"WHERE project_id=? AND deleted_at=0 ORDER BY created_at DESC, snapshot_id DESC"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"p1"},
		},
		{
			name:      "list_live_by_sandbox",
			query:     sqlListLiveSnapshotsBySandbox,
			args:      []any{"p1", "sbx1"},
			wantSub:   []string{"WHERE project_id=? AND source_sandbox_id=? AND deleted_at=0"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"p1", "sbx1"},
		},
		{
			name:      "list_ready_for_metering",
			query:     sqlListReadySnapshotsForMetering,
			args:      []any{""},
			wantSub:   []string{"WHERE state='ready' AND deleted_at=0 AND stored_bytes>0 AND snapshot_id>? ORDER BY snapshot_id ASC LIMIT 100"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{""},
		},
		{
			name:      "mark_ready",
			query:     sqlMarkSnapshotReady,
			args:      []any{"ready", "", "m", "sig", int64(10), int64(5), 1, int64(99), "s1"},
			wantSub:   []string{"UPDATE snapshots SET state=?,reason=?,manifest_sha256=?,signature=?,logical_bytes=?,stored_bytes=?,chunk_count=?,updated_at=? WHERE snapshot_id=? AND state='creating' AND deleted_at=0"},
			forbidSub: []string{"$1", "$9"},
			wantArgs:  []any{"ready", "", "m", "sig", int64(10), int64(5), 1, int64(99), "s1"},
		},
		{
			name:      "mark_failed",
			query:     sqlMarkSnapshotFailed,
			args:      []any{"err", int64(99), "s1"},
			wantSub:   []string{"UPDATE snapshots SET state='failed',reason=?,updated_at=? WHERE snapshot_id=? AND state='creating' AND deleted_at=0"},
			forbidSub: []string{"$1", "$3"},
			wantArgs:  []any{"err", int64(99), "s1"},
		},
		{
			name:      "fail_creating_by_project",
			query:     sqlFailCreatingSnapshotsByProject,
			args:      []any{"disabled", int64(99), "p1"},
			wantSub:   []string{"UPDATE snapshots SET state='failed',reason=?,updated_at=? WHERE project_id=? AND state='creating' AND deleted_at=0"},
			forbidSub: []string{"$1", "$3"},
			wantArgs:  []any{"disabled", int64(99), "p1"},
		},
		{
			name:      "mark_deleting",
			query:     sqlMarkSnapshotDeleting,
			args:      []any{int64(500), "s1"},
			wantSub:   []string{"UPDATE snapshots SET state='deleting',deleted_at=?,updated_at=? WHERE snapshot_id=? AND deleted_at=0"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{int64(500), int64(500), "s1"},
		},
		{
			name:      "select_deleted_for_gc_after",
			query:     sqlSelectDeletedSnapshotsForGCAfter,
			args:      []any{int64(500), ""},
			wantSub:   []string{"WHERE state='deleting' AND reason!='gc_complete' AND deleted_at>0 AND deleted_at<=? AND snapshot_id>? ORDER BY snapshot_id ASC LIMIT 100"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{int64(500), ""},
		},
		{
			name:      "mark_gc_complete",
			query:     sqlMarkSnapshotGCComplete,
			args:      []any{int64(500), "s1"},
			wantSub:   []string{"UPDATE snapshots SET reason='gc_complete',updated_at=? WHERE snapshot_id=? AND state='deleting'"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{int64(500), "s1"},
		},
		{
			name:      "upsert_chunk",
			query:     sqlUpsertSnapshotChunk,
			args:      []any{"ck", "p1", "csha", int64(100), int64(1), int64(500), int64(0)},
			wantSub:   []string{"ON DUPLICATE KEY UPDATE ref_count=snapshot_chunks.ref_count+VALUES(ref_count),unreferenced_at=0"},
			forbidSub: []string{"$1", "ON CONFLICT", "excluded."},
			wantArgs:  []any{"ck", "p1", "csha", int64(100), int64(1), int64(500), int64(0)},
		},
		{
			name:      "insert_orphan_chunk",
			query:     sqlInsertOrphanSnapshotChunk,
			args:      []any{"ck", "p1", "csha", int64(100), int64(500), int64(500)},
			wantSub:   []string{"ON DUPLICATE KEY UPDATE chunk_key=chunk_key"},
			forbidSub: []string{"$1", "ON CONFLICT", "DO NOTHING"},
			wantArgs:  []any{"ck", "p1", "csha", int64(100), int64(500), int64(500)},
		},
		{
			name:      "select_chunk_state",
			query:     sqlSelectSnapshotChunkState,
			args:      []any{"ck"},
			wantSub:   []string{"SELECT project_id,ref_count,unreferenced_at FROM snapshot_chunks WHERE chunk_key=?"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"ck"},
		},
		{
			name:      "insert_chunk_ref",
			query:     sqlInsertSnapshotChunkRef,
			args:      []any{"s1", "ck"},
			wantSub:   []string{"ON DUPLICATE KEY UPDATE snapshot_id=snapshot_id"},
			forbidSub: []string{"$1", "ON CONFLICT", "DO NOTHING"},
			wantArgs:  []any{"s1", "ck"},
		},
		{
			name:      "list_chunk_keys",
			query:     sqlListSnapshotChunkKeys,
			args:      []any{"s1"},
			wantSub:   []string{"SELECT chunk_key FROM snapshot_chunk_refs WHERE snapshot_id=? ORDER BY chunk_key ASC"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"s1"},
		},
		{
			name:      "list_chunk_keys_page",
			query:     sqlListSnapshotChunkKeysPage,
			args:      []any{"s1", 256, 0},
			wantSub:   []string{"SELECT chunk_key FROM snapshot_chunk_refs WHERE snapshot_id=? ORDER BY chunk_key ASC LIMIT ? OFFSET ?"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"s1", 256, 0},
		},
		{
			name:      "count_chunk_refs",
			query:     sqlCountSnapshotChunkRefs,
			args:      []any{"s1"},
			wantSub:   []string{"SELECT COUNT(*) FROM snapshot_chunk_refs WHERE snapshot_id=?"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"s1"},
		},
		{
			name:      "delete_chunk_refs",
			query:     sqlDeleteSnapshotChunkRefs,
			args:      []any{"s1"},
			wantSub:   []string{"DELETE FROM snapshot_chunk_refs WHERE snapshot_id=?"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"s1"},
		},
		{
			name:      "decrement_chunk",
			query:     sqlDecrementSnapshotChunkRef,
			args:      []any{"ck"},
			wantSub:   []string{"UPDATE snapshot_chunks SET ref_count=ref_count-1 WHERE chunk_key=? AND ref_count>0"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"ck"},
		},
		{
			name:      "mark_unreferenced",
			query:     sqlMarkSnapshotChunkUnreferenced,
			args:      []any{int64(500), "ck"},
			wantSub:   []string{"UPDATE snapshot_chunks SET unreferenced_at=? WHERE chunk_key=? AND ref_count=0 AND unreferenced_at=0"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{int64(500), "ck"},
		},
		{
			name:      "select_expired_orphans_after",
			query:     sqlSelectExpiredOrphanChunksAfter,
			args:      []any{int64(500), ""},
			wantSub:   []string{"WHERE ref_count=0 AND unreferenced_at>0 AND unreferenced_at<=? AND chunk_key>? ORDER BY chunk_key ASC LIMIT 100"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{int64(500), ""},
		},
		{
			name:      "delete_claimed_orphan",
			query:     sqlDeleteClaimedOrphanChunk,
			args:      []any{"ck"},
			wantSub:   []string{"DELETE FROM snapshot_chunks WHERE chunk_key=? AND ref_count=0"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"ck"},
		},
		{
			name:      "select_quota_limits",
			query:     sqlSelectSnapshotQuotaLimits,
			args:      []any{"u1", "p1", "o1"},
			wantSub:   []string{"(scope_kind='user' AND scope_id=?) OR (scope_kind='project' AND scope_id=?) OR (scope_kind='org' AND scope_id=?)"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"u1", "p1", "o1"},
		},
		{
			name:      "upsert_quota_limit",
			query:     sqlUpsertSnapshotQuotaLimit,
			args:      []any{"project", "p1", 10, 1024, int64(500)},
			wantSub:   []string{"ON DUPLICATE KEY UPDATE max_snapshots=VALUES(max_snapshots),max_snapshot_mib=VALUES(max_snapshot_mib),updated_at=VALUES(updated_at)"},
			forbidSub: []string{"$1", "ON CONFLICT", "excluded."},
			wantArgs:  []any{"project", "p1", 10, 1024, int64(500)},
		},
		{
			name:      "sum_quota_user",
			query:     sqlSumSnapshotQuotaUser,
			args:      []any{"p1", "alice"},
			wantSub:   []string{"WHERE project_id=? AND owner_subject=? AND deleted_at=0"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"p1", "alice"},
		},
		{
			name:      "sum_quota_project",
			query:     sqlSumSnapshotQuotaProject,
			args:      []any{"p1"},
			wantSub:   []string{"WHERE project_id=? AND deleted_at=0"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"p1"},
		},
		{
			name:      "sum_quota_org",
			query:     sqlSumSnapshotQuotaOrg,
			args:      []any{"o1"},
			wantSub:   []string{"WHERE org_id=? AND deleted_at=0"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"o1"},
		},
		{
			name:      "sum_ready_bytes_user",
			query:     sqlSumReadySnapshotBytesUser,
			args:      []any{"p1", "alice"},
			wantSub:   []string{"WHERE project_id=? AND owner_subject=? AND deleted_at=0 AND state='ready'"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"p1", "alice"},
		},
		{
			name:      "sum_ready_bytes_project",
			query:     sqlSumReadySnapshotBytesProject,
			args:      []any{"p1"},
			wantSub:   []string{"WHERE project_id=? AND deleted_at=0 AND state='ready'"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"p1"},
		},
		{
			name:      "sum_ready_bytes_org",
			query:     sqlSumReadySnapshotBytesOrg,
			args:      []any{"o1"},
			wantSub:   []string{"WHERE org_id=? AND deleted_at=0 AND state='ready'"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"o1"},
		},
		{
			name:      "delete_object_by_key",
			query:     sqlDeleteObjectByKey,
			args:      []any{"k", "id"},
			wantSub:   []string{"DELETE FROM objects WHERE kind=? AND id=?"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"k", "id"},
		},
		{
			name:      "list_objects_by_prefix",
			query:     sqlListObjectsByPrefix,
			args:      []any{"k", likePrefixPattern("op1/")},
			wantSub:   []string{"SELECT id,data FROM objects WHERE kind=? AND id LIKE ? ESCAPE '!' ORDER BY id ASC"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"k", "op1/%"},
		},
		{
			name:      "delete_objects_by_prefix",
			query:     sqlDeleteObjectsByPrefix,
			args:      []any{"k", likePrefixPattern("op1/")},
			wantSub:   []string{"DELETE FROM objects WHERE kind=? AND id LIKE ? ESCAPE '!'"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"k", "op1/%"},
		},
		{
			name:      "has_object_by_prefix",
			query:     sqlHasObjectByPrefix,
			args:      []any{"k", likePrefixPattern("op1/")},
			wantSub:   []string{"SELECT 1 FROM objects WHERE kind=? AND id LIKE ? ESCAPE '!' LIMIT 1"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"k", "op1/%"},
		},
		{
			name:      "list_objects_page_after",
			query:     sqlListObjectsPageAfter,
			args:      []any{"k", "", 100},
			wantSub:   []string{"SELECT id,data FROM objects WHERE kind=? AND id>? ORDER BY id ASC LIMIT ?"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"k", "", 100},
		},
		{
			name:      "batch_select_object_ids_in_3",
			query:     batchSelectObjectIDsInSQL(3),
			args:      []any{"k", "a", "b", "c"},
			wantSub:   []string{"SELECT id FROM objects WHERE kind=? AND id IN (?,?,?)"},
			forbidSub: []string{"$1", "$4"},
			wantArgs:  []any{"k", "a", "b", "c"},
		},
		{
			name:      "batch_select_chunk_states_in_3",
			query:     batchSelectSnapshotChunkStatesSQL(3),
			args:      []any{"k1", "k2", "k3"},
			wantSub:   []string{"SELECT chunk_key,project_id,ref_count,unreferenced_at FROM snapshot_chunks WHERE chunk_key IN (?,?,?)"},
			forbidSub: []string{"$1", "$3"},
			wantArgs:  []any{"k1", "k2", "k3"},
		},
		{
			name:      "batch_insert_chunk_refs_3",
			query:     batchInsertSnapshotChunkRefsSQL(3),
			args:      []any{"s1", "k1", "s1", "k2", "s1", "k3"},
			wantSub:   []string{"VALUES(?,?),(?,?),(?,?) ON DUPLICATE KEY UPDATE snapshot_id=snapshot_id"},
			forbidSub: []string{"$1", "$6", "ON CONFLICT", "DO NOTHING"},
			wantArgs:  []any{"s1", "k1", "s1", "k2", "s1", "k3"},
		},
		{
			name:      "batch_upsert_chunks_2",
			query:     batchUpsertSnapshotChunksSQL(2),
			args:      []any{"k1", "p1", "c1", int64(10), int64(1), int64(5), int64(0), "k2", "p1", "c2", int64(20), int64(1), int64(5), int64(0)},
			wantSub:   []string{"VALUES(?,?,?,?,?,?,?),(?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE ref_count=snapshot_chunks.ref_count+VALUES(ref_count),unreferenced_at=0"},
			forbidSub: []string{"$1", "$14", "ON CONFLICT", "excluded."},
			wantArgs:  []any{"k1", "p1", "c1", int64(10), int64(1), int64(5), int64(0), "k2", "p1", "c2", int64(20), int64(1), int64(5), int64(0)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, gotArgs := mysqlStatement(tc.query, tc.args)
			if got == tc.query && strings.Contains(tc.query, "$1") {
				t.Fatalf("statement left untranslated: %s", got)
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(got, sub) {
					t.Fatalf("translated %q missing %q", got, sub)
				}
			}
			for _, sub := range tc.forbidSub {
				if strings.Contains(got, sub) {
					t.Fatalf("translated %q still contains %q", got, sub)
				}
			}
			if !reflect.DeepEqual(gotArgs, tc.wantArgs) {
				t.Fatalf("args=%#v want %#v", gotArgs, tc.wantArgs)
			}
		})
	}
	if !strings.Contains(sqlUpsertSnapshotChunk, "SET ref_count=snapshot_chunks.ref_count+excluded.ref_count") {
		t.Fatalf("PG upsert lacks table-qualified column: %s", sqlUpsertSnapshotChunk)
	}

	// P2-4: Verify collation-independent LIKE ESCAPE '!' prefix isolation on
	// adjacent IDs (op1 vs op10 vs op1/) and LIKE metacharacters (_, %, !).
	f, _ := newSnapshotFixture(t, "operator", 0, 0)
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if err := f.s.tx(func(tx *storeTx) error {
		for _, id := range []string{
			"op1/attA/k1", "op1/attB/k2",
			"op10/attA/k3",
			"op_1/attA/k4", "opX1/attA/k5",
			"op%1/attA/k6", "opZZ1/attA/k7",
			"op!1/attA/k8",
		} {
			if err := put(tx, kindSnapshotCandidate, id, candidateObject{ID: id, OperationID: strings.SplitN(id, "/", 2)[0]}); err != nil {
				return err
			}
		}
		got1, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, "op1/")
		if err != nil {
			return err
		}
		if len(got1) != 2 || got1[0].ID != "op1/attA/k1" || got1[1].ID != "op1/attB/k2" {
			return fmt.Errorf("op1/ prefix leaked adjacent op10: %+v", got1)
		}
		gotUnder, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, "op_1/")
		if err != nil {
			return err
		}
		if len(gotUnder) != 1 || gotUnder[0].ID != "op_1/attA/k4" {
			return fmt.Errorf("op_1/ matched wildcard opX1: %+v", gotUnder)
		}
		gotPct, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, "op%1/")
		if err != nil {
			return err
		}
		if len(gotPct) != 1 || gotPct[0].ID != "op%1/attA/k6" {
			return fmt.Errorf("op%%1/ matched wildcard opZZ1: %+v", gotPct)
		}
		gotBang, err := listObjectsByPrefix[candidateObject](tx, kindSnapshotCandidate, "op!1/")
		if err != nil {
			return err
		}
		if len(gotBang) != 1 || gotBang[0].ID != "op!1/attA/k8" {
			return fmt.Errorf("op!1/ escape mismatch: %+v", gotBang)
		}
		if _, err := tx.Exec(sqlDeleteObjectsByPrefix, kindSnapshotCandidate, likePrefixPattern("op1/attA/")); err != nil {
			return err
		}
		hasA, err := hasObjectByPrefix(tx, kindSnapshotCandidate, "op1/attA/")
		if err != nil || hasA {
			return fmt.Errorf("expected op1/attA/ deleted, hasA=%v err=%v", hasA, err)
		}
		hasB, err := hasObjectByPrefix(tx, kindSnapshotCandidate, "op1/attB/")
		if err != nil || !hasB {
			return fmt.Errorf("expected op1/attB/ preserved, hasB=%v err=%v", hasB, err)
		}
		has10, err := hasObjectByPrefix(tx, kindSnapshotCandidate, "op10/")
		if err != nil || !has10 {
			return fmt.Errorf("expected op10/ preserved, has10=%v err=%v", has10, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotStartupFailClosed(t *testing.T) {
	base := newFixture(t, "operator")
	dir := t.TempDir()
	validKEK := writeTestKEK(t, dir, 0600)
	worldKEK := filepath.Join(dir, "world.kek")
	_ = os.WriteFile(worldKEK, []byte(strings.Repeat("a", 64)), 0644)

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"missing_kek", func(c *Config) { c.SnapshotStoreLocalDir = filepath.Join(t.TempDir(), "s") }},
		{"world_readable_kek", func(c *Config) {
			c.SnapshotStoreLocalDir = filepath.Join(t.TempDir(), "s")
			c.SnapshotKEKPath = worldKEK
		}},
		{"missing_store", func(c *Config) { c.SnapshotKEKPath = validKEK }},
		{"both_local_and_bucket", func(c *Config) {
			c.SnapshotStoreLocalDir = filepath.Join(t.TempDir(), "s")
			c.SnapshotStoreBucket = "b"
			c.SnapshotKEKPath = validKEK
		}},
		{"s3_missing_creds", func(c *Config) {
			c.SnapshotStoreURL = "https://s3.example.test"
			c.SnapshotStoreBucket = "bucket"
			c.SnapshotKEKPath = validKEK
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HBX_SNAPSHOT_S3_ACCESS_KEY_ID", "")
			t.Setenv("AWS_ACCESS_KEY_ID", "")
			t.Setenv("HBX_SNAPSHOT_S3_SECRET_ACCESS_KEY", "")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "")
			cfg := base.cfg
			cfg.StateDir = t.TempDir()
			tc.mutate(&cfg)
			s, err := New(cfg)
			if err == nil {
				_ = s.Close()
				t.Fatalf("expected startup failure for %s", tc.name)
			}
		})
	}
}

func TestSnapshotPermissionsActiveRestore409AndGC(t *testing.T) {
	f, mgr := newSnapshotFixture(t, "viewer", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.gcGracePeriod = 10 * time.Minute

	n, nodeClient := f.readyNode()
	createOp := f.create(n, "dev", f.alice, "create-dev-key")
	status, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: createOp.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: createOp.SandboxID, State: "running", Ready: true, BootID: "boot-1"},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

	// Viewer cannot create snapshot (403).
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+createOp.SandboxID+"/snapshots", "viewer-snap-1", protocol.SnapshotCreateRequest{Name: "nope"})
	if status != 403 {
		t.Fatalf("viewer create snapshot status %d want 403", status)
	}

	// Owner creates S1.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+createOp.SandboxID+"/snapshots", "alice-snap-1", protocol.SnapshotCreateRequest{Name: "snap-one"})
	resp1 := decode[snapshotCreateResponse](t, status, raw, 202)
	if resp1.SnapshotID == "" || resp1.Operation.Action != "snapshot-create" {
		t.Fatalf("unexpected create response: %+v", resp1)
	}
	// Idempotent replay returns same response.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+createOp.SandboxID+"/snapshots", "alice-snap-1", protocol.SnapshotCreateRequest{Name: "snap-one"})
	resp1Replay := decode[snapshotCreateResponse](t, status, raw, 202)
	if resp1Replay.SnapshotID != resp1.SnapshotID || resp1Replay.Operation.ID != resp1.Operation.ID {
		t.Fatalf("idempotent replay diverged: %+v vs %+v", resp1Replay, resp1)
	}

	prefix, err := mgr.chunkKeyPrefix("poc")
	if err != nil {
		t.Fatal(err)
	}
	c1Digest := strings.Repeat("1", 64)
	cOnly1Digest := strings.Repeat("2", 64)
	c2Digest := strings.Repeat("3", 64)
	c1Key := prefix + c1Digest
	cOnly1Key := prefix + cOnly1Digest
	c2Key := prefix + c2Digest

	writeLocalObj := func(key string, data []byte) {
		t.Helper()
		full := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(key))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeLocalObj(c1Key, make([]byte, 1<<20))
	writeLocalObj(cOnly1Key, make([]byte, 1<<20))
	writeLocalObj(c2Key, make([]byte, 1<<20))
	stOpen1, open1, rawOpen1, _ := openAttemptViaNode(t, f, nodeClient, resp1.Operation.ID)
	if stOpen1 != 200 {
		t.Fatalf("open S1 failed: %d %s", stOpen1, string(rawOpen1))
	}
	m1Key := open1.ManifestKey
	for _, ck := range []string{c1Key, cOnly1Key} {
		if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp1.Operation.ID, ck, 1<<20); psSt != 200 {
			t.Fatalf("presign S1 chunk %s failed: %d %s", ck, psSt, string(psBody))
		}
	}
	s1Chunks := []protocol.SnapshotChunkRef{
		{ChunkKey: c1Key, CipherSHA256: c1Digest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 1 << 20},
		{ChunkKey: cOnly1Key, CipherSHA256: cOnly1Digest, PlainSHA256: strings.Repeat("e", 64), SizeBytes: 1 << 20},
	}
	s1Res := stageManifestViaNode(t, f, nodeClient, resp1.Operation.ID, open1, -1, s1Chunks)

	// Node commits S1 via attempt-attributed commit.
	mustCommitAttemptViaNode(t, f, nodeClient, resp1.Operation.ID, open1, s1Res)

	// Create incremental S2 referencing S1 (shares C1, adds fresh C2 via presign).
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+createOp.SandboxID+"/snapshots", "alice-snap-2", protocol.SnapshotCreateRequest{
		Name:             "snap-two",
		ParentSnapshotID: resp1.SnapshotID,
	})
	resp2 := decode[snapshotCreateResponse](t, status, raw, 202)
	// P0-1: While incremental S2 is creating, DELETE S1 MUST be rejected with 409!
	status, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+resp1.SnapshotID, "", nil)
	if status != http.StatusConflict || !strings.Contains(string(raw), "snapshot_in_use") {
		t.Fatalf("expected 409 snapshot_in_use while incremental child creating, got %d %s", status, string(raw))
	}
	stOpen2, open2, rawOpen2, _ := openAttemptViaNode(t, f, nodeClient, resp2.Operation.ID)
	if stOpen2 != 200 {
		t.Fatalf("open S2 failed: %d %s", stOpen2, string(rawOpen2))
	}
	if psStatus, psBody := presignChunkViaNode(t, f, nodeClient, resp2.Operation.ID, c2Key, 1<<20); psStatus != 200 {
		t.Fatalf("presign C2 failed: %d %s", psStatus, string(psBody))
	}
	m2Key := open2.ManifestKey
	s2Chunks := []protocol.SnapshotChunkRef{
		{ChunkKey: c1Key, CipherSHA256: c1Digest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 1 << 20},
		{ChunkKey: c2Key, CipherSHA256: c2Digest, PlainSHA256: strings.Repeat("9", 64), SizeBytes: 1 << 20},
	}
	s2Res := stageManifestViaNode(t, f, nodeClient, resp2.Operation.ID, open2, -1, s2Chunks)
	mustCommitAttemptViaNode(t, f, nodeClient, resp2.Operation.ID, open2, s2Res)

	// Start a restore from S1 -> DELETE S1 must return 409 Conflict!
	cloneSpec := spec(n.ID, "clone-one")
	cloneSpec.FromSnapshotID = resp1.SnapshotID
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "clone-restore-1", cloneSpec)
	cloneOp := decode[protocol.Operation](t, status, raw, 202)

	status, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+resp1.SnapshotID, "", nil)
	if status != http.StatusConflict || !strings.Contains(string(raw), "snapshot_in_use") {
		t.Fatalf("expected 409 snapshot_in_use while restore active, got %d %s", status, string(raw))
	}

	// Complete restore so pin is released.
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: cloneOp.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: cloneOp.SandboxID, State: "running", Ready: true, BootID: "boot-2"},
			Snapshot:    &protocol.SnapshotOperationResult{SnapshotID: resp1.SnapshotID},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

	// Advance clock by 60 seconds and delete S1 -> verify pure int64 metering recorded!
	advanceNow(60 * time.Second)
	status, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+resp1.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, status, raw, 200)

	var storageUnits int64
	if err := f.s.store.db.QueryRow("SELECT balance_units FROM metering_balances WHERE scope_kind='project' AND scope_id='poc' AND metric_kind='storage_mib_seconds'").Scan(&storageUnits); err != nil {
		t.Fatalf("expected storage_mib_seconds balance: %v", err)
	}
	if storageUnits != 2*60 {
		t.Fatalf("storage_mib_seconds=%d want %d", storageUnits, 2*60)
	}

	// Run GC before grace period expires -> C_only1 must NOT be deleted yet.
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(cOnly1Key))); err != nil {
		t.Fatalf("chunk deleted before grace period: %v", err)
	}

	// Advance past grace period and run GC -> C_only1 deleted, shared C1 preserved!
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(cOnly1Key))); !os.IsNotExist(err) {
		t.Fatalf("orphan chunk not deleted after grace period: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(c1Key))); err != nil {
		t.Fatalf("shared chunk C1 was wrongly deleted: %v", err)
	}

	// Delete S2, advance past grace period, run GC -> C1 and C2 both deleted!
	status, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+resp2.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, status, raw, 200)
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{c1Key, c2Key, m1Key, m2Key} {
		if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(key))); !os.IsNotExist(err) {
			t.Fatalf("object %s still exists after GC", key)
		}
	}
}

func TestSnapshotIncrementalParentPinAndGCClaimRace(t *testing.T) {
	// P0-1: Pausable object store + fake clock proving:
	// (a) Active incremental export pins parent (DELETE returns 409).
	// (b) Late report arriving while GC holds persistent claim (paused before physical delete)
	//     is rejected (chunk_gc_claimed) instead of marking child ready over a doomed chunk.
	// (c) Late report arriving after physical delete is rejected (parent_chunk_unavailable).
	// (d) Restart with persisted GC claim finishes deletion cleanly and physical object is gone.
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.gcGracePeriod = 5 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "race-box", f.alice, "race-box-1")
	status, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-r1"},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

	prefix, _ := mgr.chunkKeyPrefix("poc")
	cDigest := strings.Repeat("5", 64)
	cKey := prefix + cDigest
	fullCPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(cKey))
	_ = os.MkdirAll(filepath.Dir(fullCPath), 0700)
	_ = os.WriteFile(fullCPath, []byte("chunk-payload-k"), 0600)

	// Create and finish parent snapshot P1 using chunk K.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "p1-idem-key-1", protocol.SnapshotCreateRequest{Name: "p1"})
	p1 := decode[snapshotCreateResponse](t, status, raw, 202)
	if stO, openP1, rawO, _ := openAttemptViaNode(t, f, nodeClient, p1.Operation.ID); stO != 200 {
		t.Fatalf("open P1 failed: %d %s", stO, string(rawO))
	} else {
		p1Chunks := []protocol.SnapshotChunkRef{{ChunkKey: cKey, CipherSHA256: cDigest, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 15}}
		if psSt, psBody := presignChunkViaNode(t, f, nodeClient, p1.Operation.ID, cKey, 15); psSt != 200 {
			t.Fatalf("presign P1 chunk failed: %d %s", psSt, string(psBody))
		}
		p1Res := stageManifestViaNode(t, f, nodeClient, p1.Operation.ID, openP1, -1, p1Chunks)
		mustCommitAttemptViaNode(t, f, nodeClient, p1.Operation.ID, openP1, p1Res)
	}

	// Start incremental child C1 referencing P1 and open its export attempt.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "c1-idem-key-1", protocol.SnapshotCreateRequest{
		Name:             "c1",
		ParentSnapshotID: p1.SnapshotID,
	})
	c1 := decode[snapshotCreateResponse](t, status, raw, 202)
	stOC1, openC1, rawOC1, _ := openAttemptViaNode(t, f, nodeClient, c1.Operation.ID)
	if stOC1 != 200 {
		t.Fatalf("open C1 failed: %d %s", stOC1, string(rawOC1))
	}
	c1Chunks := []protocol.SnapshotChunkRef{
		{ChunkKey: cKey, CipherSHA256: cDigest, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 15},
		{ChunkKey: prefix + strings.Repeat("7", 64), CipherSHA256: strings.Repeat("7", 64), PlainSHA256: strings.Repeat("8", 64), SizeBytes: 15},
	}
	c1Res := stageManifestViaNode(t, f, nodeClient, c1.Operation.ID, openC1, -1, c1Chunks)

	// Verify DELETE P1 returns 409 while C1 is creating.
	status, _ = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+p1.SnapshotID, "", nil)
	if status != http.StatusConflict {
		t.Fatalf("expected 409 while incremental export pinned, got %d", status)
	}

	// Now simulate the worst-case race: an orphan chunk K2 is claimed by GC (paused before physical delete)
	// AND a late child report tries to reference K2!
	k2Digest := strings.Repeat("7", 64)
	k2Key := prefix + k2Digest
	fullK2Path := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(k2Key))
	_ = os.WriteFile(fullK2Path, []byte("doomed-chunk-k2"), 0600)
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		ts := now.Add(-10 * time.Minute).UnixMilli()
		_, err := tx.Exec(sqlInsertOrphanSnapshotChunk, k2Key, "poc", k2Digest, int64(15), ts, ts)
		return err
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	deleteEntered := make(chan struct{})
	releaseDelete := make(chan struct{})
	origStore := mgr.store
	mgr.store = &hookObjectStore{
		inner: origStore,
		onDelete: func(ctx context.Context, key string) error {
			if key == k2Key {
				close(deleteEntered)
				<-releaseDelete
			}
			return origStore.DeleteObject(ctx, key)
		},
	}

	gcDone := make(chan error, 1)
	go func() { gcDone <- mgr.runGCOnce(context.Background()) }()
	<-deleteEntered

	// Case (b): While GC is paused holding persistent claim on k2Key, late child commit arrives!
	mustCommitAttemptViaNode(t, f, nodeClient, c1.Operation.ID, openC1, c1Res)

	// Child C1 MUST be failed (chunk_gc_claimed) and its operation MUST be failed!
	status, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+c1.SnapshotID, "", nil)
	c1After := decode[protocol.Snapshot](t, status, raw, 200)
	if c1After.State != protocol.SnapshotStateFailed || c1After.Reason != "chunk_gc_claimed" {
		t.Fatalf("expected C1 failed with chunk_gc_claimed, got state=%s reason=%q", c1After.State, c1After.Reason)
	}
	status, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+c1.Operation.ID, "", nil)
	c1Op := decode[protocol.Operation](t, status, raw, 200)
	if c1Op.State != "failed" || c1Op.Error != "chunk_gc_claimed" {
		t.Fatalf("expected C1 op failed with chunk_gc_claimed, got state=%s err=%q", c1Op.State, c1Op.Error)
	}

	// Let GC finish physical deletion of k2Key.
	close(releaseDelete)
	if err := <-gcDone; err != nil {
		t.Fatal(err)
	}
	mgr.store = origStore
	if _, err := os.ReadFile(fullK2Path); !os.IsNotExist(err) {
		t.Fatalf("expected k2Key physically deleted, err=%v", err)
	}

	// Case (c): Start another incremental child C2, open its attempt, and try to report already-deleted k2Key AFTER physical delete.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "c2-idem-key-2", protocol.SnapshotCreateRequest{
		Name:             "c2",
		ParentSnapshotID: p1.SnapshotID,
	})
	c2 := decode[snapshotCreateResponse](t, status, raw, 202)
	stOC2, openC2, rawOC2, _ := openAttemptViaNode(t, f, nodeClient, c2.Operation.ID)
	if stOC2 != 200 {
		t.Fatalf("open C2 failed: %d %s", stOC2, string(rawOC2))
	}
	c2Chunks := []protocol.SnapshotChunkRef{
		{ChunkKey: k2Key, CipherSHA256: k2Digest, PlainSHA256: strings.Repeat("8", 64), SizeBytes: 15},
	}
	c2Res := stageManifestViaNode(t, f, nodeClient, c2.Operation.ID, openC2, -1, c2Chunks)
	mustCommitAttemptViaNode(t, f, nodeClient, c2.Operation.ID, openC2, c2Res)
	status, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+c2.SnapshotID, "", nil)
	c2After := decode[protocol.Snapshot](t, status, raw, 200)
	if c2After.State != protocol.SnapshotStateFailed || c2After.Reason != "chunk_unavailable" {
		t.Fatalf("expected C2 failed with chunk_unavailable, got state=%s reason=%q", c2After.State, c2After.Reason)
	}

	// Case (d): Simulate crash leaving a persisted gcClaim on disk for k3Key -> next runGCOnce resumes and deletes it!
	k3Digest := strings.Repeat("9", 64)
	k3Key := prefix + k3Digest
	fullK3Path := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(k3Key))
	_ = os.WriteFile(fullK3Path, []byte("crash-interrupted-chunk"), 0600)
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		ts := now.Add(-10 * time.Minute).UnixMilli()
		if _, err := tx.Exec(sqlInsertOrphanSnapshotChunk, k3Key, "poc", k3Digest, int64(23), ts, ts); err != nil {
			return err
		}
		return put(tx, kindSnapshotGCClaim, k3Key, gcClaim{
			ObjectKey:        k3Key,
			IsChunk:          true,
			ClaimedAtMS:      ts,
			UnreferencedAtMS: ts,
		})
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()
	advanceNow(1 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(fullK3Path); !os.IsNotExist(err) {
		t.Fatalf("crash-recovery GC claim did not delete k3Key: %v", err)
	}
}

func TestSnapshotFinalStorageQuotaExceededFailsOperationAtomically(t *testing.T) {
	// P1-3: When final reported StoredBytes exceeds quota (e.g. quota tightened while
	// export was in flight), BOTH snapshot AND operation MUST become failed atomically.
	f, mgr := newSnapshotFixture(t, "operator", 10, 10) // start with 10 MiB cap so presign succeeds
	n, nodeClient := f.readyNode()
	opBox := f.create(n, "quota-box", f.alice, "qbox-idem-1")
	status, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-q1"},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "q-snap-1", protocol.SnapshotCreateRequest{Name: "too-big"})
	resp := decode[snapshotCreateResponse](t, status, raw, 202)
	prefix, _ := mgr.chunkKeyPrefix("poc")
	bigDigest := strings.Repeat("a", 64)
	bigKey := prefix + bigDigest
	stBigO, openBig, rawBigO, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stBigO != 200 {
		t.Fatalf("open big snap failed: %d %s", stBigO, string(rawBigO))
	}
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, bigKey, 2<<20); psSt != 200 {
		t.Fatalf("presign big chunk failed: %d %s", psSt, string(psBody))
	}
	bigChunks := []protocol.SnapshotChunkRef{
		{ChunkKey: bigKey, CipherSHA256: bigDigest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 2 << 20},
	}
	bigRes := stageManifestViaNode(t, f, nodeClient, resp.Operation.ID, openBig, -1, bigChunks)
	// Lower project storage cap to 1 MiB before final report arrives.
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec(sqlUpsertSnapshotQuotaLimit, "project", "poc", 10, 1, f.s.now().UnixMilli())
		return err
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	// Node commits 2 MiB (> 1 MiB quota).
	mustCommitAttemptViaNode(t, f, nodeClient, resp.Operation.ID, openBig, bigRes)

	status, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
	snap := decode[protocol.Snapshot](t, status, raw, 200)
	if snap.State != protocol.SnapshotStateFailed || snap.Reason != "snapshot_quota_exceeded" {
		t.Fatalf("expected failed snapshot with snapshot_quota_exceeded, got %+v", snap)
	}
	status, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+resp.Operation.ID, "", nil)
	op := decode[protocol.Operation](t, status, raw, 200)
	if op.State != "failed" || op.Error != "snapshot_quota_exceeded" {
		t.Fatalf("operation state split: got state=%s err=%q want failed/snapshot_quota_exceeded", op.State, op.Error)
	}
	// Verify audit trail recorded operation.failed (not operation.succeeded).
	var auditCount int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='operation.failed' AND target=$1", resp.Operation.ID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected 1 operation.failed audit entry, got count=%d err=%v", auditCount, err)
	}
}

func TestSnapshotPartialUploadOrphanCandidatesCleanedByGC(t *testing.T) {
	// P1-4: Presign 3 chunks + issue manifest candidate; upload 2 chunks + manifest;
	// fail operation (or let lease expire across restart) -> GC deletes ALL orphan objects
	// while NEVER deleting an active shared chunk (ref_count > 0).
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.gcGracePeriod = 1 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "orphan-box", f.alice, "orphan-box-1")
	status, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-o1"},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

	prefix, _ := mgr.chunkKeyPrefix("poc")
	sharedDigest := strings.Repeat("1", 64)
	sharedKey := prefix + sharedDigest
	writeObj := func(k string, b []byte) {
		p := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(k))
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		_ = os.WriteFile(p, b, 0600)
	}
	writeObj(sharedKey, []byte("shared-live-data"))

	// Create and finish live snapshot S_live referencing sharedKey.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "live-snap-1", protocol.SnapshotCreateRequest{Name: "live"})
	liveResp := decode[snapshotCreateResponse](t, status, raw, 202)
	stLiveO, openLive, rawLiveO, _ := openAttemptViaNode(t, f, nodeClient, liveResp.Operation.ID)
	if stLiveO != 200 {
		t.Fatalf("open liveResp failed: %d %s", stLiveO, string(rawLiveO))
	}
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, liveResp.Operation.ID, sharedKey, 16); psSt != 200 {
		t.Fatalf("presign shared chunk failed: %d %s", psSt, string(psBody))
	}
	liveChunks := []protocol.SnapshotChunkRef{{ChunkKey: sharedKey, CipherSHA256: sharedDigest, PlainSHA256: strings.Repeat("2", 64), SizeBytes: 16}}
	liveRes := stageManifestViaNode(t, f, nodeClient, liveResp.Operation.ID, openLive, -1, liveChunks)
	mustCommitAttemptViaNode(t, f, nodeClient, liveResp.Operation.ID, openLive, liveRes)

	// Start failing snapshot S_fail, presign 2 new chunks + 1 shared chunk, write them + manifest to disk.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "fail-snap-1", protocol.SnapshotCreateRequest{Name: "partial"})
	failResp := decode[snapshotCreateResponse](t, status, raw, 202)
	orphan1 := prefix + strings.Repeat("3", 64)
	orphan2 := prefix + strings.Repeat("4", 64)
	stFailOpen, failOpen, rawFailOpen, _ := openAttemptViaNode(t, f, nodeClient, failResp.Operation.ID)
	if stFailOpen != 200 {
		t.Fatalf("open failSnap failed: %d %s", stFailOpen, string(rawFailOpen))
	}
	for _, ck := range []string{orphan1, orphan2, sharedKey} {
		st, body := presignChunkViaNode(t, f, nodeClient, failResp.Operation.ID, ck, 1024)
		if st != 200 {
			t.Fatalf("presign %s failed: %d %s", ck, st, string(body))
		}
	}
	failManifestKey := failOpen.ManifestKey
	writeObj(orphan1, []byte("orphan-chunk-1"))
	writeObj(orphan2, []byte("orphan-chunk-2"))
	writeObj(failManifestKey, []byte(`{"partial":true}`))

	// Node settles attempt failure via attempt-attributed fail (e.g. 3rd PUT failed).
	failActiveAttemptViaNode(t, f, nodeClient, failResp.Operation.ID, "SnapshotCreateFailed")

	// P1-2: Before presigned URL expires + safety margin, GC does NOT delete candidates yet.
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(orphan1))); err != nil {
		t.Fatalf("orphan1 deleted before URL expiry safety window: %v", err)
	}

	// Advance clock past URL expiration + safety margin and run GC -> orphan1, orphan2,
	// and failed manifest MUST be deleted, while sharedKey MUST survive!
	nowMu.Lock()
	now = now.Add(15 * time.Minute)
	nowMu.Unlock()
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{orphan1, orphan2, failManifestKey} {
		if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(k))); !os.IsNotExist(err) {
			t.Fatalf("orphan object %s was not cleaned by GC", k)
		}
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(sharedKey))); err != nil {
		t.Fatalf("shared live chunk was wrongly deleted by candidate GC: %v", err)
	}
}

func TestSnapshotStorageQuotaByteBoundariesAndConcurrentRelease(t *testing.T) {
	// P2-1: Exact byte-level quota enforcement (0B, 1B under 1 MiB cap, exact 1 MiB, 1 MiB + 1B)
	// plus concurrent creating reservation and release upon cancellation.
	f, mgr := newSnapshotFixture(t, "operator", 10, 1) // exactly 1 MiB = 1,048,576 bytes
	n, nodeClient := f.readyNode()
	box1 := f.create(n, "b1", f.alice, "b1-idem-key")
	box2 := f.create(n, "b2", f.alice, "b2-idem-key")
	for _, op := range []protocol.Operation{box1, box2} {
		st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: op.ID,
				State:       "succeeded",
				Runtime:     protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-" + op.SandboxID},
			}},
		})
		decode[map[string]bool](t, st, raw, 200)
	}

	prefix, _ := mgr.chunkKeyPrefix("poc")

	// 1. 0-byte snapshot without open/manifest registration MUST fail closed (P0-1, P2-2)!
	st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s0-nocand-key", protocol.SnapshotCreateRequest{Name: "empty-no-cand"})
	s0Bad := decode[snapshotCreateResponse](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s0Bad.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box1.SandboxID, State: "running", Ready: true, BootID: "boot-" + box1.SandboxID},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      s0Bad.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s0Bad.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "snapshot_attempt_missing" {
		t.Fatalf("expected 0-chunk snapshot without open to fail with snapshot_attempt_missing, got %+v", got)
	}

	// 1a. P0-1: 0-byte snapshot with ONLY open (no manifest uploaded or registered) MUST also fail closed!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s0-open-only-key", protocol.SnapshotCreateRequest{Name: "empty-open-only"})
	s0OpenOnly := decode[snapshotCreateResponse](t, st, raw, 202)
	stOO, openOO, rawOO, _ := openAttemptViaNode(t, f, nodeClient, s0OpenOnly.Operation.ID)
	if stOO != 200 {
		t.Fatalf("open s0OpenOnly failed: %d %s", stOO, string(rawOO))
	}
	mustCommitAttemptViaNode(t, f, nodeClient, s0OpenOnly.Operation.ID, openOO, &protocol.SnapshotOperationResult{
		SnapshotID:      s0OpenOnly.SnapshotID,
		ManifestSHA256:  strings.Repeat("a", 64),
		PlainTreeSHA256: strings.Repeat("b", 64),
		LogicalBytes:    0,
		StoredBytes:     0,
	})
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s0OpenOnly.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "manifest_unavailable" {
		t.Fatalf("expected 0-chunk snapshot with open-only (no manifest upload/registration) to fail with manifest_unavailable, got %+v", got)
	}

	// 1b. 0-byte snapshot WITH open + uploaded manifest + page-0 registration succeeds!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s0-idem-key", protocol.SnapshotCreateRequest{Name: "empty"})
	s0 := decode[snapshotCreateResponse](t, st, raw, 202)
	stO0, openS0, rawO0, _ := openAttemptViaNode(t, f, nodeClient, s0.Operation.ID)
	if stO0 != 200 {
		t.Fatalf("open s0 failed: %d %s", stO0, string(rawO0))
	}
	s0Res := stageManifestViaNode(t, f, nodeClient, s0.Operation.ID, openS0, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, s0.Operation.ID, openS0, s0Res)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s0.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateReady {
		t.Fatalf("expected 0-chunk snapshot with verified manifest to be ready, got %+v", got)
	}

	// 2. 1-byte snapshot succeeds under 1 MiB quota (previously rounded 1B->1MiB and blocked all further snapshots!).
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s1-idem-key", protocol.SnapshotCreateRequest{Name: "one-byte"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	stO1, openS1, rawO1, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	if stO1 != 200 {
		t.Fatalf("open s1 failed: %d %s", stO1, string(rawO1))
	}
	d1 := strings.Repeat("1", 64)
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, s1.Operation.ID, prefix+d1, 1); psSt != 200 {
		t.Fatalf("presign 1-byte chunk failed: %d %s", psSt, string(psBody))
	}
	s1Chunks := []protocol.SnapshotChunkRef{{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("e", 64), SizeBytes: 1}}
	s1Res := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, openS1, -1, s1Chunks)
	mustCommitAttemptViaNode(t, f, nodeClient, s1.Operation.ID, openS1, s1Res)

	// 3. Second snapshot of (1 MiB - 1B) MUST STILL BE ADMITTED because total == exact 1 MiB (1,048,576B)!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s2-idem-key", protocol.SnapshotCreateRequest{Name: "fill-exact-mib"})
	s2 := decode[snapshotCreateResponse](t, st, raw, 202)
	d2 := strings.Repeat("2", 64)
	remBytes := int64((1 << 20) - 1)
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, s2.Operation.ID, prefix+d2, remBytes); psSt != 200 {
		t.Fatalf("presign exact remaining bytes failed: %d %s", psSt, string(psBody))
	}

	// 4. While s2 holds reservation for remaining (1 MiB - 1B), concurrent s3 on box2 MUST be rejected (quota full at exact 1 MiB)!
	st, _ = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box2.SandboxID+"/snapshots", "s3-blocked", protocol.SnapshotCreateRequest{Name: "blocked"})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 when active reservation fills exact 1 MiB quota, got %d", st)
	}

	// 5. Cancel/fail s2 via attempt-attributed fail -> reservation is released so s3 on box2 is immediately admitted!
	failActiveAttemptViaNode(t, f, nodeClient, s2.Operation.ID, "cancelled")

	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box2.SandboxID+"/snapshots", "s3-allowed", protocol.SnapshotCreateRequest{Name: "after-release"})
	s3 := decode[snapshotCreateResponse](t, st, raw, 202)
	// Presign (1 MiB) on s3 exceeds remaining (1 MiB - 1B) by 1 byte -> MUST return 409!
	d3 := strings.Repeat("3", 64)
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, s3.Operation.ID, prefix+d3, 1<<20); psSt != http.StatusConflict {
		t.Fatalf("expected 409 when exceeding exact byte cap by 1 byte, got %d", psSt)
	}
	// Presign exact remaining (1 MiB - 1B) succeeds!
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, s3.Operation.ID, prefix+d3, remBytes); psSt != 200 {
		t.Fatalf("expected 200 for exact byte boundary, got %d %s", psSt, string(psBody))
	}
}

func TestSnapshotPeriodicStorageMeteringBeforeDelete(t *testing.T) {
	// P2-2: Ready snapshots accumulate storage_mib_seconds periodically BEFORE deletion,
	// and DELETE settles only the remaining tail without double counting.
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "meter-box", f.alice, "meter-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-m1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "meter-snap-1", protocol.SnapshotCreateRequest{Name: "long-lived"})
	resp := decode[snapshotCreateResponse](t, st, raw, 202)
	prefix, _ := mgr.chunkKeyPrefix("poc")
	d := strings.Repeat("a", 64)
	stOM, openM, rawOM, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stOM != 200 {
		t.Fatalf("open meter snap failed: %d %s", stOM, string(rawOM))
	}
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, prefix+d, 3<<20); psSt != 200 {
		t.Fatalf("presign meter chunk failed: %d %s", psSt, string(psBody))
	}
	meterChunks := []protocol.SnapshotChunkRef{{ChunkKey: prefix + d, CipherSHA256: d, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 3 << 20}}
	meterRes := stageManifestViaNode(t, f, nodeClient, resp.Operation.ID, openM, -1, meterChunks)
	mustCommitAttemptViaNode(t, f, nodeClient, resp.Operation.ID, openM, meterRes)

	// Advance 100s while snapshot is still READY (NOT deleted!) and run periodic metering.
	advanceNow(100 * time.Second)
	if err := mgr.runMeteringOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var balBeforeDelete int64
	if err := f.s.store.db.QueryRow("SELECT balance_units FROM metering_balances WHERE scope_kind='project' AND scope_id='poc' AND metric_kind='storage_mib_seconds'").Scan(&balBeforeDelete); err != nil {
		t.Fatalf("expected periodic metering balance before delete: %v", err)
	}
	if balBeforeDelete != 3*100 {
		t.Fatalf("balance before delete=%d want %d", balBeforeDelete, 3*100)
	}

	// Advance another 40s and DELETE -> total must be 3*(100+40) = 420 (no double-counting!).
	advanceNow(40 * time.Second)
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+resp.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)
	var balAfterDelete int64
	if err := f.s.store.db.QueryRow("SELECT balance_units FROM metering_balances WHERE scope_kind='project' AND scope_id='poc' AND metric_kind='storage_mib_seconds'").Scan(&balAfterDelete); err != nil {
		t.Fatal(err)
	}
	if balAfterDelete != 3*140 {
		t.Fatalf("balance after delete=%d want %d", balAfterDelete, 3*140)
	}
}

func TestSnapshotGCBackoffNoStarvationAcross101Orphans(t *testing.T) {
	// P2-3: 101 expired orphan chunks where the first 100 fail DeleteObject permanently;
	// cursor rotation + backoff ensures the 101st chunk is STILL deleted without starvation.
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	mgr.gcGracePeriod = 1 * time.Minute

	prefix, _ := mgr.chunkKeyPrefix("poc")
	failKeys := make(map[string]bool, 100)
	var target101 string
	expiredMS := now.Add(-10 * time.Minute).UnixMilli()

	f.s.mu.Lock()
	err := f.s.tx(func(tx *storeTx) error {
		for i := 0; i < 101; i++ {
			digest := fmt.Sprintf("%064x", i+1)
			key := prefix + digest
			full := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(key))
			_ = os.MkdirAll(filepath.Dir(full), 0700)
			_ = os.WriteFile(full, []byte("orphan"), 0600)
			if i < 100 {
				failKeys[key] = true
			} else {
				target101 = key
			}
			if _, err := tx.Exec(sqlInsertOrphanSnapshotChunk, key, "poc", digest, int64(6), expiredMS, expiredMS); err != nil {
				return err
			}
		}
		return nil
	})
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	origStore := mgr.store
	mgr.store = &hookObjectStore{
		inner: origStore,
		onDelete: func(ctx context.Context, key string) error {
			if failKeys[key] {
				return errors.New("simulated storage outage for key")
			}
			return origStore.DeleteObject(ctx, key)
		},
	}

	// Pass 1 processes first 100 (all fail & enter backoff, cursor advances past #100).
	if err := mgr.runGCOnce(context.Background()); err == nil {
		t.Fatal("expected storage deletion error on pass 1 for failing 100 chunks")
	}
	if mgr.gcFailures.Load() < 100 {
		t.Fatalf("expected >=100 recorded GC failures, got %d", mgr.gcFailures.Load())
	}
	// Pass 2 starts after cursor #100 and deletes the 101st chunk cleanly without starvation!
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatalf("pass 2 failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(target101))); !os.IsNotExist(err) {
		t.Fatalf("101st orphan chunk was starved by first 100 failing objects: %v", err)
	}
}

func TestSnapshotConcurrentQuotaEnforcementAndCloseNoLeak(t *testing.T) {
	f, mgr := newSnapshotFixture(t, "operator", 2, 0)
	n, nodeClient := f.readyNode()

	sandboxIDs := make([]string, 6)
	for i := range sandboxIDs {
		name := "box-" + string(rune('a'+i))
		op := f.create(n, name, f.alice, "create-"+name+"-key")
		sandboxIDs[i] = op.SandboxID
		status, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: op.ID,
				State:       "succeeded",
				Runtime:     protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-" + name},
			}},
		})
		decode[map[string]bool](t, status, raw, 200)
	}

	var wg sync.WaitGroup
	statuses := make([]int, len(sandboxIDs))
	for i, sbID := range sandboxIDs {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			st, _ := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+id+"/snapshots", "quota-race-key-"+string(rune('a'+idx)), protocol.SnapshotCreateRequest{Name: "race"})
			statuses[idx] = st
		}(i, sbID)
	}
	wg.Wait()

	accepted, rejected := 0, 0
	for _, st := range statuses {
		switch st {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			rejected++
		default:
			t.Fatalf("unexpected concurrent quota status: %d", st)
		}
	}
	if accepted != 2 || rejected != 4 {
		t.Fatalf("quota race mismatch: accepted=%d rejected=%d want 2/4", accepted, rejected)
	}

	// P2-6: Deterministic Close() termination check with explicit t.Fatalf timeout on mgr.gcDone.
	closeErrCh := make(chan error, 1)
	go func() { closeErrCh <- f.s.Close() }()
	select {
	case err := <-closeErrCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close() timed out waiting for GC goroutine")
	}
	select {
	case <-mgr.gcDone:
	default:
		t.Fatal("mgr.gcDone not closed after Close() returned")
	}
	// Close is idempotent.
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotCloseSynchronizesGCUnderLockAndIO(t *testing.T) {
	// P2-6 Scenario A: GC blocked waiting on s.mu terminates immediately when Close() cancels context.
	t.Run("close_while_gc_waiting_on_lock", func(t *testing.T) {
		f, mgr := newSnapshotFixture(t, "operator", 0, 0)
		// Hold server mutex while launching runGCOnce under mgr.gcCtx.
		f.s.mu.Lock()
		gcErr := make(chan error, 1)
		go func() {
			gcErr <- mgr.runGCOnce(mgr.gcCtx)
		}()
		time.Sleep(30 * time.Millisecond)

		closeCh := make(chan error, 1)
		go func() { closeCh <- mgr.Close() }()
		select {
		case err := <-gcErr:
			if err == nil {
				t.Fatal("expected context cancellation error while blocked on s.mu")
			}
		case <-time.After(2 * time.Second):
			f.s.mu.Unlock()
			t.Fatal("runGCOnce remained stuck waiting on s.mu after Close()")
		}
		select {
		case err := <-closeCh:
			if err != nil {
				f.s.mu.Unlock()
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			f.s.mu.Unlock()
			t.Fatal("mgr.Close() timed out while s.mu was held")
		}
		f.s.mu.Unlock()
		select {
		case <-mgr.gcDone:
		default:
			t.Fatal("gcDone not closed")
		}
	})

	// P2-6 Scenario B: GC blocked inside store.DeleteObject(ctx, ...) cancels cleanly on Close().
	t.Run("close_while_gc_blocked_in_storage_io", func(t *testing.T) {
		f, mgr := newSnapshotFixture(t, "operator", 0, 0)
		now := time.Now().UTC()
		f.s.now = func() time.Time { return now }
		mgr.gcGracePeriod = 1 * time.Minute

		prefix, _ := mgr.chunkKeyPrefix("poc")
		d := strings.Repeat("f", 64)
		key := prefix + d
		expiredMS := now.Add(-10 * time.Minute).UnixMilli()
		f.s.mu.Lock()
		err := f.s.tx(func(tx *storeTx) error {
			_, e := tx.Exec(sqlInsertOrphanSnapshotChunk, key, "poc", d, int64(10), expiredMS, expiredMS)
			return e
		})
		f.s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}

		inIO := make(chan struct{})
		var cancelled atomic.Bool
		origStore := mgr.store
		mgr.store = &hookObjectStore{
			inner: origStore,
			onDelete: func(ctx context.Context, k string) error {
				if k == key {
					select {
					case <-inIO:
					default:
						close(inIO)
					}
					<-ctx.Done()
					cancelled.Store(true)
					return ctx.Err()
				}
				return origStore.DeleteObject(ctx, k)
			},
		}

		gcErr := make(chan error, 1)
		go func() { gcErr <- mgr.runGCOnce(mgr.gcCtx) }()
		select {
		case <-inIO:
		case <-time.After(2 * time.Second):
			t.Fatal("GC never entered DeleteObject")
		}

		closeCh := make(chan error, 1)
		go func() { closeCh <- mgr.Close() }()
		select {
		case err := <-closeCh:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Close() timed out while GC blocked in storage I/O")
		}
		select {
		case <-gcErr:
		case <-time.After(2 * time.Second):
			t.Fatal("runGCOnce did not exit after Close()")
		}
		if !cancelled.Load() {
			t.Fatal("storage DeleteObject ctx was not cancelled by Close()")
		}
	})
}

func TestSnapshotCrossProjectIsolationAndSharePermissions(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	dir := t.TempDir()
	kekPath := writeTestKEK(t, dir, 0600)
	f.http.Close()
	_ = f.s.Close()
	f.cfg.SnapshotStoreLocalDir = filepath.Join(dir, "store")
	f.cfg.SnapshotKEKPath = kekPath
	f.start()
	f.alice = f.login("alice")
	f.bob = f.login("bob")

	b, nodeClient := sharingSandbox(t, f)

	// Bob with only "use" share cannot create snapshot (403).
	setShare(t, f, b.ID, "use")
	status, _ := f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/snapshots", "bob-use-snap-1", protocol.SnapshotCreateRequest{Name: "denied"})
	if status != 403 {
		t.Fatalf("use-share create snapshot status %d want 403", status)
	}

	// Bob with "manage" share can create snapshot (202).
	setShare(t, f, b.ID, "manage")
	status, raw := f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/snapshots", "bob-mgr-snap-1", protocol.SnapshotCreateRequest{Name: "allowed"})
	resp := decode[snapshotCreateResponse](t, status, raw, 202)
	if resp.Snapshot.Owner != "bob" || resp.Snapshot.Project != "poc" {
		t.Fatalf("unexpected snapshot ownership: %+v", resp.Snapshot)
	}

	// Complete bob's snapshot.
	mgr := f.s.snapshots.(*snapshotManagerImpl)
	prefix, _ := mgr.chunkKeyPrefix("poc")
	ck := prefix + strings.Repeat("7", 64)
	stOB, openBob, rawOB, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stOB != 200 {
		t.Fatalf("open bob snap failed: %d %s", stOB, string(rawOB))
	}
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, ck, 512); psSt != 200 {
		t.Fatalf("presign bob chunk failed: %d %s", psSt, string(psBody))
	}
	bobChunks := []protocol.SnapshotChunkRef{{ChunkKey: ck, CipherSHA256: strings.Repeat("7", 64), PlainSHA256: strings.Repeat("8", 64), SizeBytes: 512}}
	bobRes := stageManifestViaNode(t, f, nodeClient, resp.Operation.ID, openBob, 1024, bobChunks)
	mustCommitAttemptViaNode(t, f, nodeClient, resp.Operation.ID, openBob, bobRes)

	// Create a second project under alice and verify snapshots in poc are invisible from otherProj.
	otherProj := addTenantProject(t, f, "other", true)
	listOther := tenantCall(t, f, f.alice, otherProj.ID, "GET", "/v1/snapshots", nil, 200)
	var otherSnaps []protocol.Snapshot
	if err := json.Unmarshal(listOther, &otherSnaps); err != nil || len(otherSnaps) != 0 {
		t.Fatalf("cross-project snapshot leakage: %s %v", string(listOther), err)
	}
	tenantCall(t, f, f.alice, otherProj.ID, "GET", "/v1/snapshots/"+resp.SnapshotID, nil, 404)
	tenantCall(t, f, f.alice, otherProj.ID, "DELETE", "/v1/snapshots/"+resp.SnapshotID, nil, 404)

	// P2-5: Explicit 403 assertion for cross-project snapshot creation!
	tenantCall(t, f, f.alice, otherProj.ID, "POST", "/v1/sandboxes/"+b.ID+"/snapshots", protocol.SnapshotCreateRequest{Name: "cross-proj"}, 403)

	// P2-5: Explicit 403 assertion for creating a snapshot on a revoked node!
	status, raw = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "node", "id": b.NodeID})
	if status != 200 {
		t.Fatalf("revoke node failed: %d %s", status, string(raw))
	}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/snapshots", "revoked-node-snap", protocol.SnapshotCreateRequest{Name: "after-revoke"})
	if status != 403 {
		t.Fatalf("revoked node create snapshot status %d want 403: %s", status, string(raw))
	}
}

func TestSnapshotParentlessOfflineReplayRejectedAfterGCClaimAndDelete(t *testing.T) {
	// P0-1: Real paginated PARENTLESS full snapshot replayed after node offline:
	// (1) Replayed BEFORE AbandonAtMS (even after 10m URL TTL expires) -> succeeds ready AND object is physically readable!
	// (2) Replayed while GC holds active claim (paused before physical delete) -> rejected (chunk_gc_claimed / snapshot_attempt_expired)!
	// (3) Replayed AFTER GC physically deleted the chunk & cleared claim -> rejected, NEVER marked ready!
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.opAbandonTimeout = 30 * time.Minute
	mgr.deleteSafetyMargin = 1 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "full-replay-box", f.alice, "full-replay-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-fr1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	writeObj := func(k string, b []byte) {
		p := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(k))
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		_ = os.WriteFile(p, b, 0600)
	}
	startPaginatedFull := func(t *testing.T, idem, name, content string) (snapshotCreateResponse, string, openAttemptResp, protocol.SnapshotOperationResult) {
		t.Helper()
		st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", idem, protocol.SnapshotCreateRequest{Name: name})
		resp := decode[snapshotCreateResponse](t, st, raw, 202)
		stOpen, openInfo, rawOpen, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
		if stOpen != 200 {
			t.Fatalf("open failed: %d %s", stOpen, string(rawOpen))
		}
		var snapObj protocol.Snapshot
		stGet, rawGet := f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
		snapObj = decode[protocol.Snapshot](t, stGet, rawGet, 200)

		var uploadedChunkKey string
		expRes, err := snapshot.Export(context.Background(), snapshot.ExportParams{
			Snapshot:         snapObj,
			DEK:              openInfo.DEKBundle.Primary,
			ProjectScopeHMAC: openInfo.ProjectScopeHMAC,
			ChunkPrefix:      openInfo.ChunkPrefix,
			UploadChunk: func(_ context.Context, chunkKey string, cipherBlob []byte) error {
				uploadedChunkKey = chunkKey
				if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, chunkKey, int64(len(cipherBlob))); psSt != 200 {
					return fmt.Errorf("presign failed: %d %s", psSt, string(psBody))
				}
				writeObj(chunkKey, cipherBlob)
				return nil
			},
			UploadManifest: func(_ context.Context, rawManifest []byte) error {
				writeObj(openInfo.ManifestKey, rawManifest)
				return nil
			},
		}, func(_ context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
			data := []byte(content)
			return emit(protocol.SnapshotEntry{
				Path:      "data.txt",
				Type:      "file",
				Mode:      0644,
				Size:      int64(len(data)),
				ModTimeNS: 1700000000000000000,
			}, bytes.NewReader(data))
		})
		if err != nil {
			t.Fatalf("real snapshot.Export failed: %v", err)
		}
		regSt, regBody, _ := sessionCallViaNode(t, f, nodeClient, resp.Operation.ID, map[string]any{
			"action":          "register_chunks",
			"attempt_id":      openInfo.AttemptID,
			"manifest_sha256": expRes.ManifestSHA256,
			"page":            0,
			"total_chunks":    len(expRes.Chunks),
			"chunks":          expRes.Chunks,
		})
		if regSt != 200 {
			t.Fatalf("register_chunks failed: %d %s", regSt, string(regBody))
		}
		return resp, uploadedChunkKey, openInfo, expRes
	}

	// Case 1: Node offline for 15 minutes (past 10m URL TTL, STILL within 30m AbandonAtMS).
	// GC runs during offline window -> MUST NOT sweep active attempt's candidates;
	// node reconnects & commits -> ready AND FULL snapshot.Restore reads exact original content!
	resp1, _, open1, exp1 := startPaginatedFull(t, "full-case-1", "survives-short-offline", "full-chunk-data-1")
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	mustCommitAttemptViaNode(t, f, nodeClient, resp1.Operation.ID, open1, &protocol.SnapshotOperationResult{
		SnapshotID:      resp1.SnapshotID,
		ManifestSHA256:  exp1.ManifestSHA256,
		PlainTreeSHA256: exp1.PlainTreeSHA256,
		LogicalBytes:    exp1.LogicalBytes,
		StoredBytes:     exp1.StoredBytes,
		ChunkCount:      0,
	})
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp1.SnapshotID, "", nil)
	snap1 := decode[protocol.Snapshot](t, st, raw, 200)
	if snap1.State != protocol.SnapshotStateReady || snap1.ChunkCount != 1 {
		t.Fatalf("expected case 1 ready with 1 chunk, got %+v", snap1)
	}
	// P2-5: Perform a FULL real snapshot.Restore from disk verifying signed snapshot, manifest, AEAD chunk & content!
	var restoredContent string
	if err := snapshot.Restore(context.Background(), snapshot.RestoreParams{
		Snapshot:         snap1,
		ControlPublicKey: f.s.grantKey.Public().(ed25519.PublicKey),
		DEKs:             open1.DEKBundle,
		DownloadManifest: func(context.Context) ([]byte, error) {
			return os.ReadFile(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(open1.ManifestKey)))
		},
		DownloadChunk: func(_ context.Context, chunkKey string) ([]byte, error) {
			return os.ReadFile(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(chunkKey)))
		},
	}, func(_ context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		for _, e := range entries {
			if e.Path == "data.txt" {
				rc, err := open(e)
				if err != nil {
					return err
				}
				b, rerr := io.ReadAll(rc)
				_ = rc.Close()
				if rerr != nil {
					return rerr
				}
				restoredContent = string(b)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("full snapshot.Restore on ready Case 1 failed: %v", err)
	}
	if restoredContent != "full-chunk-data-1" {
		t.Fatalf("restored Case 1 content=%q want %q", restoredContent, "full-chunk-data-1")
	}

	// Case 2a: Node offline past AbandonAtMS; GC claims chunk and pauses BEFORE physical delete;
	// late parentless replay arrives mid-claim -> MUST be rejected (NOT ready)!
	resp2, ck2, _, exp2 := startPaginatedFull(t, "full-case-2", "late-mid-claim", "full-chunk-data-2")
	advanceNow(40 * time.Minute)

	delEntered := make(chan struct{})
	delRelease := make(chan struct{})
	origStore := mgr.store
	mgr.store = &hookObjectStore{
		inner: origStore,
		onDelete: func(ctx context.Context, key string) error {
			if key == ck2 {
				close(delEntered)
				<-delRelease
			}
			return origStore.DeleteObject(ctx, key)
		},
	}
	gcDone := make(chan error, 1)
	go func() { gcDone <- mgr.runGCOnce(context.Background()) }()
	<-delEntered

	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp2.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-fr1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp2.SnapshotID,
				ManifestSHA256:  exp2.ManifestSHA256,
				PlainTreeSHA256: exp2.PlainTreeSHA256,
				LogicalBytes:    exp2.LogicalBytes,
				StoredBytes:     exp2.StoredBytes,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	close(delRelease)
	if err := <-gcDone; err != nil {
		t.Fatal(err)
	}
	mgr.store = origStore

	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp2.SnapshotID, "", nil)
	snap2 := decode[protocol.Snapshot](t, st, raw, 200)
	if snap2.State != protocol.SnapshotStateFailed {
		t.Fatalf("parentless snapshot became %s during GC claim; want failed", snap2.State)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(ck2))); !os.IsNotExist(err) {
		t.Fatalf("claimed chunk ck2 not physically deleted: %v", err)
	}

	// Case 2b (P2-5 intermediate sync point): Physical delete ALREADY completed on disk,
	// paused right BEFORE Phase 3 clears GC claim -> late replay MUST be rejected!
	resp2b, ck2b, _, exp2b := startPaginatedFull(t, "full-case-2b", "late-after-phys-del-before-unclaim", "full-chunk-data-2b")
	advanceNow(40 * time.Minute)
	postDelEntered := make(chan struct{})
	postDelRelease := make(chan struct{})
	mgr.store = &hookObjectStore{
		inner: origStore,
		onDelete: func(ctx context.Context, key string) error {
			err := origStore.DeleteObject(ctx, key)
			if key == ck2b {
				close(postDelEntered)
				<-postDelRelease
			}
			return err
		},
	}
	gcDone2b := make(chan error, 1)
	go func() { gcDone2b <- mgr.runGCOnce(context.Background()) }()
	<-postDelEntered
	// Verify physical file is ALREADY gone while GC claim is STILL persisted in DB!
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(ck2b))); !os.IsNotExist(err) {
		t.Fatalf("expected ck2b physically deleted at intermediate sync point: %v", err)
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp2b.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-fr1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp2b.SnapshotID,
				ManifestSHA256:  exp2b.ManifestSHA256,
				PlainTreeSHA256: exp2b.PlainTreeSHA256,
				LogicalBytes:    exp2b.LogicalBytes,
				StoredBytes:     exp2b.StoredBytes,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	close(postDelRelease)
	if err := <-gcDone2b; err != nil {
		t.Fatal(err)
	}
	mgr.store = origStore
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp2b.SnapshotID, "", nil)
	snap2b := decode[protocol.Snapshot](t, st, raw, 200)
	if snap2b.State != protocol.SnapshotStateFailed {
		t.Fatalf("parentless snapshot became %s after physical delete before claim clear; want failed", snap2b.State)
	}

	// Case 3: Node offline past AbandonAtMS; GC completes physical delete AND clears claim;
	// late parentless replay arrives AFTER claim cleared -> MUST be rejected (NEVER ready)!
	resp3, ck3, _, exp3 := startPaginatedFull(t, "full-case-3", "late-after-delete", "full-chunk-data-3")
	advanceNow(40 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(ck3))); !os.IsNotExist(err) {
		t.Fatalf("expired candidate ck3 was not deleted by GC: %v", err)
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp3.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-fr1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp3.SnapshotID,
				ManifestSHA256:  exp3.ManifestSHA256,
				PlainTreeSHA256: exp3.PlainTreeSHA256,
				LogicalBytes:    exp3.LogicalBytes,
				StoredBytes:     exp3.StoredBytes,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp3.SnapshotID, "", nil)
	snap3 := decode[protocol.Snapshot](t, st, raw, 200)
	if snap3.State != protocol.SnapshotStateFailed {
		t.Fatalf("parentless snapshot became %s AFTER physical delete; want failed", snap3.State)
	}
}

func TestSnapshotStalledAndUnknownOperationsAbandonedAfterDeadline(t *testing.T) {
	// P1-1: Verify stalled/unknown incremental export & stalled restore operations
	// are atomically abandoned after AbandonAtMS (even across server restart),
	// releasing export/restore pins, snapshot count quota, and staged pages so
	// parent snapshots can be deleted cleanly.
	f, mgr := newSnapshotFixture(t, "operator", 2, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.opAbandonTimeout = 10 * time.Minute
	mgr.deleteSafetyMargin = 1 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "stall-box", f.alice, "stall-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-st1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// Create and finalize parent snapshot P1.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "stall-p1-key", protocol.SnapshotCreateRequest{Name: "p1"})
	p1 := decode[snapshotCreateResponse](t, st, raw, 202)
	prefix, _ := mgr.chunkKeyPrefix("poc")
	d1 := strings.Repeat("a", 64)
	stOP1, openP1, rawOP1, _ := openAttemptViaNode(t, f, nodeClient, p1.Operation.ID)
	if stOP1 != 200 {
		t.Fatalf("open P1 failed: %d %s", stOP1, string(rawOP1))
	}
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, p1.Operation.ID, prefix+d1, 100); psSt != 200 {
		t.Fatalf("presign P1 failed: %d", psSt)
	}
	p1Chunks := []protocol.SnapshotChunkRef{{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("3", 64), SizeBytes: 100}}
	p1Res := stageManifestViaNode(t, f, nodeClient, p1.Operation.ID, openP1, -1, p1Chunks)
	mustCommitAttemptViaNode(t, f, nodeClient, p1.Operation.ID, openP1, p1Res)

	// Start incremental child C1 (pins P1, consumes slot 2/2 of count quota), then node reports "unknown" and vanishes!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "stall-c1-key", protocol.SnapshotCreateRequest{
		Name:             "stalled-child",
		ParentSnapshotID: p1.SnapshotID,
	})
	c1 := decode[snapshotCreateResponse](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: c1.Operation.ID,
			State:       "unknown",
			Error:       "SnapshotCreateFailed",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-st1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// Before AbandonAtMS: DELETE P1 returns 409!
	st, _ = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+p1.SnapshotID, "", nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 while stalled child within deadline, got %d", st)
	}

	// Simulate control-plane process restart!
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr = f.s.snapshots.(*snapshotManagerImpl)
	mgr.opAbandonTimeout = 10 * time.Minute
	mgr.deleteSafetyMargin = 1 * time.Minute

	// Advance clock past AbandonAtMS and run GC -> stalled unknown child MUST be atomically abandoned!
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+c1.SnapshotID, "", nil)
	c1After := decode[protocol.Snapshot](t, st, raw, 200)
	if c1After.State != protocol.SnapshotStateFailed || c1After.Reason != "snapshot_operation_timed_out" {
		t.Fatalf("expected stalled child failed/snapshot_operation_timed_out, got %+v", c1After)
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+c1.Operation.ID, "", nil)
	c1Op := decode[protocol.Operation](t, st, raw, 200)
	if c1Op.State != "failed" || c1Op.Error != "snapshot_operation_timed_out" {
		t.Fatalf("expected stalled child op failed, got %+v", c1Op)
	}

	// Now start a stalled restore from P1 -> blocks DELETE P1 (409), then advance past AbandonAtMS -> GC releases restore pin!
	cloneSpec := spec(n.ID, "stalled-clone")
	cloneSpec.FromSnapshotID = p1.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "stall-restore-1", cloneSpec)
	rOp := decode[protocol.Operation](t, st, raw, 202)
	st, _ = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+p1.SnapshotID, "", nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 while restore active, got %d", st)
	}
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+rOp.ID, "", nil)
	rOpAfter := decode[protocol.Operation](t, st, raw, 200)
	if rOpAfter.State != "failed" || rOpAfter.Error != "snapshot_operation_timed_out" {
		t.Fatalf("expected stalled restore failed/snapshot_operation_timed_out, got %+v", rOpAfter)
	}
	// After both stalled child export & stalled restore timed out, DELETE P1 succeeds!
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+p1.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)
}

func TestSnapshotInFlightLocalPutAfterCancelZeroOrphans(t *testing.T) {
	// P1-2: Real HTTP PUT to LocalStore paused right before final Rename;
	// cancel operation + run GC -> release PUT -> run GC -> ZERO orphans in store
	// and shared referenced chunk remains 100% readable!
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.deleteSafetyMargin = 1 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "inflight-box", f.alice, "inflight-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-if1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	prefix, _ := mgr.chunkKeyPrefix("poc")
	// P2-5: Create a live ready snapshot holding a shared chunk so we assert GC never damages live shared chunks.
	sharedPayload := []byte("live-shared-chunk-bytes")
	sharedSum := sha256.Sum256(sharedPayload)
	sharedDigest := hex.EncodeToString(sharedSum[:])
	sharedKey := prefix + sharedDigest
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "inflight-live-shared", protocol.SnapshotCreateRequest{Name: "live-shared"})
	liveResp := decode[snapshotCreateResponse](t, st, raw, 202)
	stOLive, openLive, rawOLive, _ := openAttemptViaNode(t, f, nodeClient, liveResp.Operation.ID)
	if stOLive != 200 {
		t.Fatalf("open live-shared failed: %d %s", stOLive, string(rawOLive))
	}
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, liveResp.Operation.ID, sharedKey, int64(len(sharedPayload))); psSt != 200 {
		t.Fatalf("presign shared chunk failed: %d %s", psSt, string(psBody))
	}
	sharedPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(sharedKey))
	_ = os.MkdirAll(filepath.Dir(sharedPath), 0700)
	_ = os.WriteFile(sharedPath, sharedPayload, 0600)
	liveSharedChunks := []protocol.SnapshotChunkRef{{ChunkKey: sharedKey, CipherSHA256: sharedDigest, PlainSHA256: strings.Repeat("c", 64), SizeBytes: int64(len(sharedPayload))}}
	liveSharedRes := stageManifestViaNode(t, f, nodeClient, liveResp.Operation.ID, openLive, -1, liveSharedChunks)
	mustCommitAttemptViaNode(t, f, nodeClient, liveResp.Operation.ID, openLive, liveSharedRes)

	payload := []byte("in-flight-cancelled-upload-bytes")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	ck := prefix + digest

	// Create snapshot op and presign both ck AND sharedKey to get real /v1/snapshot-objects/obj/ PUT URL.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "inflight-snap-1", protocol.SnapshotCreateRequest{Name: "cancelled-mid-put"})
	resp := decode[snapshotCreateResponse](t, st, raw, 202)
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, sharedKey, int64(len(sharedPayload))); psSt != 200 {
		t.Fatalf("presign sharedKey on cancelled op failed: %d %s", psSt, string(psBody))
	}
	psSt, psRaw := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, ck, int64(len(payload)))
	if psSt != 200 {
		t.Fatalf("presign failed: %d %s", psSt, string(psRaw))
	}
	var psResp struct {
		Chunks []protocol.SnapshotPresignedURL `json:"chunks"`
	}
	if err := json.Unmarshal(psRaw, &psResp); err != nil || len(psResp.Chunks) != 1 {
		t.Fatalf("bad presign resp: %s", string(psRaw))
	}
	putU, err := url.Parse(psResp.Chunks[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	baseU, _ := url.Parse(f.http.URL)
	putU.Scheme = baseU.Scheme
	putU.Host = baseU.Host

	// Hook LocalStore.BeforeCommit to pause the real HTTP PUT right before Rename!
	enteredCommit := make(chan struct{})
	releaseCommit := make(chan struct{})
	mgr.localStore.BeforeCommit = func(_ context.Context, key string) {
		if key == ck {
			close(enteredCommit)
			<-releaseCommit
		}
	}

	putStatus := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, putU.String(), bytes.NewReader(payload))
		r, err := nodeClient.Do(req)
		if err != nil {
			putStatus <- -1
			return
		}
		_ = r.Body.Close()
		putStatus <- r.StatusCode
	}()
	<-enteredCommit

	// Cancel operation while PUT is paused right before Rename!
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		return mgr.CancelOperation(tx, resp.Operation)
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	// Run GC immediately (before URL expires + safety margin): candidate MUST stay tracked!
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Now advance clock past URL expiry + safety margin, start GC (which waits on LocalStore per-key lock),
	// then release the paused PUT -> PUT renames, GC immediately removes it!
	advanceNow(15 * time.Minute)
	gcDone := make(chan error, 1)
	go func() { gcDone <- mgr.runGCOnce(context.Background()) }()
	time.Sleep(40 * time.Millisecond)
	close(releaseCommit)

	if code := <-putStatus; code != http.StatusNoContent {
		t.Fatalf("paused PUT status=%d want 204", code)
	}
	if err := <-gcDone; err != nil {
		t.Fatalf("GC after in-flight PUT failed: %v", err)
	}
	// Run one more GC pass to confirm clean convergence -> ZERO orphan file on disk!
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(ck))); !os.IsNotExist(err) {
		t.Fatalf("orphan chunk survived cancel + in-flight PUT + GC: %v", err)
	}
	// P2-5: Shared chunk referenced by live snapshot MUST remain intact and readable!
	if got, err := os.ReadFile(sharedPath); err != nil || !bytes.Equal(got, sharedPayload) {
		t.Fatalf("live shared chunk damaged after cancelled op GC: %q err=%v", string(got), err)
	}
}

func TestSnapshotRetrySameOperationReplacesReservationAndNonEmptyToEmpty(t *testing.T) {
	// P2-1: Under a 1 MiB storage cap:
	// (a) Attempt 1 opens and presigns 600 KiB, then interrupts.
	// (b) Attempt 2 opens on the SAME operation -> atomically replaces old 600 KiB
	//     reservation (0 KiB) so presigning a DIFFERENT 600 KiB + 400 KiB succeeds
	//     (1000 KiB <= 1 MiB, zero 600+600=1200 KiB double-count!), while a concurrent
	//     second operation sees the exact remaining 24 KiB budget.
	// (c) Attempt 3 opens on the SAME operation after non-empty staged pages and
	//     registers an empty 0-chunk tree -> settles cleanly as 0-chunk ready snapshot!
	f, mgr := newSnapshotFixture(t, "operator", 10, 1) // 1 MiB = 1024 KiB cap
	n, nodeClient := f.readyNode()
	box1 := f.create(n, "retry-b1", f.alice, "retry-b1-key")
	box2 := f.create(n, "retry-b2", f.alice, "retry-b2-key")
	for _, op := range []protocol.Operation{box1, box2} {
		st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: op.ID,
				State:       "succeeded",
				Runtime:     protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-" + op.SandboxID},
			}},
		})
		decode[map[string]bool](t, st, raw, 200)
	}

	st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "retry-op-1", protocol.SnapshotCreateRequest{Name: "retryable"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	// Attempt 1: open -> presign 600 KiB -> upload manifest & register 1 page -> interrupt!
	stOA1, openA1, rawOA1, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	if stOA1 != 200 {
		t.Fatalf("attempt 1 open failed: %d %s", stOA1, string(rawOA1))
	}
	dA := strings.Repeat("1", 64)
	if st, body := presignChunkViaNode(t, f, nodeClient, s1.Operation.ID, prefix+dA, 600<<10); st != 200 {
		t.Fatalf("attempt 1 presign 600 KiB failed: %d %s", st, string(body))
	}
	_ = stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, openA1, -1, []protocol.SnapshotChunkRef{{ChunkKey: prefix + dA, CipherSHA256: dA, PlainSHA256: strings.Repeat("9", 64), SizeBytes: 600 << 10}})

	// Attempt 2: fresh "open" on SAME op replaces 600 KiB reservation with 0!
	if st, body, _ := sessionCallViaNode(t, f, nodeClient, s1.Operation.ID, map[string]any{"action": "open"}); st != 200 {
		t.Fatalf("attempt 2 open failed: %d %s", st, string(body))
	}
	dB := strings.Repeat("2", 64)
	dC := strings.Repeat("3", 64)
	// Presign DIFFERENT 600 KiB chunk + 400 KiB chunk = 1000 KiB <= 1024 KiB!
	if st, body := presignChunkViaNode(t, f, nodeClient, s1.Operation.ID, prefix+dB, 600<<10); st != 200 {
		t.Fatalf("attempt 2 presign 600 KiB failed (stale reservation leaked?): %d %s", st, string(body))
	}
	if st, body := presignChunkViaNode(t, f, nodeClient, s1.Operation.ID, prefix+dC, 400<<10); st != 200 {
		t.Fatalf("attempt 2 presign +400 KiB failed (total 1000 KiB <= 1 MiB): %d %s", st, string(body))
	}

	// Concurrent second op on box2 tries to presign 100 KiB (1000+100 > 1024 KiB) -> MUST fail 409!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box2.SandboxID+"/snapshots", "retry-op-2", protocol.SnapshotCreateRequest{Name: "concurrent"})
	s2 := decode[snapshotCreateResponse](t, st, raw, 202)
	if st, _ := presignChunkViaNode(t, f, nodeClient, s2.Operation.ID, prefix+strings.Repeat("4", 64), 100<<10); st != http.StatusConflict {
		t.Fatalf("expected 409 for concurrent op exceeding remaining 24 KiB, got %d", st)
	}

	// Attempt 3: SAME op retries after workspace became empty -> open + upload manifest + register_chunks(total=0) + report 0 bytes!
	stOA3, openA3, rawOA3, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	if stOA3 != 200 {
		t.Fatalf("attempt 3 open failed: %d %s", stOA3, string(rawOA3))
	}
	emptyRes := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, openA3, 0, nil)
	emptyManifestSHA := emptyRes.ManifestSHA256
	mustCommitAttemptViaNode(t, f, nodeClient, s1.Operation.ID, openA3, emptyRes)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s1.SnapshotID, "", nil)
	finalSnap := decode[protocol.Snapshot](t, st, raw, 200)
	if finalSnap.State != protocol.SnapshotStateReady || finalSnap.ChunkCount != 0 || finalSnap.ManifestSHA256 != emptyManifestSHA {
		t.Fatalf("non-empty->empty retry failed: %+v", finalSnap)
	}
}

func TestSnapshotCloseRealGCLoopDeterministicSync(t *testing.T) {
	// P2-3: Drive the REAL mgr.gcLoop goroutine via controllable gcTickCh with
	// 3 synchronization points (entered I/O -> Close() cancels ctx -> Close()
	// returns only AFTER gcLoop exited and closed mgr.gcDone).
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	// Stop the initial default ticker goroutine cleanly, then restart gcLoop with controllable tick channel.
	mgr.gcCancel()
	mgr.gcWG.Wait()

	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	mgr.gcGracePeriod = 1 * time.Minute

	prefix, _ := mgr.chunkKeyPrefix("poc")
	d := strings.Repeat("c", 64)
	key := prefix + d
	expiredMS := now.Add(-10 * time.Minute).UnixMilli()
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec(sqlInsertOrphanSnapshotChunk, key, "poc", d, int64(10), expiredMS, expiredMS)
		return err
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	enteredIO := make(chan struct{})
	ioCancelled := make(chan struct{})
	releaseIO := make(chan struct{})
	origStore := mgr.store
	mgr.store = &hookObjectStore{
		inner: origStore,
		onDelete: func(ctx context.Context, k string) error {
			if k == key {
				close(enteredIO)
				<-ctx.Done()
				close(ioCancelled)
				<-releaseIO
				return ctx.Err()
			}
			return origStore.DeleteObject(ctx, k)
		},
	}

	tickCh := make(chan time.Time, 1)
	gcCtx, gcCancel := context.WithCancel(context.Background())
	mgr.gcCtx = gcCtx
	mgr.gcCancel = gcCancel
	mgr.gcTickCh = tickCh
	mgr.gcDone = make(chan struct{})
	mgr.closeMu = sync.Once{}
	mgr.gcWG.Add(1)
	go mgr.gcLoop(gcCtx)

	// Trigger real gcLoop tick -> wait until real gcLoop enters store.DeleteObject.
	tickCh <- now
	select {
	case <-enteredIO:
	case <-time.After(2 * time.Second):
		t.Fatal("real gcLoop never entered store.DeleteObject")
	}

	// Start Close() -> must cancel ctx AND stay blocked until gcLoop exits!
	closeDone := make(chan error, 1)
	go func() { closeDone <- mgr.Close() }()

	select {
	case <-ioCancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() did not cancel real gcLoop context")
	}
	select {
	case err := <-closeDone:
		t.Fatalf("Close() returned prematurely before real gcLoop exited I/O: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// Release I/O -> Close() returns and mgr.gcDone MUST already be closed synchronously!
	close(releaseIO)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close() timed out after releasing I/O")
	}
	select {
	case <-mgr.gcDone:
	default:
		t.Fatal("mgr.gcDone was NOT closed before Close() returned (defer ordering bug)")
	}
}

func TestSnapshotAttemptManifestIsolationDelayedOldPut(t *testing.T) {
	// P0-1: Delayed Manifest PUT from superseded Attempt A MUST NOT overwrite
	// winning Attempt B's manifest! Each attempt receives an exclusive non-overwriting
	// manifest key (<prefix>/manifests/<scope>/<snapshot_id>/<attempt_id>.json).
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.deleteSafetyMargin = 1 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "att-iso-box", f.alice, "att-iso-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-ai1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// Start snapshot operation.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "att-iso-snap-1", protocol.SnapshotCreateRequest{Name: "race-manifest"})
	resp := decode[snapshotCreateResponse](t, st, raw, 202)
	stGet, rawGet := f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
	snapObj := decode[protocol.Snapshot](t, stGet, rawGet, 200)

	// Attempt A opens and obtains attempt-A exclusive manifest URL.
	stA, openA, rawA, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stA != 200 || openA.ManifestURL == nil || openA.ManifestKey == "" {
		t.Fatalf("attempt A open failed: %d %s", stA, string(rawA))
	}
	rewriteLocalURL := func(rawU string) string {
		u, err := url.Parse(rawU)
		if err != nil {
			t.Fatal(err)
		}
		base, _ := url.Parse(f.http.URL)
		u.Scheme = base.Scheme
		u.Host = base.Host
		return u.String()
	}

	// Pause Attempt A's Manifest HTTP PUT inside LocalStore.BeforeCommit!
	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	mgr.localStore.BeforeCommit = func(_ context.Context, key string) {
		if key == openA.ManifestKey {
			close(enteredA)
			<-releaseA
		}
	}
	putADone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, rewriteLocalURL(openA.ManifestURL.URL), bytes.NewReader([]byte(`{"stale":"attempt-A-payload"}`)))
		r, err := nodeClient.Do(req)
		if err != nil {
			putADone <- -1
			return
		}
		_ = r.Body.Close()
		putADone <- r.StatusCode
	}()
	<-enteredA

	// While Attempt A's Manifest PUT is paused, Attempt B opens, exports real tree B,
	// uploads to Attempt B's exclusive manifest URL, registers chunks, and commits READY!
	stB, openB, rawB, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stB != 200 || openB.ManifestURL == nil || openB.ManifestKey == "" {
		t.Fatalf("attempt B open failed: %d %s", stB, string(rawB))
	}
	if openB.AttemptID == openA.AttemptID || openB.ManifestKey == openA.ManifestKey {
		t.Fatalf("attempts shared manifest key: A=%s B=%s", openA.ManifestKey, openB.ManifestKey)
	}
	expB, err := snapshot.Export(context.Background(), snapshot.ExportParams{
		Snapshot:         snapObj,
		DEK:              openB.DEKBundle.Primary,
		ProjectScopeHMAC: openB.ProjectScopeHMAC,
		ChunkPrefix:      openB.ChunkPrefix,
		UploadChunk: func(_ context.Context, chunkKey string, cipherBlob []byte) error {
			psSt, psRaw := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, chunkKey, int64(len(cipherBlob)))
			if psSt != 200 {
				return fmt.Errorf("presign B failed: %d %s", psSt, string(psRaw))
			}
			var psResp struct {
				Chunks []protocol.SnapshotPresignedURL `json:"chunks"`
			}
			_ = json.Unmarshal(psRaw, &psResp)
			req, _ := http.NewRequest(http.MethodPut, rewriteLocalURL(psResp.Chunks[0].URL), bytes.NewReader(cipherBlob))
			r, err := nodeClient.Do(req)
			if err != nil {
				return err
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusNoContent {
				return fmt.Errorf("chunk PUT B status=%d", r.StatusCode)
			}
			return nil
		},
		UploadManifest: func(_ context.Context, rawManifest []byte) error {
			req, _ := http.NewRequest(http.MethodPut, rewriteLocalURL(openB.ManifestURL.URL), bytes.NewReader(rawManifest))
			r, err := nodeClient.Do(req)
			if err != nil {
				return err
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusNoContent {
				return fmt.Errorf("manifest PUT B status=%d", r.StatusCode)
			}
			return nil
		},
	}, func(_ context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		data := []byte("attempt-B-winning-tree-content")
		return emit(protocol.SnapshotEntry{Path: "winner.txt", Type: "file", Mode: 0644, Size: int64(len(data)), ModTimeNS: 1700000000000000000}, bytes.NewReader(data))
	})
	if err != nil {
		t.Fatalf("attempt B export failed: %v", err)
	}
	if regSt, regRaw, _ := sessionCallViaNode(t, f, nodeClient, resp.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": expB.ManifestSHA256,
		"page":            0,
		"total_chunks":    len(expB.Chunks),
		"chunks":          expB.Chunks,
	}); regSt != 200 {
		t.Fatalf("attempt B register_chunks failed: %d %s", regSt, string(regRaw))
	}
	mustCommitAttemptViaNode(t, f, nodeClient, resp.Operation.ID, openB, &protocol.SnapshotOperationResult{
		SnapshotID:      resp.SnapshotID,
		ManifestSHA256:  expB.ManifestSHA256,
		PlainTreeSHA256: expB.PlainTreeSHA256,
		LogicalBytes:    expB.LogicalBytes,
		StoredBytes:     expB.StoredBytes,
	})

	// NOW release Attempt A's delayed Manifest PUT AFTER Attempt B is already READY!
	close(releaseA)
	if code := <-putADone; code != http.StatusNoContent {
		t.Fatalf("delayed Attempt A PUT status=%d want 204", code)
	}

	// Restart control plane to verify winning manifest key persistence across restarts!
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr = f.s.snapshots.(*snapshotManagerImpl)
	mgr.deleteSafetyMargin = 1 * time.Minute

	// Verify restore uses Attempt B's untouched winning manifest and recovers winner.txt!
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
	readySnap := decode[protocol.Snapshot](t, st, raw, 200)
	if readySnap.State != protocol.SnapshotStateReady || readySnap.ManifestSHA256 != expB.ManifestSHA256 {
		t.Fatalf("unexpected ready snapshot: %+v", readySnap)
	}
	cloneSpec := spec(n.ID, "verify-winner-b")
	cloneSpec.FromSnapshotID = readySnap.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "verify-winner-b-1", cloneSpec)
	rOp := decode[protocol.Operation](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, st, raw, 200)
	var rTicket *protocol.SnapshotTransferTicket
	for _, cmd := range desired.Commands {
		if cmd.Operation.ID == rOp.ID {
			rTicket = cmd.SnapshotTicket
		}
	}
	if rTicket == nil || rTicket.ManifestURL == nil {
		t.Fatalf("missing restore ticket after restart")
	}
	if !strings.Contains(rTicket.ManifestURL.URL, openB.AttemptID+".json") {
		t.Fatalf("restore ticket did not point to winning Attempt B manifest: %s", rTicket.ManifestURL.URL)
	}
	// Download via real HTTP presigned URL and run full snapshot.Restore!
	var gotWinner string
	if err := snapshot.Restore(context.Background(), snapshot.RestoreParams{
		Snapshot:         readySnap,
		ControlPublicKey: f.s.grantKey.Public().(ed25519.PublicKey),
		DEKs:             openB.DEKBundle,
		DownloadManifest: func(context.Context) ([]byte, error) {
			r, err := nodeClient.Get(rewriteLocalURL(rTicket.ManifestURL.URL))
			if err != nil {
				return nil, err
			}
			defer r.Body.Close()
			if r.StatusCode != 200 {
				return nil, fmt.Errorf("status %d", r.StatusCode)
			}
			return io.ReadAll(r.Body)
		},
		DownloadChunk: func(_ context.Context, chunkKey string) ([]byte, error) {
			return os.ReadFile(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(chunkKey)))
		},
	}, func(_ context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		for _, e := range entries {
			if e.Path == "winner.txt" {
				rc, err := open(e)
				if err != nil {
					return err
				}
				b, rerr := io.ReadAll(rc)
				_ = rc.Close()
				if rerr != nil {
					return rerr
				}
				gotWinner = string(b)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("full restore after delayed Attempt A PUT failed: %v", err)
	}
	if gotWinner != "attempt-B-winning-tree-content" {
		t.Fatalf("restored content=%q want %q", gotWinner, "attempt-B-winning-tree-content")
	}

	// Advance clock past Attempt A's URL expiry + safety margin and run GC:
	// Attempt A's stale manifest MUST be deleted while Attempt B's winning manifest MUST survive!
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openA.ManifestKey))); !os.IsNotExist(err) {
		t.Fatalf("superseded Attempt A manifest was not GC'd: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openB.ManifestKey))); err != nil {
		t.Fatalf("winning Attempt B manifest was wrongly deleted by GC: %v", err)
	}

	// Reverse order: Attempt 1 wins immediately, then Attempt 2 cannot supersede a ready snapshot;
	// also verify remote store PresignPut receives distinct attempt-scoped keys!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "att-iso-rev-1", protocol.SnapshotCreateRequest{Name: "reverse-order"})
	revResp := decode[snapshotCreateResponse](t, st, raw, 202)
	var presignedKeys []string
	origStore := mgr.store
	mgr.store = &recordingStore{inner: origStore, onPresignPut: func(k string) { presignedKeys = append(presignedKeys, k) }}
	stR1, openR1, rawR1, sessR1 := openAttemptViaNode(t, f, nodeClient, revResp.Operation.ID)
	if stR1 != 200 {
		t.Fatalf("rev attempt 1 open failed: %d %s", stR1, string(rawR1))
	}
	revRes := stageManifestViaNode(t, f, nodeClient, revResp.Operation.ID, openR1, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, revResp.Operation.ID, openR1, revRes)
	// Attempting another open on the already-completed session must be rejected (403/409).
	bodyOpen, _ := json.Marshal(map[string]string{"action": "open"})
	reqLate, _ := http.NewRequest(http.MethodPut, sessR1, bytes.NewReader(bodyOpen))
	respLate, err := nodeClient.Do(reqLate)
	if err != nil {
		t.Fatal(err)
	}
	_ = respLate.Body.Close()
	if respLate.StatusCode < 400 {
		t.Fatalf("expected late open after Attempt 1 won to fail, got %d", respLate.StatusCode)
	}
	mgr.store = origStore
	foundR1Key := false
	for _, k := range presignedKeys {
		if k == openR1.ManifestKey {
			foundR1Key = true
		}
	}
	if !foundR1Key {
		t.Fatalf("remote store did not receive attempt-scoped manifest key %s in %v", openR1.ManifestKey, presignedKeys)
	}
}

type recordingStore struct {
	inner        snapshot.ObjectStore
	onPresignPut func(key string)
}

func (r *recordingStore) Prefix() string { return r.inner.Prefix() }
func (r *recordingStore) PresignPut(baseURL, objectKey string, now time.Time, ttl time.Duration, maxBytes int64) (protocol.SnapshotPresignedURL, error) {
	if r.onPresignPut != nil {
		r.onPresignPut(objectKey)
	}
	return r.inner.PresignPut(baseURL, objectKey, now, ttl, maxBytes)
}
func (r *recordingStore) PresignGet(baseURL, objectKey string, now time.Time, ttl time.Duration) (protocol.SnapshotPresignedURL, error) {
	return r.inner.PresignGet(baseURL, objectKey, now, ttl)
}
func (r *recordingStore) DeleteObject(ctx context.Context, key string) error {
	return r.inner.DeleteObject(ctx, key)
}
func (r *recordingStore) ReadObject(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	return r.inner.ReadObject(ctx, key, maxBytes)
}

func TestSnapshotRestoreTimeoutReleasesPendingRunQuotaOnly(t *testing.T) {
	// P1-1: Under a tight tenant quota (exact 1 remaining active sandbox slot):
	// (1) Never-dispatched restore times out -> GC MUST release pending quota_reservations,
	//     mark provisioning sandbox failed/deleted, allow next normal sandbox create (202),
	//     and repeated GC must remain idempotent.
	// (2) Dispatched restore that reports "unknown" times out -> GC releases restore pin &
	//     fails op, but MUST NOT blindly release active running host quota!
	f, _ := newSnapshotFixture(t, "operator", 10, 10)
	// Activate real tenantDirectory quota enforcement with MaxActiveSandboxes=2
	// (srcOp uses slot 1 -> EXACTLY 1 remaining active slot for restore R1!).
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.cfg.DefaultQuota = protocol.QuotaSpec{
		MaxActiveSandboxes: 2,
		MaxActiveVCPU:      4,
		MaxActiveMemoryMiB: 4096,
		MaxDiskGiB:         16,
	}
	f.start()
	f.alice = f.login("alice")
	mgr := f.s.snapshots.(*snapshotManagerImpl)
	if _, ok := f.s.tenant.(*tenantDirectory); !ok {
		t.Fatalf("expected real *tenantDirectory, got %T", f.s.tenant)
	}
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.opAbandonTimeout = 10 * time.Minute

	n, nodeClient := f.readyNode()
	srcOp := f.create(n, "quota-src", f.alice, "quota-src-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: srcOp.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: srcOp.SandboxID, State: "running", Ready: true, BootID: "boot-qs1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// Create ready snapshot S1 from srcOp.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+srcOp.SandboxID+"/snapshots", "qs-snap-1", protocol.SnapshotCreateRequest{Name: "base"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	stOS1, openS1, rawOS1, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	if stOS1 != 200 {
		t.Fatalf("open s1 failed: %d %s", stOS1, string(rawOS1))
	}
	s1Res := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, openS1, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, s1.Operation.ID, openS1, s1Res)

	// Part 1: Create restore sandbox R1 (consumes slot 2/2); node NEVER polls commands!
	r1Spec := spec(n.ID, "restore-undispatched")
	r1Spec.FromSnapshotID = s1.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "restore-undisp-1", r1Spec)
	r1Op := decode[protocol.Operation](t, st, raw, 202)

	// While R1 holds slot 2/2, another normal create MUST be blocked with 409 quota_exceeded.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "blocked-by-r1", spec(n.ID, "blocked-box"))
	if st != http.StatusConflict || !strings.Contains(string(raw), "quota_exceeded") {
		t.Fatalf("expected 409 quota_exceeded while R1 holds last slot, got %d %s", st, string(raw))
	}

	// Advance clock past AbandonAtMS and run GC -> R1 pending quota MUST be released!
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Idempotent second GC pass must not fail.
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	var qState string
	if err := f.s.store.db.QueryRow("SELECT state FROM quota_reservations WHERE sandbox_id=$1", r1Op.SandboxID).Scan(&qState); err != nil {
		t.Fatalf("query quota_reservations for R1: %v", err)
	}
	if qState != "released" {
		t.Fatalf("undispatched restore quota_reservations state=%q want released", qState)
	}
	r1Box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", r1Op.SandboxID)
	if err != nil {
		t.Fatalf("load R1 sandbox: %v", err)
	}
	if r1Box.Desired != "deleted" || r1Box.Observed != "failed" {
		t.Fatalf("undispatched timed-out restore sandbox not cleaned: desired=%s observed=%s", r1Box.Desired, r1Box.Observed)
	}

	// Next normal sandbox create MUST succeed (202) now that R1's pending quota was released!
	// Create restore R2 in that reclaimed slot, dispatch it to node, report "unknown", then time out!
	r2Spec := spec(n.ID, "restore-dispatched-unknown")
	r2Spec.FromSnapshotID = s1.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "restore-disp-2", r2Spec)
	r2Op := decode[protocol.Operation](t, st, raw, 202)

	// Node fetches commands (sets DispatchedAtMS > 0) and reports "unknown"!
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	decode[protocol.Desired](t, st, raw, 200)
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: r2Op.ID,
			State:       "unknown",
			Error:       "NodeLostDuringRestore",
			Runtime:     protocol.RuntimeState{ID: r2Op.SandboxID, State: "unknown"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// Advance clock past AbandonAtMS and run GC:
	// R2 op fails & restore pin releases, BUT running host quota MUST STAY 'active'!
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var qState2 string
	if err := f.s.store.db.QueryRow("SELECT state FROM quota_reservations WHERE sandbox_id=$1", r2Op.SandboxID).Scan(&qState2); err != nil {
		t.Fatalf("query quota_reservations for R2: %v", err)
	}
	if qState2 != "active" {
		t.Fatalf("dispatched unknown restore quota was blindly released: state=%q want active", qState2)
	}
	// Restore pin MUST still be released so S1 can be deleted.
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+s1.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)
}

func TestSnapshotPollingWithoutProgressExpiresAndRealProgressRenews(t *testing.T) {
	// P1-2:
	// (a) Continuous polling (Transfer / GET commands) + "unknown" reports with ZERO data
	//     progress MUST NOT extend AbandonAtMS; once expired, Transfer/open/presign/register/
	//     serveRestoreKey/ResolveSnapshotResult all reject consistently EVEN BEFORE GC runs!
	// (b) Genuine data progress (new presign / new register page / advancing restore chunk offset)
	//     extends AbandonAtMS up to HardDeadlineMS without premature kill, and stops at HardDeadlineMS!
	f, mgr := newSnapshotFixture(t, "operator", 10, 10)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.opAbandonTimeout = 30 * time.Second
	mgr.opHardDeadline = 90 * time.Second
	mgr.deleteSafetyMargin = 5 * time.Second

	n, nodeClient := f.readyNode()
	box := f.create(n, "prog-box", f.alice, "prog-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	// (a) Export: continuous 5s polling + "unknown" reports with zero data progress -> expires at 30s!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "poll-stall-exp", protocol.SnapshotCreateRequest{Name: "poll-stall"})
	stallExp := decode[snapshotCreateResponse](t, st, raw, 202)
	stOpen, stallOpen, rawOpen, stallSessURL := openAttemptViaNode(t, f, nodeClient, stallExp.Operation.ID)
	if stOpen != 200 {
		t.Fatalf("open stallExp failed: %d %s", stOpen, string(rawOpen))
	}
	for step := 0; step < 5; step++ {
		advanceNow(5 * time.Second) // t = 5, 10, 15, 20, 25s
		st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
		desired := decode[protocol.Desired](t, st, raw, 200)
		foundCmd := false
		for _, c := range desired.Commands {
			if c.Operation.ID == stallExp.Operation.ID {
				foundCmd = true
			}
		}
		if !foundCmd {
			t.Fatalf("step %d (t=%ds): expected command still active before 30s", step, (step+1)*5)
		}
		st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: stallExp.Operation.ID,
				State:       "unknown",
				Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p1"},
			}},
		})
		decode[map[string]bool](t, st, raw, 200)
	}
	// Advance past 30s (t = 32s) WITHOUT running GC yet!
	advanceNow(7 * time.Second)
	// Late presign on existing session MUST be rejected (409 snapshot_operation_timed_out) BEFORE GC!
	psBody, _ := json.Marshal(map[string]any{"action": "presign", "attempt_id": stallOpen.AttemptID, "presign": []map[string]any{{"chunk_key": prefix + strings.Repeat("1", 64), "size_bytes": 100}}})
	reqPS, _ := http.NewRequest(http.MethodPut, stallSessURL, bytes.NewReader(psBody))
	respPS, err := nodeClient.Do(reqPS)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPS.Body.Close()
	if respPS.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on expired presign before GC, got %d", respPS.StatusCode)
	}
	// Late ResolveSnapshotResult BEFORE GC MUST also reject as snapshot_operation_timed_out!
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: stallExp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      stallExp.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+stallExp.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "snapshot_operation_timed_out" {
		t.Fatalf("expected stalled export failed/snapshot_operation_timed_out before GC, got %+v", got)
	}

	// (b) Export with genuine new-chunk progress every 20s survives past initial 30s up to 90s HardDeadlineMS,
	//     and completes cleanly at t=50s (2 chunks) while creating a ready snapshot for restore tests!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "prog-renew-exp", protocol.SnapshotCreateRequest{Name: "renewing"})
	renewExp := decode[snapshotCreateResponse](t, st, raw, 202)
	stORenew, openRenew, rawORenew, _ := openAttemptViaNode(t, f, nodeClient, renewExp.Operation.ID)
	if stORenew != 200 {
		t.Fatalf("open renewExp failed: %d %s", stORenew, string(rawORenew))
	}
	advanceNow(20 * time.Second) // t=20s (<30s): presign NEW chunk 1 -> extends AbandonAtMS to 50s!
	d1, d2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, renewExp.Operation.ID, prefix+d1, 64); psSt != 200 {
		t.Fatalf("t=20s presign chunk 1 failed: %d %s", psSt, string(psRaw))
	}
	advanceNow(20 * time.Second) // t=40s (> initial 30s, < extended 50s): presign NEW chunk 2 -> extends to 70s!
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, renewExp.Operation.ID, prefix+d2, 64); psSt != 200 {
		t.Fatalf("t=40s presign chunk 2 failed (real progress should have renewed!): %d %s", psSt, string(psRaw))
	}
	renewChunks := []protocol.SnapshotChunkRef{
		{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("1", 64), SizeBytes: 64},
		{ChunkKey: prefix + d2, CipherSHA256: d2, PlainSHA256: strings.Repeat("2", 64), SizeBytes: 64},
	}
	renewRes := stageManifestViaNode(t, f, nodeClient, renewExp.Operation.ID, openRenew, -1, renewChunks)
	mustCommitAttemptViaNode(t, f, nodeClient, renewExp.Operation.ID, openRenew, renewRes)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+renewExp.SnapshotID, "", nil)
	readySnap := decode[protocol.Snapshot](t, st, raw, 200)
	if readySnap.State != protocol.SnapshotStateReady {
		t.Fatalf("renewing export did not reach ready: %+v", readySnap)
	}

	// (c) Restore: continuous 5s polling with ZERO chunk-page progress expires at 30s and Transfer cancels it BEFORE GC!
	rStallSpec := spec(n.ID, "restore-poll-stall")
	rStallSpec.FromSnapshotID = readySnap.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "restore-poll-stall-1", rStallSpec)
	rStallOp := decode[protocol.Operation](t, st, raw, 202)
	for step := 0; step < 5; step++ {
		advanceNow(5 * time.Second)
		st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
		decode[protocol.Desired](t, st, raw, 200)
	}
	advanceNow(7 * time.Second) // t=32s > 30s AbandonAtMS!
	// Next GET /v1/nodes/self/commands hits Transfer() -> rejects expired restore immediately BEFORE GC!
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	desiredAfter := decode[protocol.Desired](t, st, raw, 200)
	for _, c := range desiredAfter.Commands {
		if c.Operation.ID == rStallOp.ID {
			t.Fatalf("expired restore command was still dispatched after 30s polling without progress")
		}
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+rStallOp.ID, "", nil)
	rStallOpAfter := decode[protocol.Operation](t, st, raw, 200)
	if rStallOpAfter.State != "failed" || rStallOpAfter.Error != "snapshot_operation_timed_out" {
		t.Fatalf("expected expired restore rejected by Transfer to settle via unified timeout as failed/snapshot_operation_timed_out, got %+v", rStallOpAfter)
	}

	// (d) Restore with real advancing chunk-page progress (offset 0 -> offset 1) renews past 30s,
	//     but stops renewing once HardDeadlineMS (90s) is exceeded!
	rProgSpec := spec(n.ID, "restore-real-progress")
	rProgSpec.FromSnapshotID = readySnap.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "restore-real-prog-1", rProgSpec)
	rProgOp := decode[protocol.Operation](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	desiredProg := decode[protocol.Desired](t, st, raw, 200)
	var keyURL string
	for _, c := range desiredProg.Commands {
		if c.Operation.ID == rProgOp.ID && c.SnapshotTicket != nil {
			for _, ch := range c.SnapshotTicket.Chunks {
				if ch.ChunkKey == snapshotKeyChunkKey {
					keyURL = ch.URL
				}
			}
		}
	}
	if keyURL == "" {
		t.Fatal("missing restore keyURL")
	}
	rewriteURL := func(rawU string, extra map[string]string) string {
		u, _ := url.Parse(rawU)
		base, _ := url.Parse(f.http.URL)
		u.Scheme, u.Host = base.Scheme, base.Host
		q := u.Query()
		for k, v := range extra {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	advanceNow(20 * time.Second) // t=20s: fetch offset=0 -> extends AbandonAtMS to 50s!
	resp0, err := nodeClient.Get(rewriteURL(keyURL, map[string]string{"chunks": "1", "offset": "0", "limit": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp0.Body.Close()
	if resp0.StatusCode != 200 {
		t.Fatalf("restore offset=0 status=%d want 200", resp0.StatusCode)
	}
	advanceNow(20 * time.Second) // t=40s (>30s, <50s): fetch offset=1 -> extends AbandonAtMS to 70s!
	resp1, err := nodeClient.Get(rewriteURL(keyURL, map[string]string{"chunks": "1", "offset": "1", "limit": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != 200 {
		t.Fatalf("restore offset=1 after real progress status=%d want 200", resp1.StatusCode)
	}
	// Advance past HardDeadlineMS (90s) -> keyURL MUST reject (403)!
	advanceNow(60 * time.Second) // t=100s > 90s HardDeadlineMS
	respLate, err := nodeClient.Get(rewriteURL(keyURL, map[string]string{"chunks": "1", "offset": "1", "limit": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	_ = respLate.Body.Close()
	if respLate.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after HardDeadlineMS, got %d", respLate.StatusCode)
	}
}

func TestSnapshotZeroChunkStaleAttemptCannotCommitUnuploadedNewAttempt(t *testing.T) {
	// P0-1:
	// 1. Attempt A exports a real 0-chunk workspace (dir + 0-byte file), uploads Manifest A,
	//    registers page 0 (total_chunks=0); delay A's succeeded heartbeat.
	// 2. Attempt B calls open ONLY (does NOT upload Manifest B yet).
	// 3. A's late 0-chunk succeeded heartbeat arrives -> MUST be rejected/ignored WITHOUT
	//    marking snapshot ready AND WITHOUT killing active Attempt B!
	// 4. B fails register_chunks if manifest not uploaded or digest mismatched.
	// 5. B uploads real 0-chunk Manifest B, registers page 0, commits ready!
	// 6. Restart control plane -> full snapshot.Restore recovers B's entries!
	// 7. Advance clock past A's URL expiry + GC -> A's manifest deleted, B's manifest survives ->
	//    second full snapshot.Restore after GC succeeds identically!
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.deleteSafetyMargin = 1 * time.Minute

	n, nodeClient := f.readyNode()
	opBox := f.create(n, "zero-race-box", f.alice, "zero-race-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opBox.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-zr1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "zero-race-snap-1", protocol.SnapshotCreateRequest{Name: "zero-race"})
	resp := decode[snapshotCreateResponse](t, st, raw, 202)
	stGet, rawGet := f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
	snapObj := decode[protocol.Snapshot](t, stGet, rawGet, 200)

	rewriteLocalURL := func(rawU string) string {
		u, err := url.Parse(rawU)
		if err != nil {
			t.Fatal(err)
		}
		base, _ := url.Parse(f.http.URL)
		u.Scheme, u.Host = base.Scheme, base.Host
		return u.String()
	}

	// Step 1: Attempt A exports real 0-chunk tree (dir "adir" + 0-byte file "adir/empty-a.txt"), uploads & registers page 0!
	stA, openA, rawA, _ := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stA != 200 {
		t.Fatalf("attempt A open failed: %d %s", stA, string(rawA))
	}
	expA, err := snapshot.Export(context.Background(), snapshot.ExportParams{
		Snapshot:         snapObj,
		DEK:              openA.DEKBundle.Primary,
		ProjectScopeHMAC: openA.ProjectScopeHMAC,
		ChunkPrefix:      openA.ChunkPrefix,
		UploadChunk: func(context.Context, string, []byte) error {
			return errors.New("unexpected chunk upload for 0-byte tree")
		},
		UploadManifest: func(_ context.Context, rawManifest []byte) error {
			req, _ := http.NewRequest(http.MethodPut, rewriteLocalURL(openA.ManifestURL.URL), bytes.NewReader(rawManifest))
			r, err := nodeClient.Do(req)
			if err != nil {
				return err
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusNoContent {
				return fmt.Errorf("manifest PUT A status=%d", r.StatusCode)
			}
			return nil
		},
	}, func(_ context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		if err := emit(protocol.SnapshotEntry{Path: "adir", Type: "dir", Mode: 0755, ModTimeNS: 1700000000000000000}, nil); err != nil {
			return err
		}
		return emit(protocol.SnapshotEntry{Path: "adir/empty-a.txt", Type: "file", Mode: 0644, Size: 0, ModTimeNS: 1700000000000000000}, bytes.NewReader(nil))
	})
	if err != nil {
		t.Fatalf("export A failed: %v", err)
	}
	if regSt, regRaw, _ := sessionCallViaNode(t, f, nodeClient, resp.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openA.AttemptID,
		"manifest_sha256": expA.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	}); regSt != 200 {
		t.Fatalf("attempt A register page 0 failed: %d %s", regSt, string(regRaw))
	}

	// Step 2: Attempt B opens ONLY (clears A's staged metadata, switches active attempt to B; Manifest B NOT uploaded yet!).
	stB, openB, rawB, sessURLB := openAttemptViaNode(t, f, nodeClient, resp.Operation.ID)
	if stB != 200 || openB.ManifestKey == openA.ManifestKey {
		t.Fatalf("attempt B open failed or collided: %d %s", stB, string(rawB))
	}

	// Step 3: Release A's late 0-chunk succeeded heartbeat!
	// MUST NOT mark snapshot ready AND MUST NOT fail/kill Attempt B!
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-zr1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp.SnapshotID,
				ManifestSHA256:  expA.ManifestSHA256,
				PlainTreeSHA256: expA.PlainTreeSHA256,
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
	snapMid := decode[protocol.Snapshot](t, st, raw, 200)
	if snapMid.State != protocol.SnapshotStateCreating {
		t.Fatalf("stale Attempt A heartbeat corrupted active Attempt B: state=%s reason=%q want creating", snapMid.State, snapMid.Reason)
	}

	// Step 4: Verify B cannot register before uploading Manifest B!
	regBeforeBody, _ := json.Marshal(map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": expA.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	})
	reqBefore, _ := http.NewRequest(http.MethodPut, sessURLB, bytes.NewReader(regBeforeBody))
	respBefore, err := nodeClient.Do(reqBefore)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBefore.Body.Close()
	if respBefore.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 manifest_not_uploaded before Manifest B upload, got %d", respBefore.StatusCode)
	}

	// Step 5: Attempt B exports real 0-chunk tree ("bdir" + "bdir/empty-b.txt"), uploads Manifest B, registers page 0, and commits READY!
	expB, err := snapshot.Export(context.Background(), snapshot.ExportParams{
		Snapshot:         snapObj,
		DEK:              openB.DEKBundle.Primary,
		ProjectScopeHMAC: openB.ProjectScopeHMAC,
		ChunkPrefix:      openB.ChunkPrefix,
		UploadChunk: func(context.Context, string, []byte) error {
			return errors.New("unexpected chunk upload for 0-byte tree B")
		},
		UploadManifest: func(_ context.Context, rawManifest []byte) error {
			req, _ := http.NewRequest(http.MethodPut, rewriteLocalURL(openB.ManifestURL.URL), bytes.NewReader(rawManifest))
			r, err := nodeClient.Do(req)
			if err != nil {
				return err
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusNoContent {
				return fmt.Errorf("manifest PUT B status=%d", r.StatusCode)
			}
			return nil
		},
	}, func(_ context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		if err := emit(protocol.SnapshotEntry{Path: "bdir", Type: "dir", Mode: 0755, ModTimeNS: 1700000000000000000}, nil); err != nil {
			return err
		}
		return emit(protocol.SnapshotEntry{Path: "bdir/empty-b.txt", Type: "file", Mode: 0644, Size: 0, ModTimeNS: 1700000000000000000}, bytes.NewReader(nil))
	})
	if err != nil {
		t.Fatalf("export B failed: %v", err)
	}
	// Wrong digest registration must be rejected with 409 manifest_digest_mismatch.
	wrongBody, _ := json.Marshal(map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": expA.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	})
	reqWrong, _ := http.NewRequest(http.MethodPut, sessURLB, bytes.NewReader(wrongBody))
	respWrong, err := nodeClient.Do(reqWrong)
	if err != nil {
		t.Fatal(err)
	}
	_ = respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 manifest_digest_mismatch for wrong manifest SHA, got %d", respWrong.StatusCode)
	}

	// Register B's real Manifest B on B's STILL-ALIVE session (proving A's stale heartbeat did NOT revoke B's session!).
	regBBody, _ := json.Marshal(map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": expB.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	})
	reqRegB, _ := http.NewRequest(http.MethodPut, sessURLB, bytes.NewReader(regBBody))
	respRegB, err := nodeClient.Do(reqRegB)
	if err != nil {
		t.Fatal(err)
	}
	_ = respRegB.Body.Close()
	if respRegB.StatusCode != http.StatusOK {
		t.Fatalf("Attempt B register_chunks failed (was B's session revoked?): status=%d", respRegB.StatusCode)
	}
	mustCommitAttemptViaNode(t, f, nodeClient, resp.Operation.ID, openB, &protocol.SnapshotOperationResult{
		SnapshotID:      resp.SnapshotID,
		ManifestSHA256:  expB.ManifestSHA256,
		PlainTreeSHA256: expB.PlainTreeSHA256,
		LogicalBytes:    0,
		StoredBytes:     0,
	})

	// Step 6: Restart control plane and restore B!
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr = f.s.snapshots.(*snapshotManagerImpl)
	mgr.deleteSafetyMargin = 1 * time.Minute

	verifyRestoreB := func(label, idem string) {
		t.Helper()
		st, raw := f.request(f.client, f.alice, "GET", "/v1/snapshots/"+resp.SnapshotID, "", nil)
		readySnap := decode[protocol.Snapshot](t, st, raw, 200)
		if readySnap.State != protocol.SnapshotStateReady || readySnap.ManifestSHA256 != expB.ManifestSHA256 {
			t.Fatalf("%s: unexpected ready snapshot: %+v", label, readySnap)
		}
		cs := spec(n.ID, "clone-"+label)
		cs.FromSnapshotID = readySnap.SnapshotID
		st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", idem, cs)
		rOp := decode[protocol.Operation](t, st, raw, 202)
		st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
		des := decode[protocol.Desired](t, st, raw, 200)
		var mURL string
		for _, c := range des.Commands {
			if c.Operation.ID == rOp.ID && c.SnapshotTicket != nil && c.SnapshotTicket.ManifestURL != nil {
				mURL = c.SnapshotTicket.ManifestURL.URL
			}
		}
		if mURL == "" {
			t.Fatalf("%s: missing restore manifest URL", label)
		}
		var paths []string
		if err := snapshot.Restore(context.Background(), snapshot.RestoreParams{
			Snapshot:         readySnap,
			ControlPublicKey: f.s.grantKey.Public().(ed25519.PublicKey),
			DEKs:             openB.DEKBundle,
			DownloadManifest: func(context.Context) ([]byte, error) {
				r, err := nodeClient.Get(rewriteLocalURL(mURL))
				if err != nil {
					return nil, err
				}
				defer r.Body.Close()
				if r.StatusCode != 200 {
					return nil, fmt.Errorf("status %d", r.StatusCode)
				}
				return io.ReadAll(r.Body)
			},
			DownloadChunk: func(context.Context, string) ([]byte, error) {
				return nil, errors.New("unexpected chunk download")
			},
		}, func(_ context.Context, entries []protocol.SnapshotEntry, _ func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
			for _, e := range entries {
				paths = append(paths, e.Path)
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: restore B failed: %v", label, err)
		}
		wantPaths := []string{"bdir", "bdir/empty-b.txt"}
		if !reflect.DeepEqual(paths, wantPaths) {
			t.Fatalf("%s: restored paths=%v want %v", label, paths, wantPaths)
		}
		// Release restore pin cleanly.
		st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: rOp.ID,
				State:       "succeeded",
				Runtime:     protocol.RuntimeState{ID: rOp.SandboxID, State: "running", Ready: true, BootID: "boot-" + label},
				Snapshot:    &protocol.SnapshotOperationResult{SnapshotID: readySnap.SnapshotID},
			}},
		})
		decode[map[string]bool](t, st, raw, 200)
	}

	verifyRestoreB("post-restart", "restore-b-restart-1")

	// Step 7: Advance past A's URL expiry + GC -> A's manifest deleted, B's manifest survives -> restore B AGAIN!
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openA.ManifestKey))); !os.IsNotExist(err) {
		t.Fatalf("superseded A manifest not GC'd: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openB.ManifestKey))); err != nil {
		t.Fatalf("winning B manifest damaged by GC: %v", err)
	}
	verifyRestoreB("post-gc", "restore-b-postgc-1")
}

func TestSnapshotRestoreTimeoutPollVsGCMatrix(t *testing.T) {
	// P1-1: Complete 6-case matrix for default-sizing restore across:
	//   States: never_dispatched | dispatched_still_pending | dispatched_unknown
	//   Triggers: poll_first (GET /v1/nodes/self/commands) | gc_first (runGCOnce)
	// Verifies identical quota_reservations, sandbox state, operation terminal state,
	// audit record, restore-pin release, and idempotent repeated GC across both triggers!
	type matrixCase struct {
		name      string
		dispatch  bool
		unknown   bool
		pollFirst bool
		wantQuota string
		wantBoxOb string
	}
	cases := []matrixCase{
		{"never_dispatched_poll_first", false, false, true, "released", "failed"},
		{"never_dispatched_gc_first", false, false, false, "released", "failed"},
		{"dispatched_pending_poll_first", true, false, true, "active", "provisioning"},
		{"dispatched_pending_gc_first", true, false, false, "active", "provisioning"},
		{"dispatched_unknown_poll_first", true, true, true, "active", "unknown"},
		{"dispatched_unknown_gc_first", true, true, false, "active", "unknown"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newSnapshotFixture(t, "operator", 10, 10)
			f.http.Close()
			if err := f.s.Close(); err != nil {
				t.Fatal(err)
			}
			f.cfg.DefaultQuota = protocol.QuotaSpec{
				MaxActiveSandboxes: 2,
				MaxActiveVCPU:      4,
				MaxActiveMemoryMiB: 4096,
				MaxDiskGiB:         16,
			}
			f.start()
			f.alice = f.login("alice")
			mgr := f.s.snapshots.(*snapshotManagerImpl)

			var nowMu sync.Mutex
			now := time.Now().UTC()
			advanceNow := func(d time.Duration) {
				nowMu.Lock()
				now = now.Add(d)
				nowMu.Unlock()
			}
			f.s.now = func() time.Time {
				nowMu.Lock()
				defer nowMu.Unlock()
				return now
			}
			mgr.opAbandonTimeout = 10 * time.Minute

			n, nodeClient := f.readyNode()
			srcOp := f.create(n, "m-src", f.alice, "m-src-idem-1")
			st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
				Results: []protocol.OperationResult{{
					OperationID: srcOp.ID,
					State:       "succeeded",
					Runtime:     protocol.RuntimeState{ID: srcOp.SandboxID, State: "running", Ready: true, BootID: "boot-ms1"},
				}},
			})
			decode[map[string]bool](t, st, raw, 200)

			st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+srcOp.SandboxID+"/snapshots", "m-snap-idem-1", protocol.SnapshotCreateRequest{Name: "m-base"})
			s1 := decode[snapshotCreateResponse](t, st, raw, 202)
			stO, open1, rawO, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
			if stO != 200 {
				t.Fatalf("open s1 failed: %d %s", stO, string(rawO))
			}
			s1Res := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, open1, 0, nil)
			mustCommitAttemptViaNode(t, f, nodeClient, s1.Operation.ID, open1, s1Res)

			// Default-sizing restore takes slot 2/2.
			rSpec := spec(n.ID, "m-restore")
			rSpec.FromSnapshotID = s1.SnapshotID
			st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "m-restore-1", rSpec)
			rOp := decode[protocol.Operation](t, st, raw, 202)

			if tc.dispatch {
				// Node polls commands -> sets DispatchedAtMS > 0 while DB op.State stays "pending"!
				st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
				des := decode[protocol.Desired](t, st, raw, 200)
				if len(des.Commands) != 1 || des.Commands[0].Operation.ID != rOp.ID {
					t.Fatalf("expected dispatched restore command, got %+v", des.Commands)
				}
			}
			if tc.unknown {
				st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
					Results: []protocol.OperationResult{{
						OperationID: rOp.ID,
						State:       "unknown",
						Error:       "NodeLost",
						Runtime:     protocol.RuntimeState{ID: rOp.SandboxID, State: "unknown"},
					}},
				})
				decode[map[string]bool](t, st, raw, 200)
			}

			// Advance past AbandonAtMS.
			advanceNow(15 * time.Minute)
			assertSettled := func(phase string) {
				t.Helper()
				var qState string
				if err := f.s.store.db.QueryRow("SELECT state FROM quota_reservations WHERE sandbox_id=$1", rOp.SandboxID).Scan(&qState); err != nil {
					t.Fatalf("%s: query quota: %v", phase, err)
				}
				if qState != tc.wantQuota {
					t.Fatalf("%s: quota_reservations state=%q want %q", phase, qState, tc.wantQuota)
				}
				sb, err := get[protocol.Sandbox](f.s.store.db, "sandbox", rOp.SandboxID)
				if err != nil {
					t.Fatalf("%s: get sandbox: %v", phase, err)
				}
				if sb.Observed != tc.wantBoxOb {
					t.Fatalf("%s: sandbox observed=%q want %q (desired=%q)", phase, sb.Observed, tc.wantBoxOb, sb.Desired)
				}
				if !tc.dispatch && sb.Desired != "deleted" {
					t.Fatalf("%s: never-dispatched sandbox desired=%q want deleted", phase, sb.Desired)
				}
				stOp, rawOp := f.request(f.client, f.alice, "GET", "/v1/operations/"+rOp.ID, "", nil)
				opAfter := decode[protocol.Operation](t, stOp, rawOp, 200)
				if opAfter.State != "failed" || opAfter.Error != "snapshot_operation_timed_out" {
					t.Fatalf("%s: operation=%+v want failed/snapshot_operation_timed_out", phase, opAfter)
				}
				var auditCnt int
				if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='operation.failed' AND target=$1", rOp.ID).Scan(&auditCnt); err != nil || auditCnt != 1 {
					t.Fatalf("%s: audit operation.failed count=%d err=%v want 1", phase, auditCnt, err)
				}
			}

			if tc.pollFirst {
				st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
				des := decode[protocol.Desired](t, st, raw, 200)
				if len(des.Commands) != 0 {
					t.Fatalf("expired restore command still dispatched on poll: %+v", des.Commands)
				}
				// P2-3: Directly verify poll itself settled quota/sandbox/op/audit BEFORE any GC runs!
				assertSettled("after-first-poll")
			} else {
				if err := mgr.runGCOnce(context.Background()); err != nil {
					t.Fatal(err)
				}
				assertSettled("after-first-gc")
			}

			// Repeated GC must be idempotent and preserve exact state.
			if err := mgr.runGCOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := mgr.runGCOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			assertSettled("after-repeated-gc")
			// Restore pin MUST be released so DELETE s1 succeeds!
			st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+s1.SnapshotID, "", nil)
			decode[protocol.Snapshot](t, st, raw, 200)
			// If quota was released, a fresh normal sandbox create MUST succeed (202); if active, MUST be 409!
			st, _ = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "m-next-box-1", spec(n.ID, "m-next"))
			if tc.wantQuota == "released" && st != http.StatusAccepted {
				t.Fatalf("expected 202 after quota released, got %d", st)
			}
			if tc.wantQuota == "active" && st != http.StatusConflict {
				t.Fatalf("expected 409 while dispatched quota stays active, got %d", st)
			}
		})
	}
}

func TestSnapshotLateRestoreSuccessHeartbeatRejectedBeforeGC(t *testing.T) {
	// P1-2: Verify restore succeeded heartbeat behavior across:
	// (a) Before deadline -> succeeds, writes restore-confirmed, stop->start succeeds.
	// (b) Exactly at deadline (now == AbandonAtMS) before GC -> rejected, NO restore-confirmed,
	//     dispatched running quota stays active, start fails 409, AND an unrelated normal op
	//     in the SAME POST /v1/nodes/self/reports succeeds independently!
	// (c) Past deadline before GC -> same guarantees!
	// (d) Past deadline AFTER GC -> already failed, late heartbeat ignored, NO restore-confirmed!
	f, _ := newSnapshotFixture(t, "operator", 10, 10)
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.cfg.DefaultQuota = protocol.QuotaSpec{
		MaxActiveSandboxes: 10,
		MaxActiveVCPU:      20,
		MaxActiveMemoryMiB: 20480,
		MaxDiskGiB:         64,
	}
	f.start()
	f.alice = f.login("alice")
	mgr := f.s.snapshots.(*snapshotManagerImpl)

	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.opAbandonTimeout = 10 * time.Minute

	n, nodeClient := f.readyNode()
	srcOp := f.create(n, "late-r-src", f.alice, "late-r-src-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: srcOp.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: srcOp.SandboxID, State: "running", Ready: true, BootID: "boot-lr1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+srcOp.SandboxID+"/snapshots", "late-r-snap-1", protocol.SnapshotCreateRequest{Name: "base"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	stO, open1, rawO, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	if stO != 200 {
		t.Fatalf("open s1 failed: %d %s", stO, string(rawO))
	}
	s1Res := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, open1, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, s1.Operation.ID, open1, s1Res)

	// (a) Before deadline: normal restore succeeds & writes restore-confirmed.
	rOkSpec := spec(n.ID, "r-ok")
	rOkSpec.FromSnapshotID = s1.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "r-ok-idem-1", rOkSpec)
	rOkOp := decode[protocol.Operation](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	decode[protocol.Desired](t, st, raw, 200)
	advanceNow(5 * time.Minute)
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: rOkOp.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: rOkOp.SandboxID, State: "running", Ready: true, BootID: "boot-rok"},
			Snapshot:    &protocol.SnapshotOperationResult{SnapshotID: s1.SnapshotID},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	rOkBox, err := get[protocol.Sandbox](f.s.store.db, "sandbox", rOkOp.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := restoreConfirmed(f.s.store.db, rOkBox); err != nil || !ok {
		t.Fatalf("expected restoreConfirmed=true before deadline, got ok=%v err=%v", ok, err)
	}

	// Helper to run (b) exact deadline, (c) past deadline pre-GC, and (d) post-GC cases!
	runExpiredCase := func(name string, advance time.Duration, runGCFirst bool) {
		t.Helper()
		rSpec := spec(n.ID, "r-"+name)
		rSpec.FromSnapshotID = s1.SnapshotID
		st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "idem-"+name, rSpec)
		rOp := decode[protocol.Operation](t, st, raw, 202)
		// Dispatch restore to node.
		st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
		decode[protocol.Desired](t, st, raw, 200)

		// Also create an UNRELATED normal sandbox op that will report in the SAME heartbeat!
		otherOp := f.create(n, "other-"+name, f.alice, "other-idem-"+name)

		advanceNow(advance)
		if runGCFirst {
			if err := mgr.runGCOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
		}

		// Submit BOTH the late restore succeeded result AND the unrelated normal op in ONE heartbeat!
		st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{
				{
					OperationID: rOp.ID,
					State:       "succeeded",
					Runtime:     protocol.RuntimeState{ID: rOp.SandboxID, State: "running", Ready: true, BootID: "boot-late-" + name},
					Snapshot:    &protocol.SnapshotOperationResult{SnapshotID: s1.SnapshotID},
				},
				{
					OperationID: otherOp.ID,
					State:       "succeeded",
					Runtime:     protocol.RuntimeState{ID: otherOp.SandboxID, State: "running", Ready: true, BootID: "boot-other-" + name},
				},
			},
		})
		decode[map[string]bool](t, st, raw, 200)

		// 1. Late restore MUST NOT have written restore-confirmed!
		rBox, err := get[protocol.Sandbox](f.s.store.db, "sandbox", rOp.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := restoreConfirmed(f.s.store.db, rBox); err != nil || ok {
			t.Fatalf("%s: late restore wrongly wrote restore-confirmed (ok=%v err=%v)", name, ok, err)
		}
		// 2. Late restore op MUST be failed/snapshot_operation_timed_out!
		st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+rOp.ID, "", nil)
		rOpAfter := decode[protocol.Operation](t, st, raw, 200)
		if rOpAfter.State != "failed" || rOpAfter.Error != "snapshot_operation_timed_out" {
			t.Fatalf("%s: late restore op=%+v want failed/snapshot_operation_timed_out", name, rOpAfter)
		}
		// 3. Dispatched running quota MUST remain active!
		var qState string
		if err := f.s.store.db.QueryRow("SELECT state FROM quota_reservations WHERE sandbox_id=$1", rOp.SandboxID).Scan(&qState); err != nil || qState != "active" {
			t.Fatalf("%s: dispatched restore quota state=%q err=%v want active", name, qState, err)
		}
		// 4. Subsequent start action MUST be rejected 409 snapshot restore incomplete!
		st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+rOp.SandboxID+"/actions", "start-"+name, protocol.ActionRequest{
			Action:           "start",
			ExpectedRevision: rBox.Revision,
		})
		if st != http.StatusConflict {
			t.Fatalf("%s: expected 409 on start for unconfirmed expired restore, got %d %s", name, st, string(raw))
		}
		// 5. Unrelated normal operation in the SAME heartbeat MUST have succeeded independently!
		st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+otherOp.ID, "", nil)
		otherAfter := decode[protocol.Operation](t, st, raw, 200)
		if otherAfter.State != "succeeded" {
			t.Fatalf("%s: unrelated op in same heartbeat failed: %+v", name, otherAfter)
		}
	}

	runExpiredCase("exact-deadline", 10*time.Minute, false)
	runExpiredCase("past-pre-gc", 12*time.Minute, false)
	runExpiredCase("past-post-gc", 12*time.Minute, true)
}

func TestSnapshotLockWaitCrossingDeadlineAndHardDeadlineAnd6thOpen(t *testing.T) {
	// P2-1:
	// (a) Requests entering before AbandonAtMS (t=29s) that wait behind Server.mu until
	//     after AbandonAtMS (t=31s) MUST evaluate s.now() AFTER acquiring the lock and reject
	//     open, presign, register_chunks, and restore chunks=1 cleanly!
	// (b) Dedicated HardDeadlineMS proof: opAbandonTimeout=40s, opHardDeadline=90s ->
	//     progress at t=20s (Abandon->60s) and t=55s (unclamped Abandon would be 95s, clamped to 90s!) ->
	//     at t=91s (< 95s!) request MUST reject strictly due to HardDeadlineMS!
	// (c) 6th openAttempt MUST be rejected with 409 snapshot_attempts_exhausted!
	f, mgr := newSnapshotFixture(t, "operator", 10, 10)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	advanceNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.opAbandonTimeout = 30 * time.Second
	mgr.opHardDeadline = 90 * time.Second

	n, nodeClient := f.readyNode()
	box := f.create(n, "lock-box", f.alice, "lock-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-lb1"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	// (a) Lock-wait crossing AbandonAtMS on open, presign, register_chunks:
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "lock-exp-1", protocol.SnapshotCreateRequest{Name: "lock-exp"})
	sLock := decode[snapshotCreateResponse](t, st, raw, 202)
	stO, openL, rawO, sessURLL := openAttemptViaNode(t, f, nodeClient, sLock.Operation.ID)
	if stO != 200 {
		t.Fatalf("initial open failed: %d %s", stO, string(rawO))
	}
	// Pre-upload valid empty manifest so register_chunks passes ParseVerifiedManifest and reaches the lock-wait check cleanly.
	manBytes, manRes := buildValidManifestBytes(t, f, sLock.Operation.ID, 0, nil)
	manPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openL.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(manPath), 0700)
	_ = os.WriteFile(manPath, manBytes, 0600)
	manSHA := manRes.ManifestSHA256

	advanceNow(29 * time.Second) // t=29s (1s BEFORE 30s AbandonAtMS)
	arrivedCh := make(chan string, 3)
	mgr.onBeforeLock = func(action string) {
		arrivedCh <- action
	}
	f.s.mu.Lock()
	var wg sync.WaitGroup
	codes := make([]int, 3)
	bodies := [][]byte{
		func() []byte { b, _ := json.Marshal(map[string]any{"action": "open"}); return b }(),
		func() []byte {
			b, _ := json.Marshal(map[string]any{"action": "presign", "attempt_id": openL.AttemptID, "presign": []map[string]any{{"chunk_key": prefix + strings.Repeat("1", 64), "size_bytes": 64}}})
			return b
		}(),
		func() []byte {
			b, _ := json.Marshal(map[string]any{"action": "register_chunks", "attempt_id": openL.AttemptID, "manifest_sha256": manSHA, "page": 0, "total_chunks": 0, "chunks": []protocol.SnapshotChunkRef{}})
			return b
		}(),
	}
	for i := range bodies {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPut, sessURLL, bytes.NewReader(bodies[idx]))
			r, err := nodeClient.Do(req)
			if err != nil {
				codes[idx] = -1
				return
			}
			_ = r.Body.Close()
			codes[idx] = r.StatusCode
		}(i)
	}
	// Deterministic sync: wait until all 3 requests reach the Server.mu acquisition point!
	for i := 0; i < 3; i++ {
		select {
		case <-arrivedCh:
		case <-time.After(5 * time.Second):
			f.s.mu.Unlock()
			t.Fatalf("timed out waiting for lock-wait request %d/3 to reach Server.mu", i+1)
		}
	}
	mgr.onBeforeLock = nil
	advanceNow(2 * time.Second) // t=31s (> 30s AbandonAtMS!)
	f.s.mu.Unlock()
	wg.Wait()
	for idx, code := range codes {
		if code != http.StatusConflict {
			t.Fatalf("lock-wait request %d returned %d want 409 snapshot_operation_timed_out", idx, code)
		}
	}
	// Run GC to settle expired sLock before starting subsequent tests on the same sandbox.
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// (a2) Lock-wait crossing AbandonAtMS on restore chunks=1 pagination!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "lock-src-snap-1", protocol.SnapshotCreateRequest{Name: "lock-src"})
	sSrc := decode[snapshotCreateResponse](t, st, raw, 202)
	stOSrc, openSrc, rawOSrc, _ := openAttemptViaNode(t, f, nodeClient, sSrc.Operation.ID)
	if stOSrc != 200 {
		t.Fatalf("open sSrc failed: %d %s", stOSrc, string(rawOSrc))
	}
	dSrc := strings.Repeat("5", 64)
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, sSrc.Operation.ID, prefix+dSrc, 64); psSt != 200 {
		t.Fatalf("presign sSrc failed: %d %s", psSt, string(psRaw))
	}
	srcChunks := []protocol.SnapshotChunkRef{{ChunkKey: prefix + dSrc, CipherSHA256: dSrc, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 64}}
	srcRes := stageManifestViaNode(t, f, nodeClient, sSrc.Operation.ID, openSrc, -1, srcChunks)
	mustCommitAttemptViaNode(t, f, nodeClient, sSrc.Operation.ID, openSrc, srcRes)
	rLockSpec := spec(n.ID, "r-lock-wait")
	rLockSpec.FromSnapshotID = sSrc.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "r-lock-wait-1", rLockSpec)
	rLockOp := decode[protocol.Operation](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	desRL := decode[protocol.Desired](t, st, raw, 200)
	var rlKeyURL string
	for _, c := range desRL.Commands {
		if c.Operation.ID == rLockOp.ID && c.SnapshotTicket != nil {
			for _, ch := range c.SnapshotTicket.Chunks {
				if ch.ChunkKey == snapshotKeyChunkKey {
					rlKeyURL = ch.URL
				}
			}
		}
	}
	if rlKeyURL == "" {
		t.Fatal("missing restore key URL for lock-wait test")
	}
	uRL, _ := url.Parse(rlKeyURL)
	baseRL, _ := url.Parse(f.http.URL)
	uRL.Scheme, uRL.Host = baseRL.Scheme, baseRL.Host
	qRL := uRL.Query()
	qRL.Set("chunks", "1")
	qRL.Set("offset", "0")
	qRL.Set("limit", "1")
	uRL.RawQuery = qRL.Encode()

	advanceNow(29 * time.Second)
	rlArrived := make(chan string, 1)
	mgr.onBeforeLock = func(action string) {
		rlArrived <- action
	}
	f.s.mu.Lock()
	rlCodeCh := make(chan int, 1)
	go func() {
		r, err := nodeClient.Get(uRL.String())
		if err != nil {
			rlCodeCh <- -1
			return
		}
		_ = r.Body.Close()
		rlCodeCh <- r.StatusCode
	}()
	select {
	case <-rlArrived:
	case <-time.After(5 * time.Second):
		f.s.mu.Unlock()
		t.Fatal("timed out waiting for restore chunks=1 request to reach Server.mu")
	}
	mgr.onBeforeLock = nil
	advanceNow(2 * time.Second) // crosses 30s AbandonAtMS while blocked on Server.mu!
	f.s.mu.Unlock()
	if code := <-rlCodeCh; code != http.StatusForbidden {
		t.Fatalf("lock-wait restore chunks=1 returned %d want 403", code)
	}

	// (b) Dedicated HardDeadlineMS proof: opAbandonTimeout=40s, opHardDeadline=90s!
	mgr.opAbandonTimeout = 40 * time.Second
	mgr.opHardDeadline = 90 * time.Second
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "hard-dl-exp-1", protocol.SnapshotCreateRequest{Name: "hard-dl"})
	sHard := decode[snapshotCreateResponse](t, st, raw, 202)
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, sHard.Operation.ID); stO != 200 {
		t.Fatalf("hard-dl open failed: %d %s", stO, string(rawO))
	}
	advanceNow(20 * time.Second) // t=20s -> AbandonAtMS extended to 60s
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, sHard.Operation.ID, prefix+strings.Repeat("a", 64), 64); psSt != 200 {
		t.Fatalf("t=20s presign failed: %d %s", psSt, string(psRaw))
	}
	advanceNow(35 * time.Second) // t=55s (< 60s) -> unclamped AbandonAtMS would be 95s, MUST clamp to HardDeadlineMS=90s!
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, sHard.Operation.ID, prefix+strings.Repeat("b", 64), 64); psSt != 200 {
		t.Fatalf("t=55s presign failed: %d %s", psSt, string(psRaw))
	}
	advanceNow(36 * time.Second) // t=91s (< unclamped 95s, > 90s HardDeadlineMS!)
	// Presign MUST be rejected because HardDeadlineMS=90s took effect!
	st, raw = f.request(nodeClient, "", "GET", "/v1/nodes/self/commands", "", nil)
	desHard := decode[protocol.Desired](t, st, raw, 200)
	for _, c := range desHard.Commands {
		if c.Operation.ID == sHard.Operation.ID {
			t.Fatalf("snapshot past 90s HardDeadlineMS (at t=91s < unclamped 95s idle) was still dispatched!")
		}
	}

	// (c) 6th openAttempt MUST be rejected with 409 snapshot_attempts_exhausted!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "max-open-1", protocol.SnapshotCreateRequest{Name: "max-open"})
	sMax := decode[snapshotCreateResponse](t, st, raw, 202)
	for i := 1; i <= 5; i++ {
		if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, sMax.Operation.ID); stO != 200 {
			t.Fatalf("open %d/5 failed: %d %s", i, stO, string(rawO))
		}
	}
	st6, _, raw6, _ := openAttemptViaNode(t, f, nodeClient, sMax.Operation.ID)
	if st6 != http.StatusConflict || !strings.Contains(string(raw6), "snapshot_attempts_exhausted") {
		t.Fatalf("expected 6th open to fail 409 snapshot_attempts_exhausted, got %d %s", st6, string(raw6))
	}
}

func TestSnapshotGCMissingManifestKeyVsDBError(t *testing.T) {
	// P2-5:
	// (a) Deleted failed snapshot (ManifestSHA256 == "") without manifest-key row -> marked gc_complete cleanly!
	// (b) Deleted committed snapshot (ManifestSHA256 != "") whose manifest-key row is missing ->
	//     GC MUST NOT silently mark gc_complete and MUST return an explicit error!
	f, mgr := newSnapshotFixture(t, "operator", 0, 0)
	var nowMu sync.Mutex
	now := time.Now().UTC()
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr.gcGracePeriod = 1 * time.Minute

	n, nodeClient := f.readyNode()
	box := f.create(n, "gc-mk-box", f.alice, "gc-mk-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-gmk"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// (a) Failed snapshot deleted -> never had a manifest -> GC marks gc_complete without error!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "gc-fail-snap-1", protocol.SnapshotCreateRequest{Name: "failed-del"})
	sFail := decode[snapshotCreateResponse](t, st, raw, 202)
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: sFail.Operation.ID,
			State:       "failed",
			Error:       "boom",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-gmk"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sFail.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)

	nowMu.Lock()
	now = now.Add(5 * time.Minute)
	nowMu.Unlock()
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatalf("GC on deleted failed snapshot should succeed: %v", err)
	}
	var reasonA string
	if err := f.s.store.db.QueryRow("SELECT reason FROM snapshots WHERE snapshot_id=$1", sFail.SnapshotID).Scan(&reasonA); err != nil || reasonA != "gc_complete" {
		t.Fatalf("expected deleted failed snapshot gc_complete, got reason=%q err=%v", reasonA, err)
	}

	// (b) Committed snapshot deleted with missing manifest-key row -> MUST return explicit error, NOT mark gc_complete!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "gc-ready-snap-1", protocol.SnapshotCreateRequest{Name: "committed-missing-key"})
	sReady := decode[snapshotCreateResponse](t, st, raw, 202)
	stO, openR, rawO, _ := openAttemptViaNode(t, f, nodeClient, sReady.Operation.ID)
	if stO != 200 {
		t.Fatalf("open sReady failed: %d %s", stO, string(rawO))
	}
	readyRes := stageManifestViaNode(t, f, nodeClient, sReady.Operation.ID, openR, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sReady.Operation.ID, openR, readyRes)
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sReady.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)
	// Remove kindSnapshotManifestKey row to simulate missing mapping on a committed snapshot.
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotManifestKey, sReady.SnapshotID)
		return err
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	// P1-3: Mixed-database scenario in the SAME DB alongside anomalous sReady:
	// 1. Live ready snapshot missing manifest-key with an expired candidate (Step 3 isolation);
	// 2. Normal committed deleted snapshot sNormalDel whose manifest file MUST be deleted & marked gc_complete;
	// 3. An expired undispatched restore op rExpired that MUST settle to failed & release its restore pin;
	// 4. An unrelated expired candidate file orphanCand that MUST be physically deleted;
	// 5. 105 extra deleted failed snapshots (> gcBatchLimit=100) proving cursor pagination advances!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "gc-live-missing-1", protocol.SnapshotCreateRequest{Name: "live-missing"})
	sLiveMiss := decode[snapshotCreateResponse](t, st, raw, 202)
	stOL, openLM, rawOL, _ := openAttemptViaNode(t, f, nodeClient, sLiveMiss.Operation.ID)
	if stOL != 200 {
		t.Fatalf("open sLiveMiss: %d %s", stOL, string(rawOL))
	}
	lmRes := stageManifestViaNode(t, f, nodeClient, sLiveMiss.Operation.ID, openLM, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sLiveMiss.Operation.ID, openLM, lmRes)

	// Create normal committed snapshot sNormalDel and a source snapshot sPinSrc for expired restore.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "gc-normal-del-1", protocol.SnapshotCreateRequest{Name: "normal-del"})
	sNormalDel := decode[snapshotCreateResponse](t, st, raw, 202)
	stON, openND, rawON, _ := openAttemptViaNode(t, f, nodeClient, sNormalDel.Operation.ID)
	if stON != 200 {
		t.Fatalf("open sNormalDel: %d %s", stON, string(rawON))
	}
	ndRes := stageManifestViaNode(t, f, nodeClient, sNormalDel.Operation.ID, openND, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sNormalDel.Operation.ID, openND, ndRes)
	normalManifestPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openND.ManifestKey))
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sNormalDel.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)

	// Create expired restore op referencing sLiveMiss (so we also keep sLiveMiss live).
	rSpec := spec(n.ID, "gc-exp-restore")
	rSpec.FromSnapshotID = sLiveMiss.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "gc-exp-restore-1", rSpec)
	rExpired := decode[protocol.Operation](t, st, raw, 202)

	// Create an unrelated expired candidate object on disk + missing manifest-key on sLiveMiss + 105 deleted failed snapshots!
	prefix, _ := mgr.chunkKeyPrefix("poc")
	orphanKey := prefix + strings.Repeat("e", 64)
	orphanPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(orphanKey))
	_ = os.MkdirAll(filepath.Dir(orphanPath), 0700)
	_ = os.WriteFile(orphanPath, []byte("unrelated-orphan-candidate"), 0600)
	lmStaleKey, _ := mgr.manifestAttemptObjectKey("poc", sLiveMiss.SnapshotID, protocol.NewID("att"))
	lmStaleKey2, _ := mgr.manifestAttemptObjectKey("poc", sLiveMiss.SnapshotID, protocol.NewID("att"))

	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		nowMS := now.UnixMilli()
		if _, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotManifestKey, sLiveMiss.SnapshotID); err != nil {
			return err
		}
		for i, lk := range []string{lmStaleKey, lmStaleKey2} {
			lmCandID := candidateKey(fmt.Sprintf("op-stale-lm-%d", i), fmt.Sprintf("att-stale-lm-%d", i), lk)
			if err := put(tx, kindSnapshotCandidate, lmCandID, candidateObject{
				ID:            lmCandID,
				OperationID:   fmt.Sprintf("op-stale-lm-%d", i),
				AttemptID:     fmt.Sprintf("att-stale-lm-%d", i),
				SnapshotID:    sLiveMiss.SnapshotID,
				Project:       "poc",
				Owner:         "alice",
				ObjectKey:     lk,
				IsChunk:       false,
				URLExpiresMS:  nowMS - 120_000,
				DeleteAfterMS: nowMS - 60_000,
				Superseded:    true,
				CreatedAtMS:   nowMS - 180_000,
			}); err != nil {
				return err
			}
		}
		oCandID := candidateKey("op-orphan-unrelated", "att-orphan", orphanKey)
		if err := put(tx, kindSnapshotCandidate, oCandID, candidateObject{
			ID:            oCandID,
			OperationID:   "op-orphan-unrelated",
			AttemptID:     "att-orphan",
			SnapshotID:    "snap-unrelated",
			Project:       "poc",
			Owner:         "alice",
			ObjectKey:     orphanKey,
			IsChunk:       true,
			CipherSHA256:  strings.Repeat("e", 64),
			SizeBytes:     26,
			URLExpiresMS:  nowMS - 120_000,
			DeleteAfterMS: nowMS - 60_000,
			Superseded:    true,
			CreatedAtMS:   nowMS - 180_000,
		}); err != nil {
			return err
		}
		// Insert 105 deleted failed snapshots (> gcBatchLimit=100) to exercise multi-page cursor pagination.
		for i := 0; i < 105; i++ {
			sid := fmt.Sprintf("snap-page-%03d", i)
			if _, err := tx.Exec(sqlInsertSnapshot,
				sid, "", "poc", "alice", box.SandboxID,
				"", sid, protocol.SnapshotFormatFileTreeCDC, protocol.SnapshotStateDeleting, "failed",
				"amd64", "", "w", "",
				int64(0), int64(0), 0,
				nowMS-300_000, nowMS-300_000, nowMS-120_000,
			); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	nowMu.Lock()
	now = now.Add(45 * time.Minute) // past both opAbandonTimeout (30m) and gcGracePeriod (1m)
	nowMu.Unlock()

	// Tick 1: returns non-fatal errSnapshotManifestKeyNotFound, YET commits all unrelated GC work & advances cursors!
	err1 := mgr.runGCOnce(context.Background())
	if err1 == nil || !errors.Is(err1, errSnapshotManifestKeyNotFound) {
		t.Fatalf("tick 1 expected non-fatal errSnapshotManifestKeyNotFound, got %v", err1)
	}
	// P2-3: Multiple candidates on the SAME snapshot sLiveMiss MUST record ONLY 1 failure count!
	mgr.gcStateMu.Lock()
	lmFailCnt := mgr.gcBackoff["manifest-key:"+sLiveMiss.SnapshotID].failures
	mgr.gcStateMu.Unlock()
	if lmFailCnt != 1 {
		t.Fatalf("P2-3: expected deduplicated failure count=1 for 2 candidates on sLiveMiss, got %d", lmFailCnt)
	}
	var reasonB string
	if err := f.s.store.db.QueryRow("SELECT reason FROM snapshots WHERE snapshot_id=$1", sReady.SnapshotID).Scan(&reasonB); err != nil {
		t.Fatal(err)
	}
	if reasonB == "gc_complete" {
		t.Fatal("committed snapshot with missing manifest-key was wrongly marked gc_complete!")
	}
	// Expired restore op MUST have settled despite the anomalous snapshot!
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+rExpired.ID, "", nil)
	if gotOp := decode[protocol.Operation](t, st, raw, 200); gotOp.State != "failed" || gotOp.Error != "snapshot_operation_timed_out" {
		t.Fatalf("unrelated expired restore was blocked by anomalous snapshot: %+v", gotOp)
	}
	// Unrelated orphan candidate MUST be physically deleted!
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("unrelated orphan candidate was not deleted: %v", err)
	}

	// Tick 2 (within 30s backoff): anomalous snapshots are skipped via backoff, cursor advances past 100 rows,
	// completing ALL 105 paginated deleted snapshots AND deleting sNormalDel!
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatalf("tick 2 during backoff should succeed cleanly while advancing pagination: %v", err)
	}
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatalf("tick 3 wrap-around should succeed cleanly: %v", err)
	}
	if _, err := os.Stat(normalManifestPath); !os.IsNotExist(err) {
		t.Fatalf("normal deleted snapshot manifest was not physically deleted: %v", err)
	}
	var normalReason string
	if err := f.s.store.db.QueryRow("SELECT reason FROM snapshots WHERE snapshot_id=$1", sNormalDel.SnapshotID).Scan(&normalReason); err != nil || normalReason != "gc_complete" {
		t.Fatalf("normal deleted snapshot reason=%q err=%v want gc_complete", normalReason, err)
	}
	var donePages int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM snapshots WHERE snapshot_id LIKE 'snap-page-%' AND reason='gc_complete'").Scan(&donePages); err != nil || donePages != 105 {
		t.Fatalf("expected all 105 paginated deleted snapshots marked gc_complete, got %d err=%v", donePages, err)
	}
	// Tick 4 (after backoff expires): anomalous sReady is retried and still reports errSnapshotManifestKeyNotFound without being marked gc_complete!
	nowMu.Lock()
	now = now.Add(2 * time.Minute)
	nowMu.Unlock()
	if err4 := mgr.runGCOnce(context.Background()); err4 == nil || !errors.Is(err4, errSnapshotManifestKeyNotFound) {
		t.Fatalf("tick after backoff expiry should re-report errSnapshotManifestKeyNotFound, got %v", err4)
	}

	// P2-3: Repair manifest-key mappings for sReady and sLiveMiss, advance past backoff,
	// verify sReady is physically deleted & gc_complete AND dedicated manifest-key backoff entries are removed!
	sReadyManifestPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openR.ManifestKey))
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		if err := put(tx, kindSnapshotManifestKey, sReady.SnapshotID, openR.ManifestKey); err != nil {
			return err
		}
		return put(tx, kindSnapshotManifestKey, sLiveMiss.SnapshotID, openLM.ManifestKey)
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()
	nowMu.Lock()
	now = now.Add(5 * time.Minute)
	nowMu.Unlock()
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatalf("GC after repairing manifest-key mappings should succeed cleanly, got %v", err)
	}
	if _, err := os.Stat(sReadyManifestPath); !os.IsNotExist(err) {
		t.Fatalf("repaired sReady manifest object was not physically deleted: %v", err)
	}
	var repairedReason string
	if err := f.s.store.db.QueryRow("SELECT reason FROM snapshots WHERE snapshot_id=$1", sReady.SnapshotID).Scan(&repairedReason); err != nil || repairedReason != "gc_complete" {
		t.Fatalf("repaired sReady reason=%q err=%v want gc_complete", repairedReason, err)
	}
	mgr.gcStateMu.Lock()
	_, hasReadyBK := mgr.gcBackoff["manifest-key:"+sReady.SnapshotID]
	_, hasLiveBK := mgr.gcBackoff["manifest-key:"+sLiveMiss.SnapshotID]
	mgr.gcStateMu.Unlock()
	if hasReadyBK || hasLiveBK {
		t.Fatalf("P2-3: manifest-key backoff entries leaked after repair: ready=%v live=%v", hasReadyBK, hasLiveBK)
	}

	// (c) Real non-ErrNoRows DB error (corrupt JSON in kindSnapshotManifestKey) MUST still abort & roll back Phase 1!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "gc-corrupt-db-1", protocol.SnapshotCreateRequest{Name: "corrupt-db"})
	sCorrupt := decode[snapshotCreateResponse](t, st, raw, 202)
	stOC, openC, rawOC, _ := openAttemptViaNode(t, f, nodeClient, sCorrupt.Operation.ID)
	if stOC != 200 {
		t.Fatalf("open sCorrupt: %d %s", stOC, string(rawOC))
	}
	cRes := stageManifestViaNode(t, f, nodeClient, sCorrupt.Operation.ID, openC, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sCorrupt.Operation.ID, openC, cRes)
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sCorrupt.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)

	// Add another expired restore op to prove Phase 1 transaction rolls back on real DB error.
	rSpec2 := spec(n.ID, "gc-rollback-restore")
	rSpec2.FromSnapshotID = sLiveMiss.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "gc-rollback-restore-1", rSpec2)
	rRollback := decode[protocol.Operation](t, st, raw, 202)

	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec("UPDATE objects SET data=$1 WHERE kind=$2 AND id=$3", []byte("{corrupt-json"), kindSnapshotManifestKey, sCorrupt.SnapshotID)
		return err
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	nowMu.Lock()
	now = now.Add(45 * time.Minute)
	nowMu.Unlock()
	dbErr := mgr.runGCOnce(context.Background())
	if dbErr == nil || errors.Is(dbErr, errSnapshotManifestKeyNotFound) {
		t.Fatalf("expected non-sentinel DB/unmarshal error to abort GC tx, got %v", dbErr)
	}
	// Verify Phase 1 rolled back: rRollback MUST still be pending (NOT settled to failed)!
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+rRollback.ID, "", nil)
	if gotOp := decode[protocol.Operation](t, st, raw, 200); gotOp.State != "pending" {
		t.Fatalf("real DB error did not roll back Phase 1 tx: rRollback=%+v want pending", gotOp)
	}
}

func TestSnapshotManifestParsingAndInlineChunkConsistencyRejections(t *testing.T) {
	// P1-1: Verify all 4 negative cases MUST NOT become ready:
	// 1. Empty 0-chunk verified manifest with non-empty inline res.Chunks attached;
	// 2. Equal-length chunk substitution (registered chunk X, inline chunk Y of same size);
	// 3. Missing chunk page 1 with inline res.Chunks supplying all chunks;
	// 4. Valid byte SHA-256 over structurally invalid JSON manifest (`{"empty":true}`).
	f, mgr := newSnapshotFixture(t, "operator", 20, 20)
	n, nodeClient := f.readyNode()
	box := f.create(n, "p1-1-box", f.alice, "p1-1-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p11"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	// Seed a real ready snapshot sRef holding a positive-ref chunk Y (size 64).
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p11-ref-1", protocol.SnapshotCreateRequest{Name: "ref"})
	sRef := decode[snapshotCreateResponse](t, st, raw, 202)
	_, openRef, _, _ := openAttemptViaNode(t, f, nodeClient, sRef.Operation.ID)
	dY := strings.Repeat("a", 64)
	chunkY := protocol.SnapshotChunkRef{ChunkKey: prefix + dY, CipherSHA256: dY, PlainSHA256: strings.Repeat("b", 64), SizeBytes: 64}
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, sRef.Operation.ID, chunkY.ChunkKey, 64); psSt != 200 {
		t.Fatalf("presign Y: %d %s", psSt, string(psRaw))
	}
	refRes := stageManifestViaNode(t, f, nodeClient, sRef.Operation.ID, openRef, 64, []protocol.SnapshotChunkRef{chunkY})
	mustCommitAttemptViaNode(t, f, nodeClient, sRef.Operation.ID, openRef, refRes)

	// Case 1: Empty 0-chunk tree + inline chunk Y attached in commit -> MUST fail (never ready)!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p11-case1", protocol.SnapshotCreateRequest{Name: "empty-inline"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open1, _, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	emptyRes := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, open1, 0, nil)
	bad1 := *emptyRes
	bad1.StoredBytes = chunkY.SizeBytes
	bad1.ChunkCount = 1
	bad1.Chunks = []protocol.SnapshotChunkRef{chunkY}
	mustCommitAttemptViaNode(t, f, nodeClient, s1.Operation.ID, open1, &bad1)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s1.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed {
		t.Fatalf("case 1 (empty + inline chunk) became %s want failed", got.State)
	}

	// Case 2: Equal-length chunk substitution (registered X, inline Y of identical size 64) -> MUST fail!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p11-case2", protocol.SnapshotCreateRequest{Name: "sub-inline"})
	s2 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open2, _, _ := openAttemptViaNode(t, f, nodeClient, s2.Operation.ID)
	dX := strings.Repeat("c", 64)
	chunkX := protocol.SnapshotChunkRef{ChunkKey: prefix + dX, CipherSHA256: dX, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 64}
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, s2.Operation.ID, chunkX.ChunkKey, 64); psSt != 200 {
		t.Fatalf("presign X: %d %s", psSt, string(psRaw))
	}
	subRes := stageManifestViaNode(t, f, nodeClient, s2.Operation.ID, open2, 64, []protocol.SnapshotChunkRef{chunkX})
	bad2 := *subRes
	bad2.Chunks = []protocol.SnapshotChunkRef{chunkY} // equal length 1, equal StoredBytes 64, active ref Y!
	mustCommitAttemptViaNode(t, f, nodeClient, s2.Operation.ID, open2, &bad2)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s2.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "manifest_chunk_list_mismatch" {
		t.Fatalf("case 2 (X->Y substitution) got state=%s reason=%q want failed/manifest_chunk_list_mismatch", got.State, got.Reason)
	}

	// Case 3: Missing page 1 while inline res.Chunks supplies all 2 chunks -> MUST fail!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p11-case3", protocol.SnapshotCreateRequest{Name: "missing-page-inline"})
	s3 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open3, _, _ := openAttemptViaNode(t, f, nodeClient, s3.Operation.ID)
	d1 := strings.Repeat("1", 64)
	d2 := strings.Repeat("2", 64)
	c1 := protocol.SnapshotChunkRef{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("3", 64), SizeBytes: 64}
	c2 := protocol.SnapshotChunkRef{ChunkKey: prefix + d2, CipherSHA256: d2, PlainSHA256: strings.Repeat("4", 64), SizeBytes: 64}
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, s3.Operation.ID, c1.ChunkKey, 64); psSt != 200 {
		t.Fatalf("presign c1 failed: %d", psSt)
	}
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, s3.Operation.ID, c2.ChunkKey, 64); psSt != 200 {
		t.Fatalf("presign c2 failed: %d", psSt)
	}
	man3Bytes, res3 := buildValidManifestBytes(t, f, s3.Operation.ID, 128, []protocol.SnapshotChunkRef{c1, c2})
	full3 := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(open3.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(full3), 0700)
	_ = os.WriteFile(full3, man3Bytes, 0600)
	// Register ONLY page 0 with [c1] (omitting page 1 [c2])!
	if stReg, rawReg, _ := sessionCallViaNode(t, f, nodeClient, s3.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open3.AttemptID,
		"manifest_sha256": res3.ManifestSHA256,
		"page":            0,
		"total_chunks":    2,
		"chunks":          []protocol.SnapshotChunkRef{c1},
	}); stReg != 200 {
		t.Fatalf("register page 0 failed: %d %s", stReg, string(rawReg))
	}
	mustCommitAttemptViaNode(t, f, nodeClient, s3.Operation.ID, open3, res3)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s3.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "incomplete_staged_chunks" {
		t.Fatalf("case 3 (missing page + inline) got state=%s reason=%q want failed/incomplete_staged_chunks", got.State, got.Reason)
	}

	// Case 4: Valid byte SHA-256 over structurally invalid JSON (`{"empty":true}`) -> 409 manifest_invalid & never ready!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p11-case4", protocol.SnapshotCreateRequest{Name: "invalid-json-manifest"})
	s4 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open4, _, _ := openAttemptViaNode(t, f, nodeClient, s4.Operation.ID)
	bogusBytes := []byte(`{"empty":true}`)
	full4 := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(open4.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(full4), 0700)
	_ = os.WriteFile(full4, bogusBytes, 0600)
	bogusSum := sha256.Sum256(bogusBytes)
	bogusSHA := hex.EncodeToString(bogusSum[:])
	stReg4, rawReg4, _ := sessionCallViaNode(t, f, nodeClient, s4.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open4.AttemptID,
		"manifest_sha256": bogusSHA,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	})
	if stReg4 != http.StatusConflict || !strings.Contains(string(rawReg4), "manifest_invalid") {
		t.Fatalf("case 4 expected 409 manifest_invalid, got %d %s", stReg4, string(rawReg4))
	}
	mustCommitAttemptViaNode(t, f, nodeClient, s4.Operation.ID, open4, &protocol.SnapshotOperationResult{
		SnapshotID:      s4.SnapshotID,
		ManifestSHA256:  bogusSHA,
		PlainTreeSHA256: strings.Repeat("f", 64),
		LogicalBytes:    0,
		StoredBytes:     0,
	})
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s4.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "manifest_unavailable" {
		t.Fatalf("case 4 (invalid JSON manifest) got state=%s reason=%q want failed/manifest_unavailable", got.State, got.Reason)
	}
}

func TestSnapshotStaleAttemptFailureDoesNotKillActiveRetry(t *testing.T) {
	// P1-2:
	// (a) Pause Attempt A in ReadObject during register_chunks page 0 while Attempt B opens,
	//     presigns, uploads, and registers. Release A -> A receives 409 snapshot_attempt_superseded.
	//     Also directly replay a queued stale `failed` heartbeat from A -> MUST be ignored with
	//     ZERO mutation to op/audit, keeping B's session/pages/reservation/export pin intact -> B succeeds!
	// (b) When active Attempt B itself registers failure via {"action":"fail"} and reports failed,
	//     it cleanly fails and cleans up ONCE!
	f, mgr := newSnapshotFixture(t, "operator", 20, 20)
	n, nodeClient := f.readyNode()
	box := f.create(n, "p1-2-box", f.alice, "p1-2-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p12"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	// Create parent snapshot sParent so we can assert exportPin survives stale A failure!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p12-parent-1", protocol.SnapshotCreateRequest{Name: "parent"})
	sParent := decode[snapshotCreateResponse](t, st, raw, 202)
	_, openP, _, _ := openAttemptViaNode(t, f, nodeClient, sParent.Operation.ID)
	pRes := stageManifestViaNode(t, f, nodeClient, sParent.Operation.ID, openP, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sParent.Operation.ID, openP, pRes)

	// (a) Create incremental child snapshot sChild pinning sParent.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p12-child-1", protocol.SnapshotCreateRequest{
		Name:             "child",
		ParentSnapshotID: sParent.SnapshotID,
	})
	sChild := decode[snapshotCreateResponse](t, st, raw, 202)

	// Open Attempt A and upload valid empty Manifest A.
	stOA, openA, rawOA, sessURLA := openAttemptViaNode(t, f, nodeClient, sChild.Operation.ID)
	if stOA != 200 {
		t.Fatalf("open A failed: %d %s", stOA, string(rawOA))
	}
	manABytes, resA := buildValidManifestBytes(t, f, sChild.Operation.ID, 0, nil)
	pathA := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openA.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(pathA), 0700)
	_ = os.WriteFile(pathA, manABytes, 0600)

	// Install controllable ReadObject hook pausing ONLY Attempt A's manifest read.
	readEntered := make(chan struct{})
	releaseRead := make(chan struct{})
	origStore := mgr.store
	mgr.store = &hookObjectStore{
		inner: origStore,
		onRead: func(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
			if key == openA.ManifestKey {
				close(readEntered)
				<-releaseRead
			}
			return origStore.ReadObject(ctx, key, maxBytes)
		},
	}

	regACode := make(chan int, 1)
	regABody := make(chan string, 1)
	go func() {
		body, _ := json.Marshal(map[string]any{
			"action":          "register_chunks",
			"attempt_id":      openA.AttemptID,
			"manifest_sha256": resA.ManifestSHA256,
			"page":            0,
			"total_chunks":    0,
			"chunks":          []protocol.SnapshotChunkRef{},
		})
		req, _ := http.NewRequest(http.MethodPut, sessURLA, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := nodeClient.Do(req)
		if err != nil {
			regACode <- -1
			regABody <- err.Error()
			return
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		regACode <- resp.StatusCode
		regABody <- buf.String()
	}()
	<-readEntered

	// While A is paused inside ReadObject, open Attempt B, presign chunkB, upload Manifest B, register page 0!
	stOB, openB, rawOB, sessURLB := openAttemptViaNode(t, f, nodeClient, sChild.Operation.ID)
	if stOB != 200 {
		close(releaseRead)
		t.Fatalf("open B failed: %d %s", stOB, string(rawOB))
	}
	dB := strings.Repeat("5", 64)
	chunkB := protocol.SnapshotChunkRef{ChunkKey: prefix + dB, CipherSHA256: dB, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 128}
	psBody, _ := json.Marshal(map[string]any{
		"action":     "presign",
		"attempt_id": openB.AttemptID,
		"presign":    []map[string]any{{"chunk_key": chunkB.ChunkKey, "size_bytes": 128}},
	})
	reqPSB, _ := http.NewRequest(http.MethodPut, sessURLB, bytes.NewReader(psBody))
	reqPSB.Header.Set("Content-Type", "application/json")
	respPSB, err := nodeClient.Do(reqPSB)
	if err != nil || respPSB.StatusCode != 200 {
		close(releaseRead)
		t.Fatalf("presign B failed: err=%v resp=%v", err, respPSB)
	}
	_ = respPSB.Body.Close()

	manBBytes, resB := buildValidManifestBytes(t, f, sChild.Operation.ID, 128, []protocol.SnapshotChunkRef{chunkB})
	pathB := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openB.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(pathB), 0700)
	_ = os.WriteFile(pathB, manBBytes, 0600)
	regBBody, _ := json.Marshal(map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": resB.ManifestSHA256,
		"page":            0,
		"total_chunks":    1,
		"chunks":          []protocol.SnapshotChunkRef{chunkB},
	})
	reqRegB, _ := http.NewRequest(http.MethodPut, sessURLB, bytes.NewReader(regBBody))
	reqRegB.Header.Set("Content-Type", "application/json")
	respRegB, err := nodeClient.Do(reqRegB)
	if err != nil || respRegB.StatusCode != 200 {
		close(releaseRead)
		t.Fatalf("register B failed: err=%v resp=%v", err, respRegB)
	}
	_ = respRegB.Body.Close()

	// Release paused Attempt A -> MUST receive 409 snapshot_attempt_superseded!
	close(releaseRead)
	if codeA, bodyA := <-regACode, <-regABody; codeA != http.StatusConflict || !strings.Contains(bodyA, "snapshot_attempt_superseded") {
		t.Fatalf("released Attempt A got %d %s want 409 snapshot_attempt_superseded", codeA, bodyA)
	}
	mgr.store = origStore

	// Stale Attempt A calling {"action":"fail","attempt_id":openA.AttemptID} MUST also be rejected with 409 snapshot_attempt_superseded!
	failABody, _ := json.Marshal(map[string]any{"action": "fail", "attempt_id": openA.AttemptID, "reason": "StaleA"})
	reqFailA, _ := http.NewRequest(http.MethodPut, sessURLA, bytes.NewReader(failABody))
	reqFailA.Header.Set("Content-Type", "application/json")
	respFailA, err := nodeClient.Do(reqFailA)
	if err != nil {
		t.Fatal(err)
	}
	var failABuf bytes.Buffer
	_, _ = failABuf.ReadFrom(respFailA.Body)
	_ = respFailA.Body.Close()
	if respFailA.StatusCode != http.StatusConflict || !strings.Contains(failABuf.String(), "snapshot_attempt_superseded") {
		t.Fatalf("stale A fail call got %d %s want 409 snapshot_attempt_superseded", respFailA.StatusCode, failABuf.String())
	}

	// Capture op.UpdatedAt and audit count BEFORE replaying queued stale A `failed` heartbeat.
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+sChild.Operation.ID, "", nil)
	opBefore := decode[protocol.Operation](t, st, raw, 200)
	var auditBefore int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", sChild.Operation.ID).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}

	// Directly replay queued stale A `failed` heartbeat -> MUST be silently ignored!
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: sChild.Operation.ID,
			State:       "failed",
			Error:       "SnapshotCreateFailed",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p12"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// Verify ZERO mutation to op.UpdatedAt, ZERO new audit rows, and B's meta/reservation/exportPin all intact!
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+sChild.Operation.ID, "", nil)
	opAfterStale := decode[protocol.Operation](t, st, raw, 200)
	if opAfterStale.State != "pending" || !opAfterStale.UpdatedAt.Equal(opBefore.UpdatedAt) {
		t.Fatalf("stale A failed heartbeat mutated op: before=%+v after=%+v", opBefore, opAfterStale)
	}
	var auditAfterStale int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", sChild.Operation.ID).Scan(&auditAfterStale); err != nil || auditAfterStale != auditBefore {
		t.Fatalf("stale A failed heartbeat wrote spurious audit: before=%d after=%d err=%v", auditBefore, auditAfterStale, err)
	}
	metaB, err := get[stagedChunkMeta](f.s.store.db, kindSnapshotStagedMeta, sChild.Operation.ID)
	if err != nil || metaB.AttemptID != openB.AttemptID {
		t.Fatalf("B staged meta damaged after stale A failed heartbeat: meta=%+v err=%v", metaB, err)
	}
	attB, err := get[snapshotOpAttempt](f.s.store.db, kindSnapshotOpAttempt, sChild.Operation.ID)
	if err != nil || attB.ReservedBytes != 128 || attB.Closed {
		t.Fatalf("B reservation damaged after stale A failed heartbeat: att=%+v err=%v", attB, err)
	}
	// Parent export pin MUST still block DELETE sParent (409)!
	if stDel, _ := f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sParent.SnapshotID, "", nil); stDel != http.StatusConflict {
		t.Fatalf("parent export pin lost after stale A failed heartbeat: DELETE returned %d want 409", stDel)
	}

	// Attempt B now commits via attempt-attributed commit -> sChild becomes READY and export pin releases!
	mustCommitAttemptViaNode(t, f, nodeClient, sChild.Operation.ID, openB, resB)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+sChild.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateReady || got.ChunkCount != 1 {
		t.Fatalf("expected B to commit ready with 1 chunk, got %+v", got)
	}

	// (b) Active Attempt B self-settling failure via {"action":"fail","attempt_id":openFailB.AttemptID} cleans up ONCE!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p12-self-fail-1", protocol.SnapshotCreateRequest{
		Name:             "self-fail",
		ParentSnapshotID: sParent.SnapshotID,
	})
	sFailB := decode[snapshotCreateResponse](t, st, raw, 202)
	_, _, _, _ = openAttemptViaNode(t, f, nodeClient, sFailB.Operation.ID)                  // A
	_, openFailB, _, sessFailB := openAttemptViaNode(t, f, nodeClient, sFailB.Operation.ID) // B
	failBBody, _ := json.Marshal(map[string]any{"action": "fail", "attempt_id": openFailB.AttemptID, "reason": "DiskFull"})
	reqFailB, _ := http.NewRequest(http.MethodPut, sessFailB, bytes.NewReader(failBBody))
	reqFailB.Header.Set("Content-Type", "application/json")
	respFailB, err := nodeClient.Do(reqFailB)
	if err != nil || respFailB.StatusCode != 200 {
		t.Fatalf("active B fail settlement failed: err=%v resp=%v", err, respFailB)
	}
	_ = respFailB.Body.Close()

	// Send failed heartbeat twice -> cleaned up cleanly ONCE!
	for i := 0; i < 2; i++ {
		st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: sFailB.Operation.ID,
				State:       "failed",
				Error:       "DiskFull",
				Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p12"},
			}},
		})
		decode[map[string]bool](t, st, raw, 200)
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+sFailB.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "DiskFull" {
		t.Fatalf("expected B self-fail failed/DiskFull, got %+v", got)
	}
	var failAudits int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='operation.failed' AND target=$1", sFailB.Operation.ID).Scan(&failAudits); err != nil || failAudits != 1 {
		t.Fatalf("expected exactly 1 operation.failed audit for B self-fail, got %d err=%v", failAudits, err)
	}
	// Export pin released -> DELETE sParent now succeeds!
	st, raw = f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sParent.SnapshotID, "", nil)
	decode[protocol.Snapshot](t, st, raw, 200)
}

func TestSnapshotRegisterChunksCorruptMetaAndReadFailure(t *testing.T) {
	// P2-1:
	// (a) Corrupt JSON in stagedChunkMeta MUST propagate read/unmarshal error (500) BEFORE
	//     inspecting meta fields and MUST NOT overwrite or delete existing staged pages!
	// (b) Non-ENOENT ReadObject storage failure MUST return 502 manifest_verify_failed and
	//     MUST NOT write ManifestVerified=true!
	f, mgr := newSnapshotFixture(t, "operator", 20, 20)
	n, nodeClient := f.readyNode()
	box := f.create(n, "p2-1-box", f.alice, "p2-1-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p21"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// (a) Corrupt stagedChunkMeta JSON -> must propagate error and preserve existing staged page!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "p21-corrupt-1", protocol.SnapshotCreateRequest{Name: "corrupt-meta"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open1, _, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	res1 := stageManifestViaNode(t, f, nodeClient, s1.Operation.ID, open1, 0, nil)
	page0Key := stagedPageKey(s1.Operation.ID, res1.ManifestSHA256, 0)

	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec("UPDATE objects SET data=$1 WHERE kind=$2 AND id=$3", []byte("{corrupt-staged-meta"), kindSnapshotStagedMeta, s1.Operation.ID)
		return err
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	stCorrupt, _, _ := sessionCallViaNode(t, f, nodeClient, s1.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open1.AttemptID,
		"manifest_sha256": res1.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	})
	if stCorrupt < 500 {
		t.Fatalf("expected 5xx error on corrupt stagedChunkMeta JSON, got %d", stCorrupt)
	}
	// Verify existing staged page 0 was NOT deleted/overwritten and corrupt meta was NOT overwritten!
	if _, err := get[stagedChunkPage](f.s.store.db, kindSnapshotStagedChunks, page0Key); err != nil {
		t.Fatalf("existing staged page 0 was wrongly removed on corrupt meta error: %v", err)
	}
	if _, err := get[stagedChunkMeta](f.s.store.db, kindSnapshotStagedMeta, s1.Operation.ID); err == nil {
		t.Fatal("corrupt stagedChunkMeta was wrongly overwritten with valid meta")
	}

	// (b) Storage ReadObject I/O error -> 502 manifest_verify_failed, NO stagedChunkMeta written!
	box2 := f.create(n, "p2-1-box-2", f.alice, "p2-1-box-2")
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box2.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box2.SandboxID, State: "running", Ready: true, BootID: "boot-p21-2"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box2.SandboxID+"/snapshots", "p21-readerr-1", protocol.SnapshotCreateRequest{Name: "read-fail"})
	s2 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open2, _, _ := openAttemptViaNode(t, f, nodeClient, s2.Operation.ID)
	man2Bytes, res2 := buildValidManifestBytes(t, f, s2.Operation.ID, 0, nil)
	full2 := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(open2.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(full2), 0700)
	_ = os.WriteFile(full2, man2Bytes, 0600)

	origStore := mgr.store
	mgr.store = &hookObjectStore{
		inner: origStore,
		onRead: func(context.Context, string, int64) ([]byte, error) {
			return nil, errors.New("simulated object store read failure")
		},
	}
	stReadErr, rawReadErr, _ := sessionCallViaNode(t, f, nodeClient, s2.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open2.AttemptID,
		"manifest_sha256": res2.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	})
	mgr.store = origStore
	if stReadErr != http.StatusBadGateway || !strings.Contains(string(rawReadErr), "manifest_verify_failed") {
		t.Fatalf("expected 502 manifest_verify_failed on ReadObject error, got %d %s", stReadErr, string(rawReadErr))
	}
	if _, err := get[stagedChunkMeta](f.s.store.db, kindSnapshotStagedMeta, s2.Operation.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stagedChunkMeta should not exist after ReadObject failure, err=%v", err)
	}
}

func TestSnapshotFinalQuotaUsesSingleTransactionTimestamp(t *testing.T) {
	// P2-3:
	// (a) Verify final settlement in ResolveSnapshotResult uses a SINGLE nowMS timestamp
	//     across attempt validity and checkSnapshotStorageQuotaAt (no second clock sample
	//     that could observe a neighbor reservation expiring mid-transaction).
	// (b) Verify anomalous missing snapshotOpAttempt on a restore report fails closed
	//     without writing restore-confirmed while preserving dispatched host quota.
	f, mgr := newSnapshotFixture(t, "operator", 10, 0) // control exact storage cap via project snapshot_quota_limits
	n, nodeClient := f.readyNode()
	box1 := f.create(n, "p23-b1", f.alice, "p23-b1-idem")
	box2 := f.create(n, "p23-b2", f.alice, "p23-b2-idem")
	for _, op := range []protocol.Operation{box1, box2} {
		st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{{
				OperationID: op.ID,
				State:       "succeeded",
				Runtime:     protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-" + op.SandboxID},
			}},
		})
		decode[map[string]bool](t, st, raw, 200)
	}
	prefix, _ := mgr.chunkKeyPrefix("poc")

	baseNow := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	curNow := baseNow
	stepOnRead := false
	f.s.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		out := curNow
		if stepOnRead {
			// Advance by 200ms on every subsequent s.now() call to detect any double-sampling!
			curNow = curNow.Add(200 * time.Millisecond)
		}
		return out
	}

	// Create neighbor opOther reserving 700 KiB with AbandonAtMS = baseNow + 100ms.
	st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box2.SandboxID+"/snapshots", "p23-other-1", protocol.SnapshotCreateRequest{Name: "other"})
	sOther := decode[snapshotCreateResponse](t, st, raw, 202)
	_, _, _, _ = openAttemptViaNode(t, f, nodeClient, sOther.Operation.ID)
	dOther := strings.Repeat("1", 64)
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, sOther.Operation.ID, prefix+dOther, 700<<10); psSt != 200 {
		t.Fatalf("presign other 700 KiB failed: %d %s", psSt, string(psRaw))
	}

	// Create target snapshot on box1 reserving 500 KiB (first temporarily raise cap to 2 MiB so presign succeeds, then lower to 1 MiB).
	f.s.mu.Lock()
	_ = f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec(sqlUpsertSnapshotQuotaLimit, "project", "poc", 10, 2, baseNow.UnixMilli())
		return err
	})
	f.s.mu.Unlock()
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "p23-target-1", protocol.SnapshotCreateRequest{Name: "target"})
	sTarget := decode[snapshotCreateResponse](t, st, raw, 202)
	_, openT, _, _ := openAttemptViaNode(t, f, nodeClient, sTarget.Operation.ID)
	dT := strings.Repeat("2", 64)
	chunkT := protocol.SnapshotChunkRef{ChunkKey: prefix + dT, CipherSHA256: dT, PlainSHA256: strings.Repeat("3", 64), SizeBytes: 500 << 10}
	if psSt, psRaw := presignChunkViaNode(t, f, nodeClient, sTarget.Operation.ID, chunkT.ChunkKey, 500<<10); psSt != 200 {
		t.Fatalf("presign target 500 KiB failed: %d %s", psSt, string(psRaw))
	}
	resT := stageManifestViaNode(t, f, nodeClient, sTarget.Operation.ID, openT, 500<<10, []protocol.SnapshotChunkRef{chunkT})

	// Tighten quota back to 1 MiB AND pin sOther's AbandonAtMS = baseNow + 100ms!
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		if _, err := tx.Exec(sqlUpsertSnapshotQuotaLimit, "project", "poc", 10, 1, baseNow.UnixMilli()); err != nil {
			return err
		}
		attOther, err := get[snapshotOpAttempt](tx, kindSnapshotOpAttempt, sOther.Operation.ID)
		if err != nil {
			return err
		}
		attOther.AbandonAtMS = baseNow.Add(100 * time.Millisecond).UnixMilli()
		return put(tx, kindSnapshotOpAttempt, sOther.Operation.ID, attOther)
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()

	// Enable stepping clock right before ResolveSnapshotResult:
	// First sample is baseNow (< AbandonAtMS = baseNow+100ms). Any second s.now() call inside
	// ResolveSnapshotResult would see baseNow+200ms (> AbandonAtMS) and falsely allow 500 KiB!
	// Because ResolveSnapshotResult reuses nowMS for checkSnapshotStorageQuotaAt, sOther (700 KiB)
	// MUST still count at baseNow (700 + 500 = 1200 KiB > 1024 KiB) -> snapshot_quota_exceeded!
	clockMu.Lock()
	curNow = baseNow
	stepOnRead = true
	clockMu.Unlock()
	b1, err := get[protocol.Sandbox](f.s.store.db, "sandbox", box1.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	qopT, err := get[queuedOperation](f.s.store.db, "operation", sTarget.Operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	snapT, foundT, err := getSnapshotByID(f.s.store.db, sTarget.SnapshotID)
	if err != nil || !foundT {
		t.Fatalf("load snapT: found=%v err=%v", foundT, err)
	}
	attT, err := get[snapshotOpAttempt](f.s.store.db, kindSnapshotOpAttempt, sTarget.Operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.s.mu.Lock()
	var gotState, gotReason string
	txErr := f.s.tx(func(tx *storeTx) error {
		nowSample := f.s.now().UTC()
		var rerr error
		gotState, gotReason, rerr = mgr.commitSnapshotAttemptTx(tx, b1, &qopT, snapT, attT, openT.AttemptID, *resT, nowSample)
		return rerr
	})
	f.s.mu.Unlock()
	clockMu.Lock()
	stepOnRead = false
	clockMu.Unlock()
	if txErr != nil {
		t.Fatal(txErr)
	}
	if gotState != "failed" || gotReason != "snapshot_quota_exceeded" {
		t.Fatalf("expected single-sample quota rejection failed/snapshot_quota_exceeded, got state=%q reason=%q", gotState, gotReason)
	}

	// (b) Anomalous missing snapshotOpAttempt on restore report fails closed (no restore-confirmed)!
	box3 := f.create(n, "p23-b3", f.alice, "p23-b3-idem")
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box3.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box3.SandboxID, State: "running", Ready: true, BootID: "boot-" + box3.SandboxID},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box3.SandboxID+"/snapshots", "p23-empty-ready", protocol.SnapshotCreateRequest{Name: "empty-ready"})
	sEmpty := decode[snapshotCreateResponse](t, st, raw, 202)
	_, openE, _, _ := openAttemptViaNode(t, f, nodeClient, sEmpty.Operation.ID)
	resE := stageManifestViaNode(t, f, nodeClient, sEmpty.Operation.ID, openE, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sEmpty.Operation.ID, openE, resE)

	rMissSpec := spec(n.ID, "r-missing-att")
	rMissSpec.FromSnapshotID = sEmpty.SnapshotID
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "p23-rmiss-1", rMissSpec)
	rMissOp := decode[protocol.Operation](t, st, raw, 202)
	// Delete snapshotOpAttempt row to simulate anomalous missing row.
	f.s.mu.Lock()
	_ = f.s.tx(func(tx *storeTx) error {
		_, err := tx.Exec(sqlDeleteObjectByKey, kindSnapshotOpAttempt, rMissOp.ID)
		return err
	})
	f.s.mu.Unlock()
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: rMissOp.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: rMissOp.SandboxID, State: "running", Ready: true, BootID: "boot-rmiss"},
			Snapshot:    &protocol.SnapshotOperationResult{SnapshotID: sEmpty.SnapshotID},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	rMissBox, err := get[protocol.Sandbox](f.s.store.db, "sandbox", rMissOp.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := restoreConfirmed(f.s.store.db, rMissBox); err != nil || ok {
		t.Fatalf("anomalous missing restore attempt wrongly wrote restore-confirmed: ok=%v err=%v", ok, err)
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+rMissOp.ID, "", nil)
	if opAfter := decode[protocol.Operation](t, st, raw, 200); opAfter.State != "failed" {
		t.Fatalf("expected missing restore attempt op failed, got %+v", opAfter)
	}
}

func TestSnapshotManifestIdentityFieldsAndSwappedPagesRejected(t *testing.T) {
	// P1-1:
	// (a) Four single-field identity mismatch empty-tree negative cases (OrgID, Owner,
	//     SourceSandboxID, Arch) MUST be rejected by register_chunks (409 manifest_invalid)
	//     via shared snapshot.ValidateManifestIdentity, MUST NOT write ManifestVerified,
	//     and subsequent commit/heartbeat MUST NOT publish ready!
	// (b) Swapped chunk page order WITHOUT inline res.Chunks (page 0=[c2], page 1=[c1]
	//     while manifest declares [c1, c2]) MUST fail with manifest_chunk_list_mismatch!
	f, mgr := newSnapshotFixture(t, "operator", 20, 20)
	n, nodeClient := f.readyNode()
	box := f.create(n, "id-check-box", f.alice, "id-check-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-idc"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	mismatchFields := []struct {
		name   string
		mutate func(*protocol.SnapshotManifest)
	}{
		{"wrong_org_id", func(m *protocol.SnapshotManifest) { m.OrgID = "org-other" }},
		{"wrong_owner", func(m *protocol.SnapshotManifest) { m.Owner = "mallory" }},
		{"wrong_source_sandbox", func(m *protocol.SnapshotManifest) { m.SourceSandboxID = "sbx-other" }},
		{"wrong_arch", func(m *protocol.SnapshotManifest) {
			if m.Arch == "arm64" {
				m.Arch = "amd64"
			} else {
				m.Arch = "arm64"
			}
		}},
	}

	for _, tc := range mismatchFields {
		t.Run(tc.name, func(t *testing.T) {
			st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "idem-"+tc.name, protocol.SnapshotCreateRequest{Name: tc.name})
			sResp := decode[snapshotCreateResponse](t, st, raw, 202)
			stO, openInfo, rawO, _ := openAttemptViaNode(t, f, nodeClient, sResp.Operation.ID)
			if stO != 200 {
				t.Fatalf("open %s: %d %s", tc.name, stO, string(rawO))
			}
			// Start from a genuinely valid empty manifest, mutate ONLY one identity field,
			// re-sign its canonical tree & SHA-256 so ParseVerifiedManifest passes!
			validBytes, _ := buildValidManifestBytes(t, f, sResp.Operation.ID, 0, nil)
			var env snapshot.ManifestEnvelope
			if err := json.Unmarshal(validBytes, &env); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&env.Manifest)
			treeSHA, err := env.Manifest.CanonicalTreeSHA256()
			if err != nil {
				t.Fatal(err)
			}
			env.Manifest.PlainTreeSHA256 = treeSHA
			mutBytes, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			mutSum := sha256.Sum256(mutBytes)
			mutSHA := hex.EncodeToString(mutSum[:])

			fullPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openInfo.ManifestKey))
			_ = os.MkdirAll(filepath.Dir(fullPath), 0700)
			_ = os.WriteFile(fullPath, mutBytes, 0600)

			// 1. register_chunks MUST reject with 409 manifest_invalid!
			stReg, rawReg, _ := sessionCallViaNode(t, f, nodeClient, sResp.Operation.ID, map[string]any{
				"action":          "register_chunks",
				"attempt_id":      openInfo.AttemptID,
				"manifest_sha256": mutSHA,
				"page":            0,
				"total_chunks":    0,
				"chunks":          []protocol.SnapshotChunkRef{},
			})
			if stReg != http.StatusConflict || !strings.Contains(string(rawReg), "manifest_invalid") {
				t.Fatalf("%s: expected 409 manifest_invalid, got %d %s", tc.name, stReg, string(rawReg))
			}
			// 2. stagedChunkMeta MUST NOT exist (ManifestVerified never written)!
			if _, err := get[stagedChunkMeta](f.s.store.db, kindSnapshotStagedMeta, sResp.Operation.ID); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("%s: stagedChunkMeta wrongly persisted after identity mismatch: err=%v", tc.name, err)
			}
			// 3. Subsequent commit MUST fail (never ready)!
			mustCommitAttemptViaNode(t, f, nodeClient, sResp.Operation.ID, openInfo, &protocol.SnapshotOperationResult{
				SnapshotID:      sResp.SnapshotID,
				ManifestSHA256:  mutSHA,
				PlainTreeSHA256: treeSHA,
				LogicalBytes:    0,
				StoredBytes:     0,
			})
			st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+sResp.SnapshotID, "", nil)
			if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "manifest_unavailable" {
				t.Fatalf("%s: got state=%s reason=%q want failed/manifest_unavailable", tc.name, got.State, got.Reason)
			}
		})
	}

	// (b) Swapped chunk page order WITHOUT inline res.Chunks -> manifest_chunk_list_mismatch!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "idem-swapped-pages", protocol.SnapshotCreateRequest{Name: "swapped-pages"})
	sSwap := decode[snapshotCreateResponse](t, st, raw, 202)
	_, openSwap, _, _ := openAttemptViaNode(t, f, nodeClient, sSwap.Operation.ID)
	d1 := strings.Repeat("1", 64)
	d2 := strings.Repeat("2", 64)
	c1 := protocol.SnapshotChunkRef{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("3", 64), SizeBytes: 64}
	c2 := protocol.SnapshotChunkRef{ChunkKey: prefix + d2, CipherSHA256: d2, PlainSHA256: strings.Repeat("4", 64), SizeBytes: 64}
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, sSwap.Operation.ID, c1.ChunkKey, 64); psSt != 200 {
		t.Fatalf("presign c1 failed: %d", psSt)
	}
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, sSwap.Operation.ID, c2.ChunkKey, 64); psSt != 200 {
		t.Fatalf("presign c2 failed: %d", psSt)
	}
	manBytes, resSwap := buildValidManifestBytes(t, f, sSwap.Operation.ID, 128, []protocol.SnapshotChunkRef{c1, c2})
	fullSwap := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openSwap.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(fullSwap), 0700)
	_ = os.WriteFile(fullSwap, manBytes, 0600)
	// Register pages in SWAPPED order: page 0=[c2], page 1=[c1]!
	if stR0, rawR0, _ := sessionCallViaNode(t, f, nodeClient, sSwap.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openSwap.AttemptID,
		"manifest_sha256": resSwap.ManifestSHA256,
		"page":            0,
		"total_chunks":    2,
		"chunks":          []protocol.SnapshotChunkRef{c2},
	}); stR0 != 200 {
		t.Fatalf("register swapped page 0: %d %s", stR0, string(rawR0))
	}
	if stR1, rawR1, _ := sessionCallViaNode(t, f, nodeClient, sSwap.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openSwap.AttemptID,
		"manifest_sha256": resSwap.ManifestSHA256,
		"page":            1,
		"total_chunks":    2,
		"chunks":          []protocol.SnapshotChunkRef{c1},
	}); stR1 != 200 {
		t.Fatalf("register swapped page 1: %d %s", stR1, string(rawR1))
	}
	// Commit with NO inline chunks (ChunkCount=0, Chunks=nil) -> MUST fail manifest_chunk_list_mismatch!
	mustCommitAttemptViaNode(t, f, nodeClient, sSwap.Operation.ID, openSwap, &protocol.SnapshotOperationResult{
		SnapshotID:      sSwap.SnapshotID,
		ManifestSHA256:  resSwap.ManifestSHA256,
		PlainTreeSHA256: resSwap.PlainTreeSHA256,
		LogicalBytes:    resSwap.LogicalBytes,
		StoredBytes:     resSwap.StoredBytes,
		ChunkCount:      0,
		Chunks:          nil,
	})
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+sSwap.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "manifest_chunk_list_mismatch" {
		t.Fatalf("swapped pages without inline got state=%s reason=%q want failed/manifest_chunk_list_mismatch", got.State, got.Reason)
	}
}

func TestSnapshotR6AttemptOwnershipAndIdempotentSettlement(t *testing.T) {
	// P1-2: Cover ALL 4 critical control-plane interleavings:
	// 1. Same valid ticket calls open A then open B -> A calls fail(attempt_id=A) -> 409 superseded,
	//    B's session/pages/reservation/exportPin/op.UpdatedAt/audit untouched -> B commits ready;
	// 2. Different tickets: B already settled fail(DiskFull) -> stale A fail(attempt_id=A) & stale A
	//    heartbeat leave DiskFull & single audit untouched;
	// 3. Identical Manifest bytes: B registers page 0 (missing page 1), stale A succeeded heartbeat
	//    with identical ManifestSHA256 arrives -> silently ignored (zero op.UpdatedAt/audit change,
	//    B neither killed nor published early) -> B registers page 1 & commits ready;
	// 4. Response-lost idempotent retry on BOTH fail(attempt_id) and commit(attempt_id) -> 200 OK,
	//    zero duplicate audit, zero op.UpdatedAt mutation!
	f, mgr := newSnapshotFixture(t, "operator", 20, 20)
	n, nodeClient := f.readyNode()
	box := f.create(n, "r6-own-box", f.alice, "r6-own-box-1")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-r6"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	prefix, _ := mgr.chunkKeyPrefix("poc")

	// Seed parent snapshot for exportPin checks.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r6-parent-1", protocol.SnapshotCreateRequest{Name: "r6-parent"})
	sParent := decode[snapshotCreateResponse](t, st, raw, 202)
	_, openP, _, _ := openAttemptViaNode(t, f, nodeClient, sParent.Operation.ID)
	pRes := stageManifestViaNode(t, f, nodeClient, sParent.Operation.ID, openP, 0, nil)
	mustCommitAttemptViaNode(t, f, nodeClient, sParent.Operation.ID, openP, pRes)

	doSessionPut := func(sessURL string, body map[string]any) (int, []byte) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPut, sessURL, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		resp, err := nodeClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// Case 1: SAME valid ticket opens A then opens B (NO token rebinding!).
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r6-case1-same-ticket", protocol.SnapshotCreateRequest{
		Name:             "same-ticket",
		ParentSnapshotID: sParent.SnapshotID,
	})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	stOA, openA, rawOA, sharedSessURL := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID)
	if stOA != 200 {
		t.Fatalf("case 1 open A: %d %s", stOA, string(rawOA))
	}
	// Call open B on the EXACT SAME sharedSessURL!
	stOB, rawOB := doSessionPut(sharedSessURL, map[string]any{"action": "open"})
	if stOB != 200 {
		t.Fatalf("case 1 open B on same ticket: %d %s", stOB, string(rawOB))
	}
	var openB openAttemptResp
	if err := json.Unmarshal(rawOB, &openB); err != nil || openB.AttemptID == openA.AttemptID {
		t.Fatalf("case 1 open B decode/distinct failed: err=%v openA=%s openB=%s", err, openA.AttemptID, openB.AttemptID)
	}
	// Presign + stage Manifest B on sharedSessURL with attempt_id=B.
	dB := strings.Repeat("5", 64)
	cB := protocol.SnapshotChunkRef{ChunkKey: prefix + dB, CipherSHA256: dB, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 64}
	if psSt, psRaw := doSessionPut(sharedSessURL, map[string]any{
		"action":     "presign",
		"attempt_id": openB.AttemptID,
		"presign":    []map[string]any{{"chunk_key": cB.ChunkKey, "size_bytes": 64}},
	}); psSt != 200 {
		t.Fatalf("case 1 presign B: %d %s", psSt, string(psRaw))
	}
	manBBytes, resB := buildValidManifestBytes(t, f, s1.Operation.ID, 64, []protocol.SnapshotChunkRef{cB})
	pathB := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openB.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(pathB), 0700)
	_ = os.WriteFile(pathB, manBBytes, 0600)
	if rSt, rRaw := doSessionPut(sharedSessURL, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": resB.ManifestSHA256,
		"page":            0,
		"total_chunks":    1,
		"chunks":          []protocol.SnapshotChunkRef{cB},
	}); rSt != 200 {
		t.Fatalf("case 1 register B: %d %s", rSt, string(rRaw))
	}

	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s1.Operation.ID, "", nil)
	op1Before := decode[protocol.Operation](t, st, raw, 200)
	var audit1Before int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", s1.Operation.ID).Scan(&audit1Before)

	// NOW A calls fail(attempt_id=A) on the SAME sharedSessURL -> MUST be 409 snapshot_attempt_superseded!
	if fSt, fRaw := doSessionPut(sharedSessURL, map[string]any{
		"action":     "fail",
		"attempt_id": openA.AttemptID,
		"reason":     "StaleSameTicketFail",
	}); fSt != http.StatusConflict || !strings.Contains(string(fRaw), "snapshot_attempt_superseded") {
		t.Fatalf("case 1 A fail on same ticket got %d %s want 409 snapshot_attempt_superseded", fSt, string(fRaw))
	}
	// Verify ZERO mutation to op.UpdatedAt, audit, B's staged meta, reservation, and parent exportPin!
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s1.Operation.ID, "", nil)
	op1Mid := decode[protocol.Operation](t, st, raw, 200)
	if op1Mid.State != "pending" || !op1Mid.UpdatedAt.Equal(op1Before.UpdatedAt) {
		t.Fatalf("case 1 stale A fail mutated op: before=%+v mid=%+v", op1Before, op1Mid)
	}
	var audit1Mid int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", s1.Operation.ID).Scan(&audit1Mid)
	if audit1Mid != audit1Before {
		t.Fatalf("case 1 stale A fail wrote audit: before=%d mid=%d", audit1Before, audit1Mid)
	}
	if stDel, _ := f.request(f.client, f.alice, "DELETE", "/v1/snapshots/"+sParent.SnapshotID, "", nil); stDel != http.StatusConflict {
		t.Fatalf("case 1 parent export pin lost: DELETE=%d want 409", stDel)
	}
	// B commits TWICE (testing Case 4 idempotent commit retry too!) -> 200 OK both times, 1 audit!
	if cSt, cRaw := doSessionPut(sharedSessURL, map[string]any{"action": "commit", "attempt_id": openB.AttemptID, "snapshot": resB}); cSt != 200 {
		t.Fatalf("case 1 commit B #1: %d %s", cSt, string(cRaw))
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s1.Operation.ID, "", nil)
	op1Committed := decode[protocol.Operation](t, st, raw, 200)
	if cSt2, cRaw2 := doSessionPut(sharedSessURL, map[string]any{"action": "commit", "attempt_id": openB.AttemptID, "snapshot": resB}); cSt2 != 200 {
		t.Fatalf("case 4 idempotent commit B #2 failed: %d %s", cSt2, string(cRaw2))
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s1.Operation.ID, "", nil)
	op1Retry := decode[protocol.Operation](t, st, raw, 200)
	if op1Retry.State != "succeeded" || !op1Retry.UpdatedAt.Equal(op1Committed.UpdatedAt) {
		t.Fatalf("case 4 commit retry mutated op: before=%+v after=%+v", op1Committed, op1Retry)
	}
	var succAudits int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='operation.succeeded' AND target=$1", s1.Operation.ID).Scan(&succAudits)
	if succAudits != 1 {
		t.Fatalf("case 4 expected exactly 1 operation.succeeded audit, got %d", succAudits)
	}

	// Case 2: Different tickets; B settles fail(DiskFull), then stale A fail(attempt_id=A) & stale A heartbeat arrive!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r6-case2-diskfull", protocol.SnapshotCreateRequest{Name: "diskfull"})
	s2 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open2A, _, sess2A := openAttemptViaNode(t, f, nodeClient, s2.Operation.ID)
	_, open2B, _, sess2B := openAttemptViaNode(t, f, nodeClient, s2.Operation.ID)
	if fSt, fRaw := doSessionPut(sess2B, map[string]any{"action": "fail", "attempt_id": open2B.AttemptID, "reason": "DiskFull"}); fSt != 200 {
		t.Fatalf("case 2 B fail: %d %s", fSt, string(fRaw))
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s2.Operation.ID, "", nil)
	op2Settled := decode[protocol.Operation](t, st, raw, 200)
	// Idempotent retry of B's own fail (Case 4 response-lost retry) -> 200 OK, zero duplicate audit!
	if fSt2, fRaw2 := doSessionPut(sess2B, map[string]any{"action": "fail", "attempt_id": open2B.AttemptID, "reason": "DiskFull"}); fSt2 != 200 {
		t.Fatalf("case 4 idempotent fail B retry: %d %s", fSt2, string(fRaw2))
	}
	// Stale A fail(attempt_id=A) -> 409 snapshot_attempt_superseded!
	if fStA, fRawA := doSessionPut(sess2A, map[string]any{"action": "fail", "attempt_id": open2A.AttemptID, "reason": "StaleAError"}); fStA != http.StatusConflict || !strings.Contains(string(fRawA), "snapshot_attempt_superseded") {
		t.Fatalf("case 2 stale A fail got %d %s want 409 snapshot_attempt_superseded", fStA, string(fRawA))
	}
	// Stale A unattributed failed heartbeat -> ignored!
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s2.Operation.ID,
			State:       "failed",
			Error:       "StaleAHeartbeat",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-r6"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s2.Operation.ID, "", nil)
	op2After := decode[protocol.Operation](t, st, raw, 200)
	if op2After.State != "failed" || op2After.Error != "DiskFull" || !op2After.UpdatedAt.Equal(op2Settled.UpdatedAt) {
		t.Fatalf("case 2 DiskFull polluted by stale A: settled=%+v after=%+v", op2Settled, op2After)
	}
	var fail2Audits int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='operation.failed' AND target=$1", s2.Operation.ID).Scan(&fail2Audits)
	if fail2Audits != 1 {
		t.Fatalf("case 2 expected exactly 1 operation.failed audit, got %d", fail2Audits)
	}

	// Case 3: Identical Manifest bytes across A & B; B registers ONLY page 0 (missing page 1),
	// stale A succeeded heartbeat (with IDENTICAL ManifestSHA256!) arrives -> MUST be silently ignored!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r6-case3-same-bytes", protocol.SnapshotCreateRequest{
		Name:             "same-manifest-bytes",
		ParentSnapshotID: sParent.SnapshotID,
	})
	s3 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open3A, _, sess3A := openAttemptViaNode(t, f, nodeClient, s3.Operation.ID)
	_, open3B, _, sess3B := openAttemptViaNode(t, f, nodeClient, s3.Operation.ID)
	d31 := strings.Repeat("1", 64)
	d32 := strings.Repeat("2", 64)
	c31 := protocol.SnapshotChunkRef{ChunkKey: prefix + d31, CipherSHA256: d31, PlainSHA256: strings.Repeat("3", 64), SizeBytes: 64}
	c32 := protocol.SnapshotChunkRef{ChunkKey: prefix + d32, CipherSHA256: d32, PlainSHA256: strings.Repeat("4", 64), SizeBytes: 64}
	if psSt, psRaw := doSessionPut(sess3B, map[string]any{
		"action":     "presign",
		"attempt_id": open3B.AttemptID,
		"presign":    []map[string]any{{"chunk_key": c31.ChunkKey, "size_bytes": 64}, {"chunk_key": c32.ChunkKey, "size_bytes": 64}},
	}); psSt != 200 {
		t.Fatalf("case 3 presign B: %d %s", psSt, string(psRaw))
	}
	// Write IDENTICAL manifest bytes to BOTH A and B manifest keys!
	identicalBytes, res3 := buildValidManifestBytes(t, f, s3.Operation.ID, 128, []protocol.SnapshotChunkRef{c31, c32})
	for _, mk := range []string{open3A.ManifestKey, open3B.ManifestKey} {
		p := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(mk))
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		_ = os.WriteFile(p, identicalBytes, 0600)
	}
	// B registers ONLY page 0 ([c31]); page 1 ([c32]) is NOT registered yet!
	if rSt, rRaw := doSessionPut(sess3B, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open3B.AttemptID,
		"manifest_sha256": res3.ManifestSHA256,
		"page":            0,
		"total_chunks":    2,
		"chunks":          []protocol.SnapshotChunkRef{c31},
	}); rSt != 200 {
		t.Fatalf("case 3 register B page 0: %d %s", rSt, string(rRaw))
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s3.Operation.ID, "", nil)
	op3Before := decode[protocol.Operation](t, st, raw, 200)
	var audit3Before int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", s3.Operation.ID).Scan(&audit3Before)

	// Stale A calls commit(attempt_id=A) -> 409 snapshot_attempt_superseded!
	if cStA, cRawA := doSessionPut(sess3A, map[string]any{"action": "commit", "attempt_id": open3A.AttemptID, "snapshot": res3}); cStA != http.StatusConflict || !strings.Contains(string(cRawA), "snapshot_attempt_superseded") {
		t.Fatalf("case 3 stale A commit got %d %s want 409 snapshot_attempt_superseded", cStA, string(cRawA))
	}
	// Stale A sends unattributed succeeded heartbeat with IDENTICAL ManifestSHA256!
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s3.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-r6"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      s3.SnapshotID,
				ManifestSHA256:  res3.ManifestSHA256,
				PlainTreeSHA256: res3.PlainTreeSHA256,
				LogicalBytes:    res3.LogicalBytes,
				StoredBytes:     res3.StoredBytes,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	// Verify ZERO mutation to op.UpdatedAt, ZERO audit, s3 STILL creating (neither killed nor published early)!
	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+s3.Operation.ID, "", nil)
	op3Mid := decode[protocol.Operation](t, st, raw, 200)
	if op3Mid.State != "pending" || !op3Mid.UpdatedAt.Equal(op3Before.UpdatedAt) {
		t.Fatalf("case 3 identical-manifest stale heartbeat mutated op: before=%+v mid=%+v", op3Before, op3Mid)
	}
	var audit3Mid int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", s3.Operation.ID).Scan(&audit3Mid)
	if audit3Mid != audit3Before {
		t.Fatalf("case 3 identical-manifest stale heartbeat wrote audit: before=%d mid=%d", audit3Before, audit3Mid)
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s3.SnapshotID, "", nil)
	if gotMid := decode[protocol.Snapshot](t, st, raw, 200); gotMid.State != protocol.SnapshotStateCreating {
		t.Fatalf("case 3 expected s3 still creating, got %+v", gotMid)
	}
	// Now B registers page 1 and commits -> READY!
	if rSt1, rRaw1 := doSessionPut(sess3B, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open3B.AttemptID,
		"manifest_sha256": res3.ManifestSHA256,
		"page":            1,
		"total_chunks":    2,
		"chunks":          []protocol.SnapshotChunkRef{c32},
	}); rSt1 != 200 {
		t.Fatalf("case 3 register B page 1: %d %s", rSt1, string(rRaw1))
	}
	if cStB, cRawB := doSessionPut(sess3B, map[string]any{
		"action":     "commit",
		"attempt_id": open3B.AttemptID,
		"snapshot": &protocol.SnapshotOperationResult{
			SnapshotID:      s3.SnapshotID,
			ManifestSHA256:  res3.ManifestSHA256,
			PlainTreeSHA256: res3.PlainTreeSHA256,
			LogicalBytes:    res3.LogicalBytes,
			StoredBytes:     res3.StoredBytes,
		},
	}); cStB != 200 {
		t.Fatalf("case 3 commit B: %d %s", cStB, string(cRawB))
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s3.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateReady || got.ChunkCount != 2 {
		t.Fatalf("case 3 expected s3 ready with 2 chunks, got %+v", got)
	}
}

func TestSnapshotSettlementStatusEndpointAuthAndLifecycle(t *testing.T) {
	// P1-1: Verify GET /v1/snapshot-objects/settlements/{opID}?attempt_id=...
	// enforces node mTLS + node ownership, reports active/superseded/settled/cancelled,
	// and authoritatively answers settled commit & fail across +15m clock advance
	// (>10m ticket TTL) and a real control-plane restart (empty in-memory sessions)!
	f, mgr := newSnapshotFixture(t, "operator", 20, 4096)
	var nowMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	setClock := func() {
		f.s.now = func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		}
	}
	setClock()

	n1, nodeClient1 := f.readyNode()
	_, nodeClient2 := f.readyNode()
	box := f.create(n1, "r7-box", f.alice, "r7-box-1")
	st, raw := f.request(nodeClient1, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-r7"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	// (1) Create snapshot 1 -> open A, verify active -> open B, verify A superseded & B active ->
	// commit B -> advance clock +15m (>10m session TTL) & restart Server -> old session 403,
	// settlement status endpoint STILL returns settled:true, terminal:true, state:"succeeded"!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r7-snap-commit", protocol.SnapshotCreateRequest{Name: "r7-commit"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open1A, _, sess1A := openAttemptViaNode(t, f, nodeClient1, s1.Operation.ID)

	// Auth checks: user bearer token -> 403; wrong node -> 403; invalid IDs -> 400.
	st, _ = f.request(f.client, f.alice, "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id="+open1A.AttemptID, "", nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for user bearer token on settlement status, got %d", st)
	}
	st, _ = f.request(nodeClient2, "", "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id="+open1A.AttemptID, "", nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong node on settlement status, got %d", st)
	}
	st, _ = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id=bad!id", "", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid attempt_id, got %d", st)
	}

	// Active A:
	st, raw = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id="+open1A.AttemptID, "", nil)
	gotA := decode[snapshotSettlementStatusResponse](t, st, raw, 200)
	if !gotA.Active || gotA.Terminal || gotA.Settled || gotA.Superseded {
		t.Fatalf("expected active status for A, got %+v", gotA)
	}

	// Open B -> A superseded, B active:
	_, open1B, _, sess1B := openAttemptViaNode(t, f, nodeClient1, s1.Operation.ID)
	st, raw = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id="+open1A.AttemptID, "", nil)
	gotASup := decode[snapshotSettlementStatusResponse](t, st, raw, 200)
	if !gotASup.Superseded || !gotASup.Terminal || gotASup.Active {
		t.Fatalf("expected superseded+terminal for A, got %+v", gotASup)
	}
	st, raw = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id="+open1B.AttemptID, "", nil)
	gotBAct := decode[snapshotSettlementStatusResponse](t, st, raw, 200)
	if !gotBAct.Active || gotBAct.Terminal || gotBAct.Settled || gotBAct.Superseded {
		t.Fatalf("expected active for B, got %+v", gotBAct)
	}

	// Commit B cleanly:
	mBytes1, res1 := buildValidManifestBytes(t, f, s1.Operation.ID, 0, nil)
	p1 := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(open1B.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(p1), 0700)
	_ = os.WriteFile(p1, mBytes1, 0600)
	if rSt, rRaw := doSessionPutWithClient(t, nodeClient1, sess1B, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      open1B.AttemptID,
		"manifest_sha256": res1.ManifestSHA256,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	}); rSt != 200 {
		t.Fatalf("register B page 0: %d %s", rSt, string(rRaw))
	}
	if cSt, cRaw := doSessionPutWithClient(t, nodeClient1, sess1B, map[string]any{
		"action":     "commit",
		"attempt_id": open1B.AttemptID,
		"snapshot":   res1,
	}); cSt != 200 {
		t.Fatalf("commit B: %d %s", cSt, string(cRaw))
	}

	// (2) Create snapshot 2 -> settle fail with "DiskFull":
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r7-snap-fail", protocol.SnapshotCreateRequest{Name: "r7-fail"})
	s2 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open2, _, sess2 := openAttemptViaNode(t, f, nodeClient1, s2.Operation.ID)
	if fSt, fRaw := doSessionPutWithClient(t, nodeClient1, sess2, map[string]any{
		"action":     "fail",
		"attempt_id": open2.AttemptID,
		"reason":     "DiskFull",
	}); fSt != 200 {
		t.Fatalf("fail s2: %d %s", fSt, string(fRaw))
	}

	// (3) Create snapshot 3 -> open attempt -> cancel operation:
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r7-snap-cancel", protocol.SnapshotCreateRequest{Name: "r7-cancel"})
	s3 := decode[snapshotCreateResponse](t, st, raw, 202)
	_, open3, _, _ := openAttemptViaNode(t, f, nodeClient1, s3.Operation.ID)
	f.s.mu.Lock()
	if err := f.s.tx(func(tx *storeTx) error {
		qop, err := get[queuedOperation](tx, "operation", s3.Operation.ID)
		if err != nil {
			return err
		}
		qop.State = "cancelled"
		qop.Error = "cancelled by test"
		if err := put(tx, "operation", qop.ID, qop); err != nil {
			return err
		}
		return mgr.CancelOperation(tx, s3.Operation)
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatalf("cancel s3: %v", err)
	}
	f.s.mu.Unlock()

	// Advance clock +15 minutes (well past 10m ticket expiry!) AND verify old session returns 403!
	nowMu.Lock()
	curNow = curNow.Add(15 * time.Minute)
	nowMu.Unlock()
	if expSt, _ := doSessionPutWithClient(t, nodeClient1, sess1A, map[string]any{"action": "fail", "attempt_id": open1A.AttemptID, "reason": "late"}); expSt != http.StatusForbidden {
		t.Fatalf("expected 403 on expired session URL after +15m, got %d", expSt)
	}

	// Restart control plane completely (empty in-memory sessions!) with clock still +15m:
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	setClock()

	// Verify settled commit (s1), settled fail (s2), and cancelled (s3) ALL resolve authoritatively!
	st, raw = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s1.Operation.ID+"?attempt_id="+open1B.AttemptID, "", nil)
	post1 := decode[snapshotSettlementStatusResponse](t, st, raw, 200)
	if !post1.Settled || !post1.Terminal || post1.Active || post1.State != "succeeded" {
		t.Fatalf("post-restart s1 expected settled/terminal/succeeded, got %+v", post1)
	}
	st, raw = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s2.Operation.ID+"?attempt_id="+open2.AttemptID, "", nil)
	post2 := decode[snapshotSettlementStatusResponse](t, st, raw, 200)
	if !post2.Settled || !post2.Terminal || post2.Active || post2.State != "failed" || post2.Reason != "DiskFull" {
		t.Fatalf("post-restart s2 expected settled/terminal/failed/DiskFull, got %+v", post2)
	}
	st, raw = f.request(nodeClient1, "", "GET", "/v1/snapshot-objects/settlements/"+s3.Operation.ID+"?attempt_id="+open3.AttemptID, "", nil)
	post3 := decode[snapshotSettlementStatusResponse](t, st, raw, 200)
	if !post3.Terminal || post3.Active {
		t.Fatalf("post-restart s3 expected terminal/!active, got %+v", post3)
	}
}

func TestSnapshotR7StaleRunningAndUnknownHeartbeatsIgnoredAfterAttemptOpen(t *testing.T) {
	// P2-2: Once AttemptCount > 0 (active attempt B open), stale unattributed
	// "running" and "unknown" heartbeats MUST be silently ignored: op.UpdatedAt,
	// op.State, op.Error, audit count, and active byte reservation remain untouched,
	// and B settles cleanly to ready with exactly 1 terminal audit!
	f, mgr := newSnapshotFixture(t, "operator", 20, 4096)
	var nowMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	f.s.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	n, nodeClient := f.readyNode()
	box := f.create(n, "r7-p22", f.alice, "r7-p22-box")
	st, raw := f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: box.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p22"},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.SandboxID+"/snapshots", "r7-p22-snap", protocol.SnapshotCreateRequest{Name: "r7-p22-snap"})
	sc := decode[snapshotCreateResponse](t, st, raw, 202)
	_, _, _, _ = openAttemptViaNode(t, f, nodeClient, sc.Operation.ID)          // Attempt A
	_, openB, _, sessB := openAttemptViaNode(t, f, nodeClient, sc.Operation.ID) // Attempt B

	// Presign a 128-byte chunk on B so an active candidate reservation exists.
	prefix, _ := mgr.chunkKeyPrefix(f.cfg.Project)
	digest := strings.Repeat("c", 64)
	chunk := protocol.SnapshotChunkRef{ChunkKey: prefix + digest, CipherSHA256: digest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 128}
	if pSt, pRaw := doSessionPutWithClient(t, nodeClient, sessB, map[string]any{
		"action":     "presign",
		"attempt_id": openB.AttemptID,
		"presign":    []map[string]any{{"chunk_key": chunk.ChunkKey, "size_bytes": int64(128)}},
	}); pSt != 200 {
		t.Fatalf("presign B: %d %s", pSt, string(pRaw))
	}

	st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+sc.Operation.ID, "", nil)
	opBefore := decode[protocol.Operation](t, st, raw, 200)
	var auditBefore int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", sc.Operation.ID).Scan(&auditBefore)
	candKey := candidateKey(sc.Operation.ID, openB.AttemptID, chunk.ChunkKey)
	candBefore, err := get[candidateObject](f.s.store.db, kindSnapshotCandidate, candKey)
	if err != nil || candBefore.SizeBytes != 128 || candBefore.Superseded {
		t.Fatalf("expected 128-byte candidate reservation before stale heartbeats, got cand=%+v err=%v", candBefore, err)
	}

	// Advance clock so any op.UpdatedAt mutation is detectable, then send stale
	// unattributed "running" AND "unknown" heartbeats!
	nowMu.Lock()
	curNow = curNow.Add(5 * time.Second)
	nowMu.Unlock()
	for _, stale := range []protocol.OperationResult{
		{
			OperationID: sc.Operation.ID,
			State:       "running",
			Error:       "StaleRunningFromA",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p22"},
		},
		{
			OperationID: sc.Operation.ID,
			State:       "unknown",
			Error:       "StaleUnknownFromA",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p22"},
		},
	} {
		st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
			Results: []protocol.OperationResult{stale},
		})
		decode[map[string]bool](t, st, raw, 200)

		st, raw = f.request(f.client, f.alice, "GET", "/v1/operations/"+sc.Operation.ID, "", nil)
		opAfter := decode[protocol.Operation](t, st, raw, 200)
		if !opAfter.UpdatedAt.Equal(opBefore.UpdatedAt) || opAfter.State != opBefore.State || opAfter.Error != opBefore.Error {
			t.Fatalf("stale %q heartbeat mutated op: before=%+v after=%+v", stale.State, opBefore, opAfter)
		}
		var auditAfter int
		_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=$1", sc.Operation.ID).Scan(&auditAfter)
		if auditAfter != auditBefore {
			t.Fatalf("stale %q heartbeat wrote audit: before=%d after=%d", stale.State, auditBefore, auditAfter)
		}
		candAfter, rerr := get[candidateObject](f.s.store.db, kindSnapshotCandidate, candKey)
		if rerr != nil || candAfter.SizeBytes != 128 || candAfter.Superseded {
			t.Fatalf("stale %q heartbeat altered candidate reservation: got %+v err=%v", stale.State, candAfter, rerr)
		}
	}

	// Now B uploads manifest, registers page 0, and commits cleanly -> ready!
	mBytes, resB := buildValidManifestBytes(t, f, sc.Operation.ID, 128, []protocol.SnapshotChunkRef{chunk})
	p := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(openB.ManifestKey))
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	_ = os.WriteFile(p, mBytes, 0600)
	if rSt, rRaw := doSessionPutWithClient(t, nodeClient, sessB, map[string]any{
		"action":          "register_chunks",
		"attempt_id":      openB.AttemptID,
		"manifest_sha256": resB.ManifestSHA256,
		"page":            0,
		"total_chunks":    1,
		"chunks":          []protocol.SnapshotChunkRef{chunk},
	}); rSt != 200 {
		t.Fatalf("register B page 0: %d %s", rSt, string(rRaw))
	}
	if cSt, cRaw := doSessionPutWithClient(t, nodeClient, sessB, map[string]any{
		"action":     "commit",
		"attempt_id": openB.AttemptID,
		"snapshot":   resB,
	}); cSt != 200 {
		t.Fatalf("commit B: %d %s", cSt, string(cRaw))
	}
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+sc.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateReady || got.ChunkCount != 1 {
		t.Fatalf("expected B ready with 1 chunk, got %+v", got)
	}
	var succAudits int
	_ = f.s.store.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='operation.succeeded' AND target=$1", sc.Operation.ID).Scan(&succAudits)
	if succAudits != 1 {
		t.Fatalf("expected exactly 1 operation.succeeded audit, got %d", succAudits)
	}
}

func doSessionPutWithClient(t *testing.T, c *http.Client, sessionURL string, payload map[string]any) (int, []byte) {
	t.Helper()
	b, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPut, sessionURL, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("PUT %s: %v", sessionURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}
