package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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

func presignChunkViaNode(t *testing.T, f *fixture, nodeClient *http.Client, opID, chunkKey string, sizeBytes int64) (int, []byte) {
	t.Helper()
	st, raw, _ := sessionCallViaNode(t, f, nodeClient, opID, map[string]any{
		"action": "presign",
		"presign": []map[string]any{
			{"chunk_key": chunkKey, "size_bytes": sizeBytes},
		},
	})
	return st, raw
}

type hookObjectStore struct {
	inner    snapshot.ObjectStore
	onDelete func(ctx context.Context, key string) error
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
	writeLocalObj(m1Key, []byte(`{"v":1}`))
	for _, ck := range []string{c1Key, cOnly1Key} {
		if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp1.Operation.ID, ck, 1<<20); psSt != 200 {
			t.Fatalf("presign S1 chunk %s failed: %d %s", ck, psSt, string(psBody))
		}
	}

	// Node reports S1 succeeded.
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: createOp.SandboxID, State: "running", Ready: true, BootID: "boot-1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp1.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    2 << 20,
				StoredBytes:     2 << 20,
				ChunkCount:      2,
				Chunks: []protocol.SnapshotChunkRef{
					{ChunkKey: c1Key, CipherSHA256: c1Digest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 1 << 20},
					{ChunkKey: cOnly1Key, CipherSHA256: cOnly1Digest, PlainSHA256: strings.Repeat("e", 64), SizeBytes: 1 << 20},
				},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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
	writeLocalObj(m2Key, []byte(`{"v":2}`))
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp2.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: createOp.SandboxID, State: "running", Ready: true, BootID: "boot-1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp2.SnapshotID,
				ManifestSHA256:  strings.Repeat("c", 64),
				PlainTreeSHA256: strings.Repeat("f", 64),
				LogicalBytes:    2 << 20,
				StoredBytes:     2 << 20,
				ChunkCount:      2,
				Chunks: []protocol.SnapshotChunkRef{
					{ChunkKey: c1Key, CipherSHA256: c1Digest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 1 << 20},
					{ChunkKey: c2Key, CipherSHA256: c2Digest, PlainSHA256: strings.Repeat("9", 64), SizeBytes: 1 << 20},
				},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, p1.Operation.ID, cKey, 15); psSt != 200 {
		t.Fatalf("presign P1 chunk failed: %d %s", psSt, string(psBody))
	}
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: p1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-r1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      p1.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    15,
				StoredBytes:     15,
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: cKey, CipherSHA256: cDigest, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 15}},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

	// Start incremental child C1 referencing P1 and open its export attempt.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "c1-idem-key-1", protocol.SnapshotCreateRequest{
		Name:             "c1",
		ParentSnapshotID: p1.SnapshotID,
	})
	c1 := decode[snapshotCreateResponse](t, status, raw, 202)
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, c1.Operation.ID); stO != 200 {
		t.Fatalf("open C1 failed: %d %s", stO, string(rawO))
	}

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

	// Case (b): While GC is paused holding persistent claim on k2Key, late child report arrives!
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: c1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-r1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      c1.SnapshotID,
				ManifestSHA256:  strings.Repeat("c", 64),
				PlainTreeSHA256: strings.Repeat("d", 64),
				LogicalBytes:    30,
				StoredBytes:     30,
				ChunkCount:      2,
				Chunks: []protocol.SnapshotChunkRef{
					{ChunkKey: cKey, CipherSHA256: cDigest, PlainSHA256: strings.Repeat("6", 64), SizeBytes: 15},
					{ChunkKey: k2Key, CipherSHA256: k2Digest, PlainSHA256: strings.Repeat("8", 64), SizeBytes: 15},
				},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, c2.Operation.ID); stO != 200 {
		t.Fatalf("open C2 failed: %d %s", stO, string(rawO))
	}
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: c2.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-r1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      c2.SnapshotID,
				ManifestSHA256:  strings.Repeat("e", 64),
				PlainTreeSHA256: strings.Repeat("f", 64),
				LogicalBytes:    15,
				StoredBytes:     15,
				ChunkCount:      1,
				Chunks: []protocol.SnapshotChunkRef{
					{ChunkKey: k2Key, CipherSHA256: k2Digest, PlainSHA256: strings.Repeat("8", 64), SizeBytes: 15},
				},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)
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
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, bigKey, 2<<20); psSt != 200 {
		t.Fatalf("presign big chunk failed: %d %s", psSt, string(psBody))
	}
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

	// Node reports 2 MiB (> 1 MiB quota).
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-q1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp.SnapshotID,
				ManifestSHA256:  strings.Repeat("b", 64),
				PlainTreeSHA256: strings.Repeat("c", 64),
				LogicalBytes:    2 << 20,
				StoredBytes:     2 << 20,
				ChunkCount:      1,
				Chunks: []protocol.SnapshotChunkRef{
					{ChunkKey: bigKey, CipherSHA256: bigDigest, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 2 << 20},
				},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, liveResp.Operation.ID, sharedKey, 16); psSt != 200 {
		t.Fatalf("presign shared chunk failed: %d %s", psSt, string(psBody))
	}
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: liveResp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-o1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      liveResp.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    16,
				StoredBytes:     16,
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: sharedKey, CipherSHA256: sharedDigest, PlainSHA256: strings.Repeat("2", 64), SizeBytes: 16}},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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

	// Node reports failure (e.g. 3rd PUT failed).
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: failResp.Operation.ID,
			State:       "failed",
			Error:       "SnapshotCreateFailed",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-o1"},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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

	// 1. 0-byte snapshot without open/manifest candidate MUST fail closed (P2-2)!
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
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateFailed || got.Reason != "manifest_unavailable" {
		t.Fatalf("expected 0-chunk snapshot without manifest candidate to fail with manifest_unavailable, got %+v", got)
	}

	// 1b. 0-byte snapshot WITH open attempt (manifest candidate present) succeeds!
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s0-idem-key", protocol.SnapshotCreateRequest{Name: "empty"})
	s0 := decode[snapshotCreateResponse](t, st, raw, 202)
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, s0.Operation.ID); stO != 200 {
		t.Fatalf("open s0 failed: %d %s", stO, string(rawO))
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s0.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box1.SandboxID, State: "running", Ready: true, BootID: "boot-" + box1.SandboxID},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      s0.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
	st, raw = f.request(f.client, f.alice, "GET", "/v1/snapshots/"+s0.SnapshotID, "", nil)
	if got := decode[protocol.Snapshot](t, st, raw, 200); got.State != protocol.SnapshotStateReady {
		t.Fatalf("expected 0-chunk snapshot with active manifest candidate to be ready, got %+v", got)
	}

	// 2. 1-byte snapshot succeeds under 1 MiB quota (previously rounded 1B->1MiB and blocked all further snapshots!).
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s1-idem-key", protocol.SnapshotCreateRequest{Name: "one-byte"})
	s1 := decode[snapshotCreateResponse](t, st, raw, 202)
	d1 := strings.Repeat("1", 64)
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, s1.Operation.ID, prefix+d1, 1); psSt != 200 {
		t.Fatalf("presign 1-byte chunk failed: %d %s", psSt, string(psBody))
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box1.SandboxID, State: "running", Ready: true, BootID: "boot-" + box1.SandboxID},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      s1.SnapshotID,
				ManifestSHA256:  strings.Repeat("c", 64),
				PlainTreeSHA256: strings.Repeat("d", 64),
				LogicalBytes:    1,
				StoredBytes:     1,
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("e", 64), SizeBytes: 1}},
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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

	// 5. Cancel/fail s2 -> reservation is released so s3 on box2 is immediately admitted!
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s2.Operation.ID,
			State:       "failed",
			Error:       "cancelled",
			Runtime:     protocol.RuntimeState{ID: box1.SandboxID, State: "running", Ready: true, BootID: "boot-" + box1.SandboxID},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, prefix+d, 3<<20); psSt != 200 {
		t.Fatalf("presign meter chunk failed: %d %s", psSt, string(psBody))
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-m1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp.SnapshotID,
				ManifestSHA256:  strings.Repeat("b", 64),
				PlainTreeSHA256: strings.Repeat("c", 64),
				LogicalBytes:    3 << 20,
				StoredBytes:     3 << 20, // 3 MiB
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: prefix + d, CipherSHA256: d, PlainSHA256: strings.Repeat("d", 64), SizeBytes: 3 << 20}},
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, ck, 512); psSt != 200 {
		t.Fatalf("presign bob chunk failed: %d %s", psSt, string(psBody))
	}
	status, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    1024,
				StoredBytes:     512,
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: ck, CipherSHA256: strings.Repeat("7", 64), PlainSHA256: strings.Repeat("8", 64), SizeBytes: 512}},
			},
		}},
	})
	decode[map[string]bool](t, status, raw, 200)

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
	// node reconnects & replays -> ready AND FULL snapshot.Restore reads exact original content!
	resp1, _, open1, exp1 := startPaginatedFull(t, "full-case-1", "survives-short-offline", "full-chunk-data-1")
	advanceNow(15 * time.Minute)
	if err := mgr.runGCOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-fr1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp1.SnapshotID,
				ManifestSHA256:  exp1.ManifestSHA256,
				PlainTreeSHA256: exp1.PlainTreeSHA256,
				LogicalBytes:    exp1.LogicalBytes,
				StoredBytes:     exp1.StoredBytes,
				ChunkCount:      0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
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
	if psSt, _ := presignChunkViaNode(t, f, nodeClient, p1.Operation.ID, prefix+d1, 100); psSt != 200 {
		t.Fatalf("presign P1 failed: %d", psSt)
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: p1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-st1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      p1.SnapshotID,
				ManifestSHA256:  strings.Repeat("1", 64),
				PlainTreeSHA256: strings.Repeat("2", 64),
				LogicalBytes:    100,
				StoredBytes:     100,
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("3", 64), SizeBytes: 100}},
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, liveResp.Operation.ID); stO != 200 {
		t.Fatalf("open live-shared failed: %d %s", stO, string(rawO))
	}
	if psSt, psBody := presignChunkViaNode(t, f, nodeClient, liveResp.Operation.ID, sharedKey, int64(len(sharedPayload))); psSt != 200 {
		t.Fatalf("presign shared chunk failed: %d %s", psSt, string(psBody))
	}
	sharedPath := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(sharedKey))
	_ = os.MkdirAll(filepath.Dir(sharedPath), 0700)
	_ = os.WriteFile(sharedPath, sharedPayload, 0600)
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: liveResp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-if1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      liveResp.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    int64(len(sharedPayload)),
				StoredBytes:     int64(len(sharedPayload)),
				ChunkCount:      1,
				Chunks:          []protocol.SnapshotChunkRef{{ChunkKey: sharedKey, CipherSHA256: sharedDigest, PlainSHA256: strings.Repeat("c", 64), SizeBytes: int64(len(sharedPayload))}},
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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

	// Attempt 1: open -> presign 600 KiB -> register 1 page -> interrupt!
	if st, body, _ := sessionCallViaNode(t, f, nodeClient, s1.Operation.ID, map[string]any{"action": "open"}); st != 200 {
		t.Fatalf("attempt 1 open failed: %d %s", st, string(body))
	}
	dA := strings.Repeat("1", 64)
	if st, body := presignChunkViaNode(t, f, nodeClient, s1.Operation.ID, prefix+dA, 600<<10); st != 200 {
		t.Fatalf("attempt 1 presign 600 KiB failed: %d %s", st, string(body))
	}
	if st, body, _ := sessionCallViaNode(t, f, nodeClient, s1.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"manifest_sha256": strings.Repeat("a", 64),
		"page":            0,
		"total_chunks":    1,
		"chunks":          []protocol.SnapshotChunkRef{{ChunkKey: prefix + dA, CipherSHA256: dA, PlainSHA256: strings.Repeat("9", 64), SizeBytes: 600 << 10}},
	}); st != 200 {
		t.Fatalf("attempt 1 register_chunks failed: %d %s", st, string(body))
	}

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

	// Attempt 3: SAME op retries after workspace became empty -> open + register_chunks(total=0) + report 0 bytes!
	if st, body, _ := sessionCallViaNode(t, f, nodeClient, s1.Operation.ID, map[string]any{"action": "open"}); st != 200 {
		t.Fatalf("attempt 3 open failed: %d %s", st, string(body))
	}
	emptyManifestSHA := strings.Repeat("e", 64)
	if st, body, _ := sessionCallViaNode(t, f, nodeClient, s1.Operation.ID, map[string]any{
		"action":          "register_chunks",
		"manifest_sha256": emptyManifestSHA,
		"page":            0,
		"total_chunks":    0,
		"chunks":          []protocol.SnapshotChunkRef{},
	}); st != 200 {
		t.Fatalf("attempt 3 empty register_chunks failed: %d %s", st, string(body))
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box1.SandboxID, State: "running", Ready: true, BootID: "boot-" + box1.SandboxID},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      s1.SnapshotID,
				ManifestSHA256:  emptyManifestSHA,
				PlainTreeSHA256: strings.Repeat("f", 64),
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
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
		"manifest_sha256": expB.ManifestSHA256,
		"page":            0,
		"total_chunks":    len(expB.Chunks),
		"chunks":          expB.Chunks,
	}); regSt != 200 {
		t.Fatalf("attempt B register_chunks failed: %d %s", regSt, string(regRaw))
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: resp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-ai1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      resp.SnapshotID,
				ManifestSHA256:  expB.ManifestSHA256,
				PlainTreeSHA256: expB.PlainTreeSHA256,
				LogicalBytes:    expB.LogicalBytes,
				StoredBytes:     expB.StoredBytes,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: revResp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: opBox.SandboxID, State: "running", Ready: true, BootID: "boot-ai1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      revResp.SnapshotID,
				ManifestSHA256:  strings.Repeat("f", 64),
				PlainTreeSHA256: strings.Repeat("e", 64),
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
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
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, s1.Operation.ID); stO != 200 {
		t.Fatalf("open s1 failed: %d %s", stO, string(rawO))
	}
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: s1.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: srcOp.SandboxID, State: "running", Ready: true, BootID: "boot-qs1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      s1.SnapshotID,
				ManifestSHA256:  strings.Repeat("a", 64),
				PlainTreeSHA256: strings.Repeat("b", 64),
				LogicalBytes:    0,
				StoredBytes:     0,
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)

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
	stOpen, _, rawOpen, stallSessURL := openAttemptViaNode(t, f, nodeClient, stallExp.Operation.ID)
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
	psBody, _ := json.Marshal(map[string]any{"action": "presign", "presign": []map[string]any{{"chunk_key": prefix + strings.Repeat("1", 64), "size_bytes": 100}}})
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
	if stO, _, rawO, _ := openAttemptViaNode(t, f, nodeClient, renewExp.Operation.ID); stO != 200 {
		t.Fatalf("open renewExp failed: %d %s", stO, string(rawO))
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
	st, raw = f.request(nodeClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: renewExp.Operation.ID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: box.SandboxID, State: "running", Ready: true, BootID: "boot-p1"},
			Snapshot: &protocol.SnapshotOperationResult{
				SnapshotID:      renewExp.SnapshotID,
				ManifestSHA256:  strings.Repeat("c", 64),
				PlainTreeSHA256: strings.Repeat("d", 64),
				LogicalBytes:    128,
				StoredBytes:     128,
				ChunkCount:      2,
				Chunks: []protocol.SnapshotChunkRef{
					{ChunkKey: prefix + d1, CipherSHA256: d1, PlainSHA256: strings.Repeat("1", 64), SizeBytes: 64},
					{ChunkKey: prefix + d2, CipherSHA256: d2, PlainSHA256: strings.Repeat("2", 64), SizeBytes: 64},
				},
			},
		}},
	})
	decode[map[string]bool](t, st, raw, 200)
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
	if rStallOpAfter.State != "cancelled" {
		t.Fatalf("expected expired restore rejected by Transfer to be cancelled, got %+v", rStallOpAfter)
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
