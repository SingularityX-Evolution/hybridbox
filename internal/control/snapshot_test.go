package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
			args:      []any{"k", "op1/", "op10"},
			wantSub:   []string{"SELECT id,data FROM objects WHERE kind=? AND id>=? AND id<? ORDER BY id ASC"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"k", "op1/", "op10"},
		},
		{
			name:      "delete_objects_by_prefix",
			query:     sqlDeleteObjectsByPrefix,
			args:      []any{"k", "op1/", "op10"},
			wantSub:   []string{"DELETE FROM objects WHERE kind=? AND id>=? AND id<?"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"k", "op1/", "op10"},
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
			name:      "list_object_ids_by_kind",
			query:     sqlListObjectIDsByKind,
			args:      []any{"k"},
			wantSub:   []string{"SELECT id FROM objects WHERE kind=? ORDER BY id ASC"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"k"},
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
	m1Key, _ := mgr.manifestObjectKey("poc", resp1.SnapshotID)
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
	if psStatus, psBody := presignChunkViaNode(t, f, nodeClient, resp2.Operation.ID, c2Key, 1<<20); psStatus != 200 {
		t.Fatalf("presign C2 failed: %d %s", psStatus, string(psBody))
	}
	m2Key, _ := mgr.manifestObjectKey("poc", resp2.SnapshotID)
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

	// Start incremental child C1 referencing P1.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "c1-idem-key-1", protocol.SnapshotCreateRequest{
		Name:             "c1",
		ParentSnapshotID: p1.SnapshotID,
	})
	c1 := decode[snapshotCreateResponse](t, status, raw, 202)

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

	// Case (c): Start another incremental child C2 and try to report already-deleted k2Key AFTER physical delete.
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "c2-idem-key-2", protocol.SnapshotCreateRequest{
		Name:             "c2",
		ParentSnapshotID: p1.SnapshotID,
	})
	c2 := decode[snapshotCreateResponse](t, status, raw, 202)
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
	for _, ck := range []string{orphan1, orphan2, sharedKey} {
		st, body := presignChunkViaNode(t, f, nodeClient, failResp.Operation.ID, ck, 1024)
		if st != 200 {
			t.Fatalf("presign %s failed: %d %s", ck, st, string(body))
		}
	}
	failManifestKey, _ := mgr.manifestObjectKey("poc", failResp.SnapshotID)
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

	// 1. 0-byte snapshot succeeds.
	st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box1.SandboxID+"/snapshots", "s0-idem-key", protocol.SnapshotCreateRequest{Name: "empty"})
	s0 := decode[snapshotCreateResponse](t, st, raw, 202)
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

	prefix, _ := mgr.chunkKeyPrefix("poc")
	writeObj := func(k string, b []byte) {
		p := filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(k))
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		_ = os.WriteFile(p, b, 0600)
	}
	startPaginatedFull := func(t *testing.T, idem, name, digestSeed string) (snapshotCreateResponse, string, string) {
		t.Helper()
		st, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", idem, protocol.SnapshotCreateRequest{Name: name})
		resp := decode[snapshotCreateResponse](t, st, raw, 202)
		stOpen, rawOpen, _ := sessionCallViaNode(t, f, nodeClient, resp.Operation.ID, map[string]any{"action": "open"})
		if stOpen != 200 {
			t.Fatalf("open failed: %d %s", stOpen, string(rawOpen))
		}
		d := strings.Repeat(digestSeed, 64)
		ck := prefix + d
		payload := []byte("full-chunk-data-" + digestSeed)
		writeObj(ck, payload)
		mk, _ := mgr.manifestObjectKey("poc", resp.SnapshotID)
		writeObj(mk, []byte(`{"manifest":1}`))
		if psSt, psBody := presignChunkViaNode(t, f, nodeClient, resp.Operation.ID, ck, int64(len(payload))); psSt != 200 {
			t.Fatalf("presign failed: %d %s", psSt, string(psBody))
		}
		mSHA := strings.Repeat(digestSeed, 64)
		regSt, regBody, _ := sessionCallViaNode(t, f, nodeClient, resp.Operation.ID, map[string]any{
			"action":          "register_chunks",
			"manifest_sha256": mSHA,
			"page":            0,
			"total_chunks":    1,
			"chunks": []protocol.SnapshotChunkRef{{
				ChunkKey:     ck,
				CipherSHA256: d,
				PlainSHA256:  strings.Repeat("b", 64),
				SizeBytes:    int64(len(payload)),
			}},
		})
		if regSt != 200 {
			t.Fatalf("register_chunks failed: %d %s", regSt, string(regBody))
		}
		return resp, ck, mSHA
	}

	// Case 1: Node offline for 15 minutes (past 10m URL TTL, STILL within 30m AbandonAtMS).
	// GC runs during offline window -> MUST NOT sweep active attempt's candidates;
	// node reconnects & replays -> ready AND chunk physically readable!
	resp1, ck1, m1 := startPaginatedFull(t, "full-case-1", "survives-short-offline", "1")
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
				ManifestSHA256:  m1,
				PlainTreeSHA256: strings.Repeat("c", 64),
				LogicalBytes:    17,
				StoredBytes:     17,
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
	// Verify physical chunk is actually present and readable!
	if data, err := os.ReadFile(filepath.Join(f.cfg.SnapshotStoreLocalDir, filepath.FromSlash(ck1))); err != nil || string(data) != "full-chunk-data-1" {
		t.Fatalf("ready snapshot chunk unreadable: %q err=%v", string(data), err)
	}

	// Case 2: Node offline past AbandonAtMS; GC claims chunk and pauses BEFORE physical delete;
	// late parentless replay arrives mid-claim -> MUST be rejected (NOT ready)!
	resp2, ck2, m2 := startPaginatedFull(t, "full-case-2", "late-mid-claim", "2")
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
				ManifestSHA256:  m2,
				PlainTreeSHA256: strings.Repeat("d", 64),
				LogicalBytes:    17,
				StoredBytes:     17,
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

	// Case 3: Node offline past AbandonAtMS; GC completes physical delete AND clears claim;
	// late parentless replay arrives AFTER claim cleared -> MUST be rejected (NEVER ready)!
	resp3, ck3, m3 := startPaginatedFull(t, "full-case-3", "late-after-delete", "3")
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
				ManifestSHA256:  m3,
				PlainTreeSHA256: strings.Repeat("e", 64),
				LogicalBytes:    17,
				StoredBytes:     17,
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
	payload := []byte("in-flight-cancelled-upload-bytes")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	ck := prefix + digest

	// Create snapshot op and presign ck to get real /v1/snapshot-objects/obj/ PUT URL.
	st, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+opBox.SandboxID+"/snapshots", "inflight-snap-1", protocol.SnapshotCreateRequest{Name: "cancelled-mid-put"})
	resp := decode[snapshotCreateResponse](t, st, raw, 202)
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
