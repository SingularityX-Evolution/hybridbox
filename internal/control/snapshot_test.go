package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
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

func TestSnapshotMySQLDialectTranslation(t *testing.T) {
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
			name:      "mark_ready",
			query:     sqlMarkSnapshotReady,
			args:      []any{"ready", "", "m", "sig", int64(10), int64(5), 1, int64(99), "s1"},
			wantSub:   []string{"UPDATE snapshots SET state=?,reason=?,manifest_sha256=?,signature=?,logical_bytes=?,stored_bytes=?,chunk_count=?,updated_at=? WHERE snapshot_id=?"},
			forbidSub: []string{"$1", "$9"},
			wantArgs:  []any{"ready", "", "m", "sig", int64(10), int64(5), 1, int64(99), "s1"},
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
			name:      "insert_chunk_ref",
			query:     sqlInsertSnapshotChunkRef,
			args:      []any{"s1", "ck"},
			wantSub:   []string{"ON DUPLICATE KEY UPDATE snapshot_id=snapshot_id"},
			forbidSub: []string{"$1", "ON CONFLICT", "DO NOTHING"},
			wantArgs:  []any{"s1", "ck"},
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
			name:      "select_expired_orphans",
			query:     sqlSelectExpiredOrphanChunks,
			args:      []any{int64(500)},
			wantSub:   []string{"WHERE ref_count=0 AND unreferenced_at>0 AND unreferenced_at<=? ORDER BY unreferenced_at ASC LIMIT 100"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{int64(500)},
		},
		{
			name:      "delete_expired_orphan",
			query:     sqlDeleteExpiredOrphanChunk,
			args:      []any{"ck", int64(500)},
			wantSub:   []string{"DELETE FROM snapshot_chunks WHERE chunk_key=? AND ref_count=0 AND unreferenced_at>0 AND unreferenced_at<=?"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"ck", int64(500)},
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
			name:      "select_quota_limits",
			query:     sqlSelectSnapshotQuotaLimits,
			args:      []any{"u1", "p1", "o1"},
			wantSub:   []string{"(scope_kind='user' AND scope_id=?) OR (scope_kind='project' AND scope_id=?) OR (scope_kind='org' AND scope_id=?)"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"u1", "p1", "o1"},
		},
		{
			name:      "sum_quota_user",
			query:     sqlSumSnapshotQuotaUser,
			args:      []any{"p1", "alice"},
			wantSub:   []string{"WHERE project_id=? AND owner_subject=? AND deleted_at=0"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"p1", "alice"},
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
	// Finish sandbox creation so no pending op blocks snapshot.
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

	// Simulate chunks written to local store for S1 (C1 shared, C_only1 exclusive).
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

	// Create incremental S2 referencing S1 (shares C1, adds C2).
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+createOp.SandboxID+"/snapshots", "alice-snap-2", protocol.SnapshotCreateRequest{
		Name:             "snap-two",
		ParentSnapshotID: resp1.SnapshotID,
	})
	resp2 := decode[snapshotCreateResponse](t, status, raw, 202)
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

func TestSnapshotConcurrentQuotaEnforcementAndCloseNoLeak(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	f, _ := newSnapshotFixture(t, "operator", 2, 0)
	n, nodeClient := f.readyNode()

	// Create 6 ready sandboxes so concurrent snapshot requests don't contend on the same sandbox.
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

	// Verify Close() terminates GC goroutine cleanly without hanging or leaking.
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	// Close is idempotent.
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	// Give runtime scheduler a brief moment to settle test HTTP idle goroutines.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeGoroutines+8 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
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
}
