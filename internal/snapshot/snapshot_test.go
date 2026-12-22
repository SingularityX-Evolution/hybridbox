package snapshot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func deterministicBytes(seed byte, size int) []byte {
	out := make([]byte, size)
	var block [32]byte
	block[0] = seed
	for off := 0; off < size; off += 32 {
		block = sha256.Sum256(block[:])
		copy(out[off:], block[:])
	}
	return out
}

func writeWorkspaceTree(t *testing.T, root string, files map[string][]byte, symlinks map[string]string) {
	t.Helper()
	for rel, data := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	for rel, target := range symlinks {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, full); err != nil {
			t.Fatal(err)
		}
	}
}

func hashTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := ExportTree(context.Background(), root, DefaultTreeLimits(), func(e protocol.SnapshotEntry, r io.Reader) error {
		switch e.Type {
		case "file":
			b, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			out[e.Path] = "file:" + sha256Hex(b)
		case "dir":
			out[e.Path] = "dir"
		case "symlink":
			out[e.Path] = "symlink:" + e.LinkTarget
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFastCDCIncrementalDedupAndCrossArchRestore(t *testing.T) {
	kekBytes := deterministicBytes(0x11, 32)
	ring, err := ParseKEKRing([]byte(hex.EncodeToString(kekBytes)))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Build a 10 MiB workspace with multiple files and a relative symlink.
	srcDir := t.TempDir()
	files := map[string][]byte{
		"bin/app.dat":    deterministicBytes(1, 3<<20),
		"lib/core.bin":   deterministicBytes(2, 4<<20),
		"data/table.bin": deterministicBytes(3, 3<<20),
		"README.md":      []byte("hybridbox snapshot test\n"),
	}
	symlinks := map[string]string{
		"bin/latest": "../README.md",
	}
	writeWorkspaceTree(t, srcDir, files, symlinks)

	objects := map[string][]byte{}
	var uploadedS1Bytes, uploadedS2Bytes int64
	projectScope := ring.ProjectScopeHMAC("proj-alpha")

	dek1, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped1, err := ring.WrapDEKBundle("proj-alpha", "snap-one", DEKBundle{Primary: dek1})
	if err != nil {
		t.Fatal(err)
	}
	snap1 := protocol.Snapshot{
		SnapshotID:      "snap-one",
		OrgID:           "org-one",
		Project:         "proj-alpha",
		Owner:           "alice",
		SourceSandboxID: "sbx-arm",
		Name:            "base",
		Format:          protocol.SnapshotFormatFileTreeCDC,
		State:           protocol.SnapshotStateCreating,
		Arch:            "arm64",
		WrappedDEK:      wrapped1,
	}
	var manifest1Raw []byte
	res1, err := Export(context.Background(), ExportParams{
		Snapshot:         snap1,
		DEK:              dek1,
		ProjectScopeHMAC: projectScope,
		ChunkPrefix:      "m2",
		UploadChunk: func(_ context.Context, key string, blob []byte) error {
			objects[key] = append([]byte(nil), blob...)
			uploadedS1Bytes += int64(len(blob))
			return nil
		},
		UploadManifest: func(_ context.Context, raw []byte) error {
			manifest1Raw = append([]byte(nil), raw...)
			return nil
		},
	}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		return ExportTree(ctx, srcDir, DefaultTreeLimits(), emit)
	})
	if err != nil {
		t.Fatal(err)
	}
	if res1.ChunkCount < 5 || uploadedS1Bytes == 0 {
		t.Fatalf("unexpected chunking result: count=%d uploaded=%d", res1.ChunkCount, uploadedS1Bytes)
	}
	env1, err := ParseVerifiedManifest(manifest1Raw, res1.ManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}

	// Modify ~5% of the workspace (512 KiB inside 10 MiB total).
	modified := append([]byte(nil), files["data/table.bin"]...)
	copy(modified[0:512<<10], deterministicBytes(0x99, 512<<10))
	if err := os.WriteFile(filepath.Join(srcDir, "data", "table.bin"), modified, 0644); err != nil {
		t.Fatal(err)
	}

	dek2, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	bundle2 := DEKBundle{
		Primary:   dek2,
		Ancestors: map[string][]byte{"snap-one": dek1},
	}
	wrapped2, err := ring.WrapDEKBundle("proj-alpha", "snap-two", bundle2)
	if err != nil {
		t.Fatal(err)
	}
	snap2 := protocol.Snapshot{
		SnapshotID:       "snap-two",
		OrgID:            "org-one",
		Project:          "proj-alpha",
		Owner:            "alice",
		SourceSandboxID:  "sbx-arm",
		ParentSnapshotID: "snap-one",
		Name:             "inc",
		Format:           protocol.SnapshotFormatFileTreeCDC,
		State:            protocol.SnapshotStateCreating,
		Arch:             "arm64",
		WrappedDEK:       wrapped2,
	}
	var manifest2Raw []byte
	res2, err := Export(context.Background(), ExportParams{
		Snapshot:         snap2,
		DEK:              dek2,
		ProjectScopeHMAC: projectScope,
		ChunkPrefix:      "m2",
		ParentManifest:   &env1,
		UploadChunk: func(_ context.Context, key string, blob []byte) error {
			objects[key] = append([]byte(nil), blob...)
			uploadedS2Bytes += int64(len(blob))
			return nil
		},
		UploadManifest: func(_ context.Context, raw []byte) error {
			manifest2Raw = append([]byte(nil), raw...)
			return nil
		},
	}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		return ExportTree(ctx, srcDir, DefaultTreeLimits(), emit)
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify incremental upload is strictly < 15% of full snapshot stored bytes (pure int64 check).
	if uploadedS2Bytes*100 >= uploadedS1Bytes*15 {
		t.Fatalf("incremental upload ratio too high: s2=%d s1=%d", uploadedS2Bytes, uploadedS1Bytes)
	}

	// Finalize and sign S2, then restore arm64 manifest onto an amd64 destination workspace.
	snap2.State = protocol.SnapshotStateReady
	snap2.ManifestSHA256 = res2.ManifestSHA256
	snap2.LogicalBytes = res2.LogicalBytes
	snap2.StoredBytes = res2.StoredBytes
	snap2.ChunkCount = res2.ChunkCount
	snap2.Signature, err = SignSnapshot(priv, snap2)
	if err != nil {
		t.Fatal(err)
	}

	unwrapped2, err := ring.UnwrapDEKBundle("proj-alpha", "snap-two", snap2.WrappedDEK)
	if err != nil {
		t.Fatal(err)
	}

	dstDir := t.TempDir()
	err = Restore(context.Background(), RestoreParams{
		Snapshot:         snap2,
		ControlPublicKey: pub,
		DEKs:             unwrapped2,
		DownloadManifest: func(context.Context) ([]byte, error) { return manifest2Raw, nil },
		DownloadChunk: func(_ context.Context, key string) ([]byte, error) {
			return objects[key], nil
		},
	}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		return ImportTree(ctx, dstDir, entries, open, ImportOptions{})
	})
	if err != nil {
		t.Fatal(err)
	}

	wantHashes := hashTree(t, srcDir)
	gotHashes := hashTree(t, dstDir)
	if len(wantHashes) != len(gotHashes) {
		t.Fatalf("restored entry count mismatch: got %d want %d", len(gotHashes), len(wantHashes))
	}
	for k, wv := range wantHashes {
		if gotHashes[k] != wv {
			t.Fatalf("restored entry %q mismatch: got %q want %q", k, gotHashes[k], wv)
		}
	}
}

func TestSingleBitTamperFailsClosed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParseKEKRing([]byte(hex.EncodeToString(deterministicBytes(0x22, 32))))
	if err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	writeWorkspaceTree(t, srcDir, map[string][]byte{
		"secret.txt": deterministicBytes(0x33, 4096),
	}, nil)
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := ring.WrapDEKBundle("proj-t", "snap-t", DEKBundle{Primary: dek})
	if err != nil {
		t.Fatal(err)
	}
	snap := protocol.Snapshot{
		SnapshotID:      "snap-t",
		Project:         "proj-t",
		Owner:           "alice",
		SourceSandboxID: "sbx-t",
		Format:          protocol.SnapshotFormatFileTreeCDC,
		State:           protocol.SnapshotStateCreating,
		Arch:            "amd64",
		WrappedDEK:      wrapped,
	}
	objects := map[string][]byte{}
	var manifestRaw []byte
	res, err := Export(context.Background(), ExportParams{
		Snapshot:         snap,
		DEK:              dek,
		ProjectScopeHMAC: ring.ProjectScopeHMAC("proj-t"),
		UploadChunk: func(_ context.Context, key string, blob []byte) error {
			objects[key] = append([]byte(nil), blob...)
			return nil
		},
		UploadManifest: func(_ context.Context, raw []byte) error {
			manifestRaw = append([]byte(nil), raw...)
			return nil
		},
	}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		return ExportTree(ctx, srcDir, DefaultTreeLimits(), emit)
	})
	if err != nil {
		t.Fatal(err)
	}
	snap.State = protocol.SnapshotStateReady
	snap.ManifestSHA256 = res.ManifestSHA256
	snap.LogicalBytes = res.LogicalBytes
	snap.StoredBytes = res.StoredBytes
	snap.ChunkCount = res.ChunkCount
	snap.Signature, err = SignSnapshot(priv, snap)
	if err != nil {
		t.Fatal(err)
	}

	attempt := func(s protocol.Snapshot, mRaw []byte, obj map[string][]byte) error {
		return Restore(context.Background(), RestoreParams{
			Snapshot:         s,
			ControlPublicKey: pub,
			DEKs:             DEKBundle{Primary: dek},
			DownloadManifest: func(context.Context) ([]byte, error) { return mRaw, nil },
			DownloadChunk:    func(_ context.Context, k string) ([]byte, error) { return obj[k], nil },
		}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
			return ImportTree(ctx, t.TempDir(), entries, open, ImportOptions{})
		})
	}

	// 1. Flip 1 bit in Ed25519 signature.
	badSig := snap
	badSig.Signature = "A" + snap.Signature[1:]
	if badSig.Signature == snap.Signature {
		badSig.Signature = "B" + snap.Signature[1:]
	}
	if err := attempt(badSig, manifestRaw, objects); err == nil {
		t.Fatal("tampered signature accepted")
	}

	// 2. Flip 1 bit in manifest bytes.
	badManifest := append([]byte(nil), manifestRaw...)
	badManifest[len(badManifest)/2] ^= 0x01
	if err := attempt(snap, badManifest, objects); err == nil {
		t.Fatal("tampered manifest accepted")
	}

	// 3. Flip 1 bit in ciphertext chunk.
	badObjects := map[string][]byte{}
	for k, v := range objects {
		cp := append([]byte(nil), v...)
		cp[len(cp)-1] ^= 0x01
		badObjects[k] = cp
	}
	if err := attempt(snap, manifestRaw, badObjects); err == nil {
		t.Fatal("tampered ciphertext chunk accepted")
	}

	// 4. Chunk AAD mismatch (same ciphertext decrypted under wrong chunkIndex).
	for _, v := range objects {
		if _, err := DecryptChunk(dek, "snap-t", res.Chunks[0].PlainSHA256, 99, res.Chunks[0].CipherSHA256, v, DefaultMaxChunkSize); err == nil {
			t.Fatal("chunk index swap accepted")
		}
	}
}

func TestCrossProjectDedupIsolation(t *testing.T) {
	ring, err := ParseKEKRing([]byte(hex.EncodeToString(deterministicBytes(0x44, 32))))
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	writeWorkspaceTree(t, src, map[string][]byte{"same.txt": deterministicBytes(0x55, 8192)}, nil)

	exportProj := func(project, snapID string) protocol.SnapshotOperationResult {
		dek, err := GenerateDEK()
		if err != nil {
			t.Fatal(err)
		}
		res, err := Export(context.Background(), ExportParams{
			Snapshot: protocol.Snapshot{
				SnapshotID:      snapID,
				Project:         project,
				Owner:           "alice",
				SourceSandboxID: "sbx-1",
				Format:          protocol.SnapshotFormatFileTreeCDC,
				State:           protocol.SnapshotStateCreating,
				Arch:            "amd64",
			},
			DEK:              dek,
			ProjectScopeHMAC: ring.ProjectScopeHMAC(project),
			UploadChunk:      func(context.Context, string, []byte) error { return nil },
			UploadManifest:   func(context.Context, []byte) error { return nil },
		}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
			return ExportTree(ctx, src, DefaultTreeLimits(), emit)
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	rA := exportProj("proj-a", "snap-a")
	rB := exportProj("proj-b", "snap-b")
	if rA.Chunks[0].PlainSHA256 != rB.Chunks[0].PlainSHA256 {
		t.Fatal("expected identical plaintext digest")
	}
	if rA.Chunks[0].CipherSHA256 == rB.Chunks[0].CipherSHA256 {
		t.Fatal("cross-project ciphertext digest collided")
	}
	if rA.Chunks[0].ChunkKey == rB.Chunks[0].ChunkKey {
		t.Fatal("cross-project object key collided")
	}
}

func TestKEKPrivateFileValidationAndRotation(t *testing.T) {
	dir := t.TempDir()
	k1 := hex.EncodeToString(deterministicBytes(0x01, 32))
	k2 := hex.EncodeToString(deterministicBytes(0x02, 32))

	// World-readable KEK file must fail closed without echoing secret bytes.
	badPerm := filepath.Join(dir, "world.kek")
	if err := os.WriteFile(badPerm, []byte(k1), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKEKRing(badPerm); err == nil || strings.Contains(err.Error(), k1) {
		t.Fatalf("expected private permission error without secret echo, got: %v", err)
	}

	// Symlink KEK file must fail closed.
	realFile := filepath.Join(dir, "real.kek")
	if err := os.WriteFile(realFile, []byte(k1), 0600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(dir, "link.kek")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKEKRing(linkFile); err == nil {
		t.Fatal("symlink KEK accepted")
	}

	// Malformed KEK must fail closed without echoing contents.
	badContent := filepath.Join(dir, "bad.kek")
	if err := os.WriteFile(badContent, []byte("secret-garbage-not-a-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKEKRing(badContent); err == nil || strings.Contains(err.Error(), "secret-garbage") {
		t.Fatalf("expected format error without echo, got: %v", err)
	}

	// Rotation test: wrap with k1, then load keyring with active=k2 and both k1+k2.
	v1Raw, _ := json.Marshal(map[string]any{
		"active_key_id": "k1",
		"keys":          map[string]string{"k1": k1},
	})
	v1Path := filepath.Join(dir, "kek-v1.json")
	if err := os.WriteFile(v1Path, v1Raw, 0600); err != nil {
		t.Fatal(err)
	}
	ring1, err := LoadKEKRing(v1Path)
	if err != nil {
		t.Fatal(err)
	}
	dek, _ := GenerateDEK()
	wrappedV1, err := ring1.WrapDEKBundle("proj", "snap-1", DEKBundle{Primary: dek})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(wrappedV1, "v1.k1.") {
		t.Fatalf("unexpected wrapped prefix: %s", wrappedV1)
	}

	v2Raw, _ := json.Marshal(map[string]any{
		"active_key_id": "k2",
		"keys":          map[string]string{"k1": k1, "k2": k2},
	})
	v2Path := filepath.Join(dir, "kek-v2.json")
	if err := os.WriteFile(v2Path, v2Raw, 0600); err != nil {
		t.Fatal(err)
	}
	ring2, err := LoadKEKRing(v2Path)
	if err != nil {
		t.Fatal(err)
	}
	if ring1.ProjectScopeHMAC("proj") != ring2.ProjectScopeHMAC("proj") {
		t.Fatal("project scope HMAC drifted across KEK rotation")
	}
	unwrapped, err := ring2.UnwrapDEKBundle("proj", "snap-1", wrappedV1)
	if err != nil || !bytes.Equal(unwrapped.Primary, dek) {
		t.Fatalf("failed to unwrap old KEK after rotation: %v", err)
	}
	wrappedV2, err := ring2.WrapDEKBundle("proj", "snap-2", DEKBundle{Primary: dek})
	if err != nil || !strings.HasPrefix(wrappedV2, "v1.k2.") {
		t.Fatalf("new wrap did not use active key k2: %s %v", wrappedV2, err)
	}
}

func TestTreeSafetyRejections(t *testing.T) {
	// 1. Escaping symlink rejected on export.
	escapeDir := t.TempDir()
	if err := os.Symlink("../../run/sbx-secrets/token", filepath.Join(escapeDir, "leak")); err != nil {
		t.Fatal(err)
	}
	if err := ExportTree(context.Background(), escapeDir, DefaultTreeLimits(), func(protocol.SnapshotEntry, io.Reader) error { return nil }); err == nil {
		t.Fatal("escaping symlink accepted on export")
	}

	// 2. SUID bit rejected on export (Unix).
	if runtime.GOOS != "windows" {
		suidDir := t.TempDir()
		p := filepath.Join(suidDir, "suidbin")
		if err := os.WriteFile(p, []byte("x"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0755|os.ModeSetuid); err != nil {
			t.Fatal(err)
		}
		if err := ExportTree(context.Background(), suidDir, DefaultTreeLimits(), func(protocol.SnapshotEntry, io.Reader) error { return nil }); err == nil {
			t.Fatal("setuid file accepted on export")
		}

		// 3. FIFO rejected on export.
		fifoDir := t.TempDir()
		if err := syscall.Mkfifo(filepath.Join(fifoDir, "pipe"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ExportTree(context.Background(), fifoDir, DefaultTreeLimits(), func(protocol.SnapshotEntry, io.Reader) error { return nil }); err == nil {
			t.Fatal("FIFO accepted on export")
		}
	}

	// 4. Import rejects path traversal, escaping symlinks, suid, and bomb limits.
	badCases := [][]protocol.SnapshotEntry{
		{{Path: "../escape", Type: "file", Mode: 0644, Size: 1}},
		{{Path: "/etc/passwd", Type: "file", Mode: 0644, Size: 1}},
		{{Path: "sub/link", Type: "symlink", Mode: 0777, LinkTarget: "../../data/secret"}},
		{{Path: "suid", Type: "file", Mode: 04755, Size: 0}},
		{{Path: "dev", Type: "device", Mode: 0600}},
	}
	for _, entries := range badCases {
		err := ImportTree(context.Background(), t.TempDir(), entries, func(protocol.SnapshotEntry) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("x")), nil
		}, ImportOptions{})
		if err == nil {
			t.Fatalf("unsafe entries accepted on import: %+v", entries)
		}
	}

	// 5. Anti-bomb entry count limit.
	many := make([]protocol.SnapshotEntry, 5)
	for i := range many {
		many[i] = protocol.SnapshotEntry{Path: "f" + string(rune('a'+i)), Type: "file", Mode: 0644, Size: 0}
	}
	if err := ImportTree(context.Background(), t.TempDir(), many, nil, ImportOptions{Limits: TreeLimits{MaxEntries: 3}}); err == nil {
		t.Fatal("entry bomb accepted")
	}
}

func TestLocalStorePresignAndSecurity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "localstore")
	ls, err := NewLocalStore(dir, "p1", deterministicBytes(0x66, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer ls.Close()

	now := time.Now().UTC()
	payload := []byte("encrypted-chunk-bytes")
	digest := sha256Hex(payload)
	key, err := JoinObjectKey(ls.Prefix(), "chunks", sha256Hex([]byte("proj")), digest)
	if err != nil {
		t.Fatal(err)
	}

	putURL, err := ls.PresignPut("https://127.0.0.1:8443", key, now, 5*time.Minute, int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	getURL, err := ls.PresignGet("https://127.0.0.1:8443", key, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Valid PUT.
	req := httptest.NewRequest(http.MethodPut, putURL.URL, bytes.NewReader(payload))
	w := httptest.NewRecorder()
	ls.ServeObject(w, req, key, now)
	if w.Code != http.StatusNoContent {
		t.Fatalf("PUT status %d: %s", w.Code, w.Body.String())
	}

	// Valid GET.
	req = httptest.NewRequest(http.MethodGet, getURL.URL, nil)
	w = httptest.NewRecorder()
	ls.ServeObject(w, req, key, now)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), payload) {
		t.Fatalf("GET status %d body=%q", w.Code, w.Body.String())
	}

	// Expired PUT rejected.
	req = httptest.NewRequest(http.MethodPut, putURL.URL, bytes.NewReader(payload))
	w = httptest.NewRecorder()
	ls.ServeObject(w, req, key, now.Add(10*time.Minute))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expired PUT status %d", w.Code)
	}

	// Oversized PUT rejected.
	req = httptest.NewRequest(http.MethodPut, putURL.URL, bytes.NewReader(append(payload, 'X')))
	w = httptest.NewRecorder()
	ls.ServeObject(w, req, key, now)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT status %d", w.Code)
	}

	// Digest mismatch chunk PUT rejected.
	wrongPayload := append([]byte(nil), payload...)
	wrongPayload[0] ^= 0xff
	req = httptest.NewRequest(http.MethodPut, putURL.URL, bytes.NewReader(wrongPayload))
	w = httptest.NewRecorder()
	ls.ServeObject(w, req, key, now)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatched digest PUT status %d", w.Code)
	}

	// Delete removes object.
	if err := ls.DeleteObject(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, getURL.URL, nil)
	w = httptest.NewRecorder()
	ls.ServeObject(w, req, key, now)
	if w.Code != http.StatusNotFound {
		t.Fatalf("deleted object still found: %d", w.Code)
	}
}

func TestS3StoreSigV4PresignAndDelete(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			if r.URL.Query().Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || r.URL.Query().Get("X-Amz-Signature") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			b, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || r.URL.Query().Get("X-Amz-Signature") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			b, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		case http.MethodDelete:
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") || !strings.Contains(auth, "Signature=") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		EndpointURL:     srv.URL,
		Bucket:          "snapshots-test",
		Prefix:          "v1",
		Region:          "us-west-2",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	key := "v1/chunks/" + sha256Hex([]byte("p")) + "/" + sha256Hex([]byte("c"))
	putU, err := store.PresignPut("", key, now, 20*time.Minute, 1024)
	if err != nil {
		t.Fatal(err)
	}
	// Verify TTL clamped to <= 15 minutes (900s).
	if !strings.Contains(putU.URL, "X-Amz-Expires=900") {
		t.Fatalf("TTL not clamped to 900s: %s", putU.URL)
	}
	req, _ := http.NewRequest(http.MethodPut, putU.URL, strings.NewReader("ciphertext"))
	resp, err := srv.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("S3 presigned PUT failed: %v", err)
	}
	_ = resp.Body.Close()

	getU, err := store.PresignGet("", key, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = srv.Client().Get(getU.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("S3 presigned GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ciphertext" {
		t.Fatalf("unexpected S3 GET body: %q", string(body))
	}

	if err := store.DeleteObject(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	resp, err = srv.Client().Get(getU.URL)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after S3 DELETE, got %v", resp)
	}
	_ = resp.Body.Close()
}

func TestFrameStreamStripsChunkDigestsForLargeFiles(t *testing.T) {
	// Construct a single file entry carrying 1,500 repeated chunk digests (> 96 KiB
	// JSON if kept on wire), verifying WriteFrameStream strips ChunkDigests so the
	// wire frame header stays strictly under MaxFrameHeaderBytes (64 KiB).
	payload := deterministicBytes(0x7a, 128<<10)
	digest := sha256Hex(payload)
	digests := make([]string, 1500)
	for i := range digests {
		digests[i] = digest
	}
	entries := []protocol.SnapshotEntry{
		{Path: "big", Type: "dir", Mode: 0755, ModTimeNS: 1700000000_000000000},
		{
			Path:         "big/repeated.bin",
			Type:         "file",
			Mode:         0640,
			Size:         int64(len(payload)),
			ModTimeNS:    1700000001_000000000,
			ChunkDigests: digests,
		},
	}

	var buf bytes.Buffer
	if err := WriteFrameStream(context.Background(), &buf, entries, func(e protocol.SnapshotEntry) (io.ReadCloser, error) {
		if e.Path != "big/repeated.bin" {
			t.Fatalf("unexpected open for %q", e.Path)
		}
		return io.NopCloser(bytes.NewReader(payload)), nil
	}); err != nil {
		t.Fatalf("WriteFrameStream failed for entry with 1500 chunk digests: %v", err)
	}

	// Verify the encoded header lengths in the stream are all well below 64 KiB.
	dst := t.TempDir()
	var decodedEntries []protocol.SnapshotEntry
	err := ReadFrameStream(context.Background(), bytes.NewReader(buf.Bytes()), DefaultTreeLimits(), func(e protocol.SnapshotEntry, r io.Reader) error {
		if len(e.ChunkDigests) != 0 {
			t.Fatalf("wire frame unexpectedly retained %d chunk digests", len(e.ChunkDigests))
		}
		decodedEntries = append(decodedEntries, e)
		if e.Type == "file" {
			got, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d bytes want %d", len(got), len(payload))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ReadFrameStream failed: %v", err)
	}
	if len(decodedEntries) != 2 {
		t.Fatalf("decoded %d entries want 2", len(decodedEntries))
	}

	// Also verify ImportTree with the decoded payload succeeds cleanly.
	if err := ImportTree(context.Background(), dst, entries, func(e protocol.SnapshotEntry) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}, ImportOptions{}); err != nil {
		t.Fatalf("ImportTree failed: %v", err)
	}
	gotOnDisk, err := os.ReadFile(filepath.Join(dst, "big", "repeated.bin"))
	if err != nil || !bytes.Equal(gotOnDisk, payload) {
		t.Fatalf("imported file mismatch: err=%v len=%d", err, len(gotOnDisk))
	}
}

func TestRestorePostWriteVerificationAndMetadataConsistency(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParseKEKRing([]byte(hex.EncodeToString(deterministicBytes(0x88, 32))))
	if err != nil {
		t.Fatal(err)
	}

	srcDir := t.TempDir()
	writeWorkspaceTree(t, srcDir, map[string][]byte{
		"dir/alpha.txt": []byte("alpha-data"),
		"dir/beta.txt":  []byte("beta-data"),
	}, map[string]string{
		"dir/link.txt": "alpha.txt",
	})
	tsFile := time.Unix(1710000123, 456000000).UTC()
	tsLink := time.Unix(1710000456, 789000000).UTC()
	if err := os.Chmod(filepath.Join(srcDir, "dir", "alpha.txt"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(srcDir, "dir", "alpha.txt"), tsFile, tsFile); err != nil {
		t.Fatal(err)
	}
	if err := setSymlinkModTime(srcDir, "dir/link.txt", tsLink); err != nil {
		t.Fatal(err)
	}

	dek, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := ring.WrapDEKBundle("proj-v", "snap-v", DEKBundle{Primary: dek})
	if err != nil {
		t.Fatal(err)
	}
	snap := protocol.Snapshot{
		SnapshotID:      "snap-v",
		Project:         "proj-v",
		Owner:           "alice",
		SourceSandboxID: "sbx-v",
		Format:          protocol.SnapshotFormatFileTreeCDC,
		State:           protocol.SnapshotStateCreating,
		Arch:            "arm64",
		WrappedDEK:      wrapped,
	}
	objects := map[string][]byte{}
	var manifestRaw []byte
	res, err := Export(context.Background(), ExportParams{
		Snapshot:         snap,
		DEK:              dek,
		ProjectScopeHMAC: ring.ProjectScopeHMAC("proj-v"),
		UploadChunk: func(_ context.Context, k string, b []byte) error {
			objects[k] = append([]byte(nil), b...)
			return nil
		},
		UploadManifest: func(_ context.Context, raw []byte) error {
			manifestRaw = append([]byte(nil), raw...)
			return nil
		},
	}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		return ExportTree(ctx, srcDir, DefaultTreeLimits(), emit)
	})
	if err != nil {
		t.Fatal(err)
	}
	snap.State = protocol.SnapshotStateReady
	snap.ManifestSHA256 = res.ManifestSHA256
	snap.LogicalBytes = res.LogicalBytes
	snap.StoredBytes = res.StoredBytes
	snap.ChunkCount = res.ChunkCount
	snap.Signature, err = SignSnapshot(priv, snap)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Faithful import + VerifyExport passes and matches canonical tree hash & symlink mtime.
	goodDst := t.TempDir()
	err = Restore(context.Background(), RestoreParams{
		Snapshot:         snap,
		ControlPublicKey: pub,
		DEKs:             DEKBundle{Primary: dek},
		DownloadManifest: func(context.Context) ([]byte, error) { return manifestRaw, nil },
		DownloadChunk:    func(_ context.Context, k string) ([]byte, error) { return objects[k], nil },
		VerifyExport: func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
			return ExportTree(ctx, goodDst, DefaultTreeLimits(), emit)
		},
	}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		return ImportTree(ctx, goodDst, entries, open, ImportOptions{})
	})
	if err != nil {
		t.Fatalf("faithful restore with VerifyExport failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		li, err := os.Lstat(filepath.Join(goodDst, "dir", "link.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if !li.ModTime().UTC().Equal(tsLink) {
			t.Fatalf("symlink mtime mismatch: got %v want %v", li.ModTime().UTC(), tsLink)
		}
	}

	// 2. Runtime that silently drops a file and returns nil MUST fail post-write verification!
	badDst := t.TempDir()
	err = Restore(context.Background(), RestoreParams{
		Snapshot:         snap,
		ControlPublicKey: pub,
		DEKs:             DEKBundle{Primary: dek},
		DownloadManifest: func(context.Context) ([]byte, error) { return manifestRaw, nil },
		DownloadChunk:    func(_ context.Context, k string) ([]byte, error) { return objects[k], nil },
		VerifyExport: func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
			return ExportTree(ctx, badDst, DefaultTreeLimits(), emit)
		},
	}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		filtered := make([]protocol.SnapshotEntry, 0, len(entries))
		for _, e := range entries {
			if e.Path == "dir/beta.txt" {
				continue // silently drop file while returning nil
			}
			filtered = append(filtered, e)
		}
		return ImportTree(ctx, badDst, filtered, open, ImportOptions{})
	})
	if err == nil {
		t.Fatal("restore succeeded despite runtime silently omitting dir/beta.txt")
	}
}

func TestUnixEpochModTimeZeroRoundTripAndVerify(t *testing.T) {
	// P1-5: Reproducible build artifacts with ModTimeNS == 0 (1970-01-01T00:00:00Z)
	// must preserve mtime=0 for files, dirs, and symlinks and pass VerifyExport!
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParseKEKRing([]byte(hex.EncodeToString(deterministicBytes(0x9a, 32))))
	if err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	writeWorkspaceTree(t, srcDir, map[string][]byte{
		"repro/artifact.bin": []byte("deterministic-build-output"),
	}, map[string]string{
		"repro/latest": "artifact.bin",
	})
	epoch := time.Unix(0, 0).UTC()
	if err := os.Chtimes(filepath.Join(srcDir, "repro", "artifact.bin"), epoch, epoch); err != nil {
		t.Fatal(err)
	}
	if err := setSymlinkModTime(srcDir, "repro/latest", epoch); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(srcDir, "repro"), epoch, epoch); err != nil {
		t.Fatal(err)
	}

	dek, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := ring.WrapDEKBundle("proj-epoch", "snap-epoch", DEKBundle{Primary: dek})
	if err != nil {
		t.Fatal(err)
	}
	snap := protocol.Snapshot{
		SnapshotID:      "snap-epoch",
		Project:         "proj-epoch",
		Owner:           "alice",
		SourceSandboxID: "sbx-epoch",
		Format:          protocol.SnapshotFormatFileTreeCDC,
		State:           protocol.SnapshotStateCreating,
		Arch:            "amd64",
		WrappedDEK:      wrapped,
	}
	objects := map[string][]byte{}
	var manifestRaw []byte
	res, err := Export(context.Background(), ExportParams{
		Snapshot:         snap,
		DEK:              dek,
		ProjectScopeHMAC: ring.ProjectScopeHMAC("proj-epoch"),
		UploadChunk: func(_ context.Context, k string, b []byte) error {
			objects[k] = append([]byte(nil), b...)
			return nil
		},
		UploadManifest: func(_ context.Context, raw []byte) error {
			manifestRaw = append([]byte(nil), raw...)
			return nil
		},
	}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		return ExportTree(ctx, srcDir, DefaultTreeLimits(), emit)
	})
	if err != nil {
		t.Fatal(err)
	}
	snap.State = protocol.SnapshotStateReady
	snap.ManifestSHA256 = res.ManifestSHA256
	snap.LogicalBytes = res.LogicalBytes
	snap.StoredBytes = res.StoredBytes
	snap.ChunkCount = res.ChunkCount
	snap.Signature, err = SignSnapshot(priv, snap)
	if err != nil {
		t.Fatal(err)
	}

	dstDir := t.TempDir()
	err = Restore(context.Background(), RestoreParams{
		Snapshot:         snap,
		ControlPublicKey: pub,
		DEKs:             DEKBundle{Primary: dek},
		DownloadManifest: func(context.Context) ([]byte, error) { return manifestRaw, nil },
		DownloadChunk:    func(_ context.Context, k string) ([]byte, error) { return objects[k], nil },
		VerifyExport: func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
			return ExportTree(ctx, dstDir, DefaultTreeLimits(), emit)
		},
	}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		return ImportTree(ctx, dstDir, entries, open, ImportOptions{})
	})
	if err != nil {
		t.Fatalf("epoch-zero restore with VerifyExport failed: %v", err)
	}
	for _, rel := range []string{"repro", "repro/artifact.bin", "repro/latest"} {
		st, err := os.Lstat(filepath.Join(dstDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if st.ModTime().UTC().UnixNano() != 0 {
			t.Fatalf("%s mtime=%d want 0", rel, st.ModTime().UTC().UnixNano())
		}
	}
}

func TestLocalStoreInFlightPutCoordinatedWithDelete(t *testing.T) {
	// P1-2: A DeleteObject racing an in-flight PUT paused right before Rename
	// must wait for the PUT to commit and then remove the object (zero orphans).
	dir := filepath.Join(t.TempDir(), "localstore")
	ls, err := NewLocalStore(dir, "p1", deterministicBytes(0x77, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer ls.Close()

	now := time.Now().UTC()
	payload := []byte("in-flight-chunk-bytes")
	digest := sha256Hex(payload)
	key, err := JoinObjectKey(ls.Prefix(), "chunks", sha256Hex([]byte("proj")), digest)
	if err != nil {
		t.Fatal(err)
	}
	putURL, err := ls.PresignPut("https://127.0.0.1:8443", key, now, 5*time.Minute, int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}

	enteredCommit := make(chan struct{})
	releaseCommit := make(chan struct{})
	ls.BeforeCommit = func(_ context.Context, k string) {
		if k == key {
			close(enteredCommit)
			<-releaseCommit
		}
	}

	putDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPut, putURL.URL, bytes.NewReader(payload))
		w := httptest.NewRecorder()
		ls.ServeObject(w, req, key, now)
		putDone <- w.Code
	}()
	<-enteredCommit

	delDone := make(chan error, 1)
	go func() {
		delDone <- ls.DeleteObject(context.Background(), key)
	}()

	// DeleteObject MUST wait while PUT holds the per-key in-flight guard.
	select {
	case err := <-delDone:
		t.Fatalf("DeleteObject returned before in-flight PUT finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// Release PUT -> PUT renames, then DeleteObject removes it cleanly!
	close(releaseCommit)
	if code := <-putDone; code != http.StatusNoContent {
		t.Fatalf("PUT status %d want 204", code)
	}
	if err := <-delDone; err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(key))); !os.IsNotExist(err) {
		t.Fatalf("orphan object survived coordinated DeleteObject: %v", err)
	}
}
