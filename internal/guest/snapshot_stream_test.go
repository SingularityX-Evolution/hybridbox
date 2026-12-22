package guest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

func TestWorkspaceStreamRoundTripExceeds8MiB(t *testing.T) {
	src := t.TempDir()
	// Write a 9 MiB file to verify streaming bypasses the 8 MiB ServeHelper JSON cap.
	big := make([]byte, 9<<20)
	for i := range big {
		big[i] = byte(i*31 + 7)
	}
	if err := os.MkdirAll(filepath.Join(src, "pkg", "ro"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "large.bin"), big, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "ro", "note.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../ro/note.txt", filepath.Join(src, "pkg", "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "pkg", "ro"), 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "pkg", "ro"), 0755) })

	var stream bytes.Buffer
	if err := ExportWorkspaceDir(context.Background(), src, &stream); err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	// Pre-populate stale file that must be replaced atomically on import.
	if err := os.WriteFile(filepath.Join(dst, "stale.txt"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	// Truncated stream must fail closed and leave original workspace untouched.
	truncated := stream.Bytes()[:len(stream.Bytes())-16]
	if err := ImportWorkspaceDir(context.Background(), dst, bytes.NewReader(truncated), false); err == nil {
		t.Fatal("truncated stream accepted")
	}
	if _, err := os.Stat(filepath.Join(dst, "stale.txt")); err != nil {
		t.Fatalf("truncated import mutated existing workspace: %v", err)
	}

	// Valid stream replaces workspace cleanly.
	if err := ImportWorkspaceDir(context.Background(), dst, bytes.NewReader(stream.Bytes()), false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "pkg", "ro"), 0755) })

	if _, err := os.Stat(filepath.Join(dst, "stale.txt")); !os.IsNotExist(err) {
		t.Fatal("stale file not cleared on import")
	}
	gotBig, err := os.ReadFile(filepath.Join(dst, "pkg", "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(gotBig) != sha256.Sum256(big) {
		t.Fatal("large file checksum mismatch after stream round-trip")
	}
	target, err := os.Readlink(filepath.Join(dst, "pkg", "link.txt"))
	if err != nil || target != "../ro/note.txt" {
		t.Fatalf("symlink mismatch: target=%q err=%v", target, err)
	}
}

func TestGuestImportStreamLargeFileManyChunkDigests(t *testing.T) {
	payload := make([]byte, 256<<10)
	for i := range payload {
		payload[i] = byte(i*17 + 3)
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	digests := make([]string, 1500)
	for i := range digests {
		digests[i] = digest
	}
	entries := []protocol.SnapshotEntry{
		{
			Path:         "huge.dat",
			Type:         "file",
			Mode:         0644,
			Size:         int64(len(payload)),
			ModTimeNS:    1711111111_000000000,
			ChunkDigests: digests,
		},
	}

	var wire bytes.Buffer
	if err := snapshot.WriteFrameStream(context.Background(), &wire, entries, func(protocol.SnapshotEntry) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}); err != nil {
		t.Fatalf("WriteFrameStream failed: %v", err)
	}

	dst := t.TempDir()
	if err := ImportWorkspaceDir(context.Background(), dst, bytes.NewReader(wire.Bytes()), false); err != nil {
		t.Fatalf("ImportWorkspaceDir failed on >1024-chunk file: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "huge.dat"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("restored huge.dat mismatch: err=%v len=%d", err, len(got))
	}
}

func TestGuestStreamPreservesMetadataIncludingSymlinkModTime(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "app"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "app", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("run.sh", filepath.Join(src, "app", "latest")); err != nil {
		t.Fatal(err)
	}
	tFile := time.Unix(1712000000, 123000000).UTC()
	tLink := time.Unix(1712000100, 456000000).UTC()
	tDir := time.Unix(1712000200, 0).UTC()
	if err := os.Chtimes(filepath.Join(src, "app", "run.sh"), tFile, tFile); err != nil {
		t.Fatal(err)
	}
	if err := setGuestSymlinkModTime(src, "app/latest", tLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(src, "app"), tDir, tDir); err != nil {
		t.Fatal(err)
	}

	var stream1 bytes.Buffer
	if err := ExportWorkspaceDir(context.Background(), src, &stream1); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := ImportWorkspaceDir(context.Background(), dst, bytes.NewReader(stream1.Bytes()), false); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		stFile, err := os.Lstat(filepath.Join(dst, "app", "run.sh"))
		if err != nil {
			t.Fatal(err)
		}
		if stFile.Mode().Perm() != 0750 || !stFile.ModTime().UTC().Equal(tFile) {
			t.Fatalf("file metadata mismatch: mode=%o mtime=%v", stFile.Mode().Perm(), stFile.ModTime().UTC())
		}
		stLink, err := os.Lstat(filepath.Join(dst, "app", "latest"))
		if err != nil {
			t.Fatal(err)
		}
		if !stLink.ModTime().UTC().Equal(tLink) {
			t.Fatalf("symlink mtime mismatch: got=%v want=%v", stLink.ModTime().UTC(), tLink)
		}
	}

	var stream2 bytes.Buffer
	if err := ExportWorkspaceDir(context.Background(), dst, &stream2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stream1.Bytes(), stream2.Bytes()) {
		t.Fatal("re-exported canonical frame stream differed after import")
	}
}

func TestGuestImportRejectsNestedMountBeforeModifyingWorkspace(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "new.txt"), []byte("new-content"), 0644); err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := ExportWorkspaceDir(context.Background(), src, &stream); err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	if err := os.WriteFile(filepath.Join(dst, "keep.txt"), []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	resolvedDst, err := filepath.EvalSymlinks(dst)
	if err != nil {
		resolvedDst = filepath.Clean(dst)
	}
	nestedMount := filepath.Join(resolvedDst, "submount")
	mountInfoPath := filepath.Join(t.TempDir(), "mountinfo")
	mountInfo := "10 1 8:1 / " + resolvedDst + " rw,relatime - ext4 /dev/vda rw\n" +
		"11 10 8:2 / " + nestedMount + " rw,relatime - ext4 /dev/vdb rw\n"
	if err := os.WriteFile(mountInfoPath, []byte(mountInfo), 0600); err != nil {
		t.Fatal(err)
	}

	err = importWorkspaceDirWithOptions(context.Background(), dst, bytes.NewReader(stream.Bytes()), importStreamOptions{
		chownSBX:      false,
		mountInfoPath: mountInfoPath,
	})
	if err == nil || !strings.Contains(err.Error(), "nested mount") {
		t.Fatalf("expected nested mount rejection, got: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "keep.txt"))
	if err != nil || string(got) != "original" {
		t.Fatalf("workspace mutated despite nested mount rejection: %q %v", string(got), err)
	}
}

func readTreeMap(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := snapshot.ExportTree(context.Background(), root, snapshot.DefaultTreeLimits(), func(e protocol.SnapshotEntry, r io.Reader) error {
		if e.Type == "file" {
			b, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			out[e.Path] = string(b)
		} else if e.Type == "dir" {
			out[e.Path] = "<dir>"
		} else if e.Type == "symlink" {
			out[e.Path] = "->" + e.LinkTarget
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestGuestImportTwoPhaseSwapRollbackAndCrashRecovery(t *testing.T) {
	// Build a new tree that shares overlapping top-level names ("shared.txt", "common")
	// with the old tree, plus unique names in each.
	newSrc := t.TempDir()
	_ = os.MkdirAll(filepath.Join(newSrc, "common"), 0755)
	_ = os.WriteFile(filepath.Join(newSrc, "common", "file.txt"), []byte("new-common"), 0644)
	_ = os.WriteFile(filepath.Join(newSrc, "shared.txt"), []byte("new-shared"), 0644)
	_ = os.WriteFile(filepath.Join(newSrc, "only-new.txt"), []byte("new-only"), 0644)
	var newStream bytes.Buffer
	if err := ExportWorkspaceDir(context.Background(), newSrc, &newStream); err != nil {
		t.Fatal(err)
	}
	newExpected := readTreeMap(t, newSrc)

	seedOld := func(t *testing.T) (string, map[string]string) {
		t.Helper()
		dst := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dst, "common"), 0755)
		_ = os.WriteFile(filepath.Join(dst, "common", "file.txt"), []byte("old-common"), 0644)
		_ = os.WriteFile(filepath.Join(dst, "shared.txt"), []byte("old-shared"), 0644)
		_ = os.WriteFile(filepath.Join(dst, "only-old.txt"), []byte("old-only"), 0644)
		return dst, readTreeMap(t, dst)
	}

	// 1. Inject rename failure at every Nth call (1..6) covering moving_old and moving_new.
	// Every failure must roll back cleanly to the 100% intact OLD tree.
	for failAt := 1; failAt <= 6; failAt++ {
		dst, oldExpected := seedOld(t)
		calls := 0
		err := importWorkspaceDirWithOptions(context.Background(), dst, bytes.NewReader(newStream.Bytes()), importStreamOptions{
			chownSBX: false,
			renameFn: func(wsRoot *os.Root, oldName, newName string) error {
				calls++
				if calls == failAt {
					return errors.New("injected rename failure")
				}
				return wsRoot.Rename(oldName, newName)
			},
		})
		if err == nil {
			t.Fatalf("failAt=%d unexpectedly succeeded", failAt)
		}
		got := readTreeMap(t, dst)
		if !equalMaps(got, oldExpected) {
			t.Fatalf("failAt=%d rollback mismatch: got=%v want=%v", failAt, got, oldExpected)
		}
	}

	// 2. Context cancellation during moving_new rolls back to 100% intact OLD tree.
	dstCancel, oldExpected := seedOld(t)
	ctx, cancel := context.WithCancel(context.Background())
	renameCalls := 0
	err := importWorkspaceDirWithOptions(ctx, dstCancel, bytes.NewReader(newStream.Bytes()), importStreamOptions{
		chownSBX: false,
		renameFn: func(wsRoot *os.Root, oldName, newName string) error {
			renameCalls++
			if renameCalls == 4 {
				cancel()
			}
			return wsRoot.Rename(oldName, newName)
		},
	})
	if err == nil {
		t.Fatal("expected cancellation failure")
	}
	if got := readTreeMap(t, dstCancel); !equalMaps(got, oldExpected) {
		t.Fatalf("cancel rollback mismatch: got=%v want=%v", got, oldExpected)
	}

	// 3. Simulated crash mid moving_new (partial swap left on disk) -> RecoverWorkspaceImport restores full OLD tree.
	dstCrashMid, oldExpectedMid := seedOld(t)
	stageName := ".sbx-snapshot-stage-crashmid"
	backupName := ".sbx-snapshot-backup-crashmid"
	_ = os.MkdirAll(filepath.Join(dstCrashMid, stageName), 0700)
	_ = os.MkdirAll(filepath.Join(dstCrashMid, backupName), 0700)
	// Move all old items into backup.
	oldNames := []string{"common", "only-old.txt", "shared.txt"}
	for _, name := range oldNames {
		if err := os.Rename(filepath.Join(dstCrashMid, name), filepath.Join(dstCrashMid, backupName, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Put one promoted new item into root and keep one in stage.
	_ = os.WriteFile(filepath.Join(dstCrashMid, "shared.txt"), []byte("new-shared"), 0644)
	_ = os.WriteFile(filepath.Join(dstCrashMid, stageName, "only-new.txt"), []byte("new-only"), 0644)
	jBytes, _ := json.Marshal(importCommitRecord{
		State:      "moving_new",
		StageName:  stageName,
		BackupName: backupName,
		OldEntries: oldNames,
		NewEntries: []string{"shared.txt", "only-new.txt"},
	})
	if err := os.WriteFile(filepath.Join(dstCrashMid, importCommitJournalName), jBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverWorkspaceImport(dstCrashMid); err != nil {
		t.Fatalf("RecoverWorkspaceImport moving_new failed: %v", err)
	}
	if got := readTreeMap(t, dstCrashMid); !equalMaps(got, oldExpectedMid) {
		t.Fatalf("crash recovery (moving_new) mismatch: got=%v want=%v", got, oldExpectedMid)
	}

	// 4. Simulated crash in committed phase (all new items in place, backup still present) -> RecoverWorkspaceImport finishes cleanup & keeps NEW tree.
	dstCrashDone := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dstCrashDone, "common"), 0755)
	_ = os.WriteFile(filepath.Join(dstCrashDone, "common", "file.txt"), []byte("new-common"), 0644)
	_ = os.WriteFile(filepath.Join(dstCrashDone, "shared.txt"), []byte("new-shared"), 0644)
	_ = os.WriteFile(filepath.Join(dstCrashDone, "only-new.txt"), []byte("new-only"), 0644)
	doneStage := ".sbx-snapshot-stage-done"
	doneBackup := ".sbx-snapshot-backup-done"
	_ = os.MkdirAll(filepath.Join(dstCrashDone, doneStage), 0700)
	_ = os.MkdirAll(filepath.Join(dstCrashDone, doneBackup), 0700)
	_ = os.WriteFile(filepath.Join(dstCrashDone, doneBackup, "only-old.txt"), []byte("old-only"), 0644)
	jDone, _ := json.Marshal(importCommitRecord{
		State:      "committed",
		StageName:  doneStage,
		BackupName: doneBackup,
		OldEntries: []string{"only-old.txt"},
		NewEntries: []string{"common", "only-new.txt", "shared.txt"},
	})
	if err := os.WriteFile(filepath.Join(dstCrashDone, importCommitJournalName), jDone, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverWorkspaceImport(dstCrashDone); err != nil {
		t.Fatalf("RecoverWorkspaceImport committed failed: %v", err)
	}
	if got := readTreeMap(t, dstCrashDone); !equalMaps(got, newExpected) {
		t.Fatalf("crash recovery (committed) mismatch: got=%v want=%v", got, newExpected)
	}
}
