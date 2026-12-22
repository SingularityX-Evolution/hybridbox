package guest

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

const (
	workspaceRootPath       = "/workspace"
	importCommitJournalName = ".sbx-snapshot-commit.json"
)

type importCommitRecord struct {
	StageName  string   `json:"stage_name"`
	BackupName string   `json:"backup_name"`
	State      string   `json:"state"` // "staging", "moving_old", "moving_new", "committed"
	OldEntries []string `json:"old_entries,omitempty"`
	NewEntries []string `json:"new_entries,omitempty"`
}

type importStreamOptions struct {
	chownSBX      bool
	mountInfoPath string
	renameFn      func(wsRoot *os.Root, oldName, newName string) error
}

// ExportWorkspaceStream syncs the guest filesystem and streams the canonical
// /workspace tree to out using the self-delimited snapshot frame protocol.
func ExportWorkspaceStream(ctx context.Context, out io.Writer) error {
	syncWorkspace()
	return ExportWorkspaceDir(ctx, workspaceRootPath, out)
}

// ExportWorkspaceDir recovers any interrupted prior import and exports rootDir
// as a canonical snapshot frame stream.
func ExportWorkspaceDir(ctx context.Context, rootDir string, out io.Writer) error {
	if err := RecoverWorkspaceImport(rootDir); err != nil {
		return err
	}
	fw := snapshot.NewFrameWriter(out)
	err := snapshot.ExportTree(ctx, rootDir, snapshot.DefaultTreeLimits(), func(entry protocol.SnapshotEntry, r io.Reader) error {
		return fw.WriteEntry(entry, r)
	})
	if err != nil {
		return err
	}
	return fw.Close()
}

// ImportWorkspaceStream decodes a canonical snapshot frame stream from in and
// atomically replaces /workspace contents, normalizing ownership to sbx when root.
func ImportWorkspaceStream(ctx context.Context, in io.Reader) error {
	chownSBX := os.Geteuid() == 0
	if err := importWorkspaceDirWithOptions(ctx, workspaceRootPath, in, importStreamOptions{
		chownSBX:      chownSBX,
		mountInfoPath: defaultMountInfoPath,
	}); err != nil {
		return err
	}
	syncWorkspace()
	return nil
}

// ImportWorkspaceDir unpacks a canonical snapshot frame stream into rootDir
// using mount-topology prechecks and a recoverable two-phase commit swap.
func ImportWorkspaceDir(ctx context.Context, rootDir string, in io.Reader, chownSBX bool) error {
	return importWorkspaceDirWithOptions(ctx, rootDir, in, importStreamOptions{
		chownSBX:      chownSBX,
		mountInfoPath: defaultMountInfoPath,
	})
}

// RecoverWorkspaceImport replays or rolls back any interrupted two-phase import
// journal left in rootDir, guaranteeing either the complete old tree or complete new tree.
func RecoverWorkspaceImport(rootDir string) error {
	journalPath := filepath.Join(rootDir, importCommitJournalName)
	raw, err := os.ReadFile(journalPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read interrupted import journal: %w", err)
	}
	var rec importCommitRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("corrupt interrupted import journal: %w", err)
	}
	if !isSafeTransientName(rec.StageName) || !isSafeTransientName(rec.BackupName) {
		return errors.New("unsafe transient directory name in import journal")
	}
	wsRoot, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer wsRoot.Close()

	if rec.State == "committed" {
		return cleanupCommitArtifacts(rootDir, wsRoot, rec)
	}
	return rollbackCommit(rootDir, wsRoot, rec)
}

func isSafeTransientName(name string) bool {
	if name == "" || strings.ContainsAny(name, "/\\:\x00") || name == "." || name == ".." {
		return false
	}
	return strings.HasPrefix(name, ".sbx-snapshot-stage-") || strings.HasPrefix(name, ".sbx-snapshot-backup-")
}

func importWorkspaceDirWithOptions(ctx context.Context, rootDir string, in io.Reader, opts importStreamOptions) error {
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		return err
	}
	info, err := os.Lstat(rootDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("workspace root must be a real directory")
	}
	if err := checkNoNestedMounts(rootDir, opts.mountInfoPath); err != nil {
		return err
	}
	if err := RecoverWorkspaceImport(rootDir); err != nil {
		return err
	}

	var uid, gid int
	doChown := false
	if opts.chownSBX {
		u, g, ok := lookupSBXOwner()
		if !ok {
			return errors.New("sbx user lookup failed for workspace ownership normalization")
		}
		uid, gid, doChown = u, g, true
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	nonce := hex.EncodeToString(rnd[:])
	rec := importCommitRecord{
		StageName:  ".sbx-snapshot-stage-" + nonce,
		BackupName: ".sbx-snapshot-backup-" + nonce,
		State:      "staging",
	}

	stageDir := filepath.Join(rootDir, rec.StageName)
	backupDir := filepath.Join(rootDir, rec.BackupName)
	if err := os.Mkdir(stageDir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(backupDir, 0700); err != nil {
		_ = os.RemoveAll(stageDir)
		return err
	}

	wsRoot, err := os.OpenRoot(rootDir)
	if err != nil {
		_ = os.RemoveAll(stageDir)
		_ = os.RemoveAll(backupDir)
		return err
	}
	defer wsRoot.Close()

	if err := writeCommitJournal(rootDir, rec); err != nil {
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return err
	}

	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return err
	}

	seen := make(map[string]string)
	var dirs []protocol.SnapshotEntry
	var symlinks []protocol.SnapshotEntry

	streamErr := snapshot.ReadFrameStream(ctx, in, snapshot.DefaultTreeLimits(), func(entry protocol.SnapshotEntry, r io.Reader) error {
		if seen[entry.Path] != "" {
			return errors.New("duplicate path in workspace stream")
		}
		for parent := path.Dir(entry.Path); parent != "."; parent = path.Dir(parent) {
			if typ := seen[parent]; typ != "" && typ != "dir" {
				return errors.New("non-directory ancestor in workspace stream")
			}
		}
		seen[entry.Path] = entry.Type

		switch entry.Type {
		case "dir":
			if err := ensureStageDirs(stageRoot, entry.Path, doChown, uid, gid); err != nil {
				return err
			}
			dirs = append(dirs, entry)
		case "file":
			if err := ensureStageDirs(stageRoot, path.Dir(entry.Path), doChown, uid, gid); err != nil {
				return err
			}
			if err := writeStagedFile(stageRoot, entry, r, doChown, uid, gid); err != nil {
				return err
			}
		case "symlink":
			if err := ensureStageDirs(stageRoot, path.Dir(entry.Path), doChown, uid, gid); err != nil {
				return err
			}
			symlinks = append(symlinks, entry)
		default:
			return errors.New("unsupported workspace entry type")
		}
		return nil
	})
	if streamErr != nil {
		_ = stageRoot.Close()
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return streamErr
	}

	for _, entry := range symlinks {
		if err := stageRoot.Symlink(entry.LinkTarget, entry.Path); err != nil {
			_ = stageRoot.Close()
			_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
			return err
		}
		if doChown {
			if err := stageRoot.Lchown(entry.Path, uid, gid); err != nil {
				_ = stageRoot.Close()
				_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
				return err
			}
		}
		if entry.ModTimeNS != 0 {
			mt := time.Unix(0, entry.ModTimeNS).UTC()
			if err := setGuestSymlinkModTime(stageDir, entry.Path, mt); err != nil {
				_ = stageRoot.Close()
				_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
				return err
			}
		}
	}

	slices.SortFunc(dirs, func(a, b protocol.SnapshotEntry) int {
		da := strings.Count(a.Path, "/")
		db := strings.Count(b.Path, "/")
		if da != db {
			return db - da
		}
		return strings.Compare(b.Path, a.Path)
	})
	for _, entry := range dirs {
		if doChown {
			if err := stageRoot.Lchown(entry.Path, uid, gid); err != nil {
				_ = stageRoot.Close()
				_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
				return err
			}
		}
		if err := stageRoot.Chmod(entry.Path, entryFileMode(entry.Mode)); err != nil {
			_ = stageRoot.Close()
			_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
			return err
		}
		if entry.ModTimeNS != 0 {
			mt := time.Unix(0, entry.ModTimeNS).UTC()
			if err := stageRoot.Chtimes(entry.Path, mt, mt); err != nil {
				_ = stageRoot.Close()
				_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
				return err
			}
		}
	}

	newTopNames, err := readDirNames(stageDir)
	if err != nil {
		_ = stageRoot.Close()
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return err
	}
	if err := stageRoot.Close(); err != nil {
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return err
	}

	existingNames, err := readDirNames(rootDir)
	if err != nil {
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return err
	}
	var oldEntries []string
	for _, name := range existingNames {
		if name == rec.StageName || name == rec.BackupName || name == importCommitJournalName || name == "lost+found" {
			continue
		}
		oldEntries = append(oldEntries, name)
	}
	slices.Sort(oldEntries)

	var newEntries []string
	for _, name := range newTopNames {
		if name == rec.StageName || name == rec.BackupName || name == importCommitJournalName || name == "lost+found" {
			continue
		}
		newEntries = append(newEntries, name)
	}
	slices.Sort(newEntries)

	renameFn := opts.renameFn
	if renameFn == nil {
		renameFn = func(r *os.Root, oldName, newName string) error {
			return r.Rename(oldName, newName)
		}
	}

	// Phase 2: Move existing workspace entries into backupDir on the same mount.
	rec.State = "moving_old"
	rec.OldEntries = oldEntries
	rec.NewEntries = newEntries
	if err := writeCommitJournal(rootDir, rec); err != nil {
		_ = cleanupCommitArtifacts(rootDir, wsRoot, rec)
		return err
	}
	for _, name := range oldEntries {
		if err := ctx.Err(); err != nil {
			_ = rollbackCommit(rootDir, wsRoot, rec)
			return err
		}
		if err := renameFn(wsRoot, name, rec.BackupName+"/"+name); err != nil {
			_ = rollbackCommit(rootDir, wsRoot, rec)
			return fmt.Errorf("backup existing entry %q: %w", name, err)
		}
	}

	// Phase 3: Move staged entries into workspace root.
	rec.State = "moving_new"
	if err := writeCommitJournal(rootDir, rec); err != nil {
		_ = rollbackCommit(rootDir, wsRoot, rec)
		return err
	}
	for _, name := range newEntries {
		if err := ctx.Err(); err != nil {
			_ = rollbackCommit(rootDir, wsRoot, rec)
			return err
		}
		if err := renameFn(wsRoot, rec.StageName+"/"+name, name); err != nil {
			_ = rollbackCommit(rootDir, wsRoot, rec)
			return fmt.Errorf("promote staged entry %q: %w", name, err)
		}
	}

	// Phase 4: Finalize ownership, sync, mark committed, then remove backup artifacts.
	if doChown {
		if err := os.Lchown(rootDir, uid, gid); err != nil {
			_ = rollbackCommit(rootDir, wsRoot, rec)
			return err
		}
	}
	syncWorkspace()
	rec.State = "committed"
	if err := writeCommitJournal(rootDir, rec); err != nil {
		return err
	}
	return cleanupCommitArtifacts(rootDir, wsRoot, rec)
}

func rollbackCommit(rootDir string, wsRoot *os.Root, rec importCommitRecord) error {
	var firstErr error
	// Step 1: Move any already-promoted new entries back into StageName.
	for _, name := range rec.NewEntries {
		if _, err := wsRoot.Lstat(rec.StageName + "/" + name); errors.Is(err, os.ErrNotExist) {
			if _, err2 := wsRoot.Lstat(name); err2 == nil {
				if err := wsRoot.Rename(name, rec.StageName+"/"+name); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	// Step 2: Restore every backed-up old entry back into workspace root.
	for _, name := range rec.OldEntries {
		if _, err := wsRoot.Lstat(rec.BackupName + "/" + name); err == nil {
			if err := wsRoot.Rename(rec.BackupName+"/"+name, name); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}
	return cleanupCommitArtifacts(rootDir, wsRoot, rec)
}

func cleanupCommitArtifacts(rootDir string, wsRoot *os.Root, rec importCommitRecord) error {
	var firstErr error
	for _, name := range []string{rec.BackupName, rec.StageName} {
		if name == "" {
			continue
		}
		_ = makeTreeWritable(filepath.Join(rootDir, name))
		if err := wsRoot.RemoveAll(name); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if err := wsRoot.Remove(importCommitJournalName); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func writeCommitJournal(rootDir string, rec importCommitRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(rootDir, importCommitJournalName+".tmp")
	finalPath := filepath.Join(rootDir, importCommitJournalName)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if d, err := os.Open(rootDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// checkNoNestedMounts inspects Linux /proc/self/mountinfo and refuses to modify
// rootDir if any independent sub-mount exists below it.
func checkNoNestedMounts(rootDir, mountInfoPath string) error {
	if mountInfoPath == "" {
		return nil
	}
	cleanRoot := filepath.Clean(rootDir)
	if resolved, err := filepath.EvalSymlinks(cleanRoot); err == nil {
		cleanRoot = filepath.Clean(resolved)
	}
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return fmt.Errorf("read mount topology %s: %w", mountInfoPath, err)
	}
	defer f.Close()

	prefix := cleanRoot + "/"
	if cleanRoot == "/" {
		prefix = "/"
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		mp := filepath.Clean(unescapeMountInfoPath(fields[4]))
		if mp != cleanRoot && strings.HasPrefix(mp, prefix) {
			return fmt.Errorf("refusing workspace import with nested mount at %q", mp)
		}
	}
	return sc.Err()
}

func unescapeMountInfoPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func lookupSBXOwner() (int, int, bool) {
	u, err := user.Lookup("sbx")
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

func readDirNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	return names, err
}

func ensureStageDirs(root *os.Root, relDir string, doChown bool, uid, gid int) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(relDir, "/") {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		st, err := root.Lstat(cur)
		if err == nil {
			if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("path conflict at %q", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.Mkdir(cur, 0755); err != nil {
			return err
		}
		if doChown {
			if err := root.Lchown(cur, uid, gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeStagedFile(root *os.Root, entry protocol.SnapshotEntry, r io.Reader, doChown bool, uid, gid int) error {
	f, err := root.OpenFile(entry.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	if entry.Size > 0 {
		if r == nil {
			return errors.New("missing file payload in workspace stream")
		}
		n, err := io.CopyN(f, r, entry.Size)
		if err != nil {
			return err
		}
		if n != entry.Size {
			return errors.New("short file payload in workspace stream")
		}
	}
	if err := f.Chmod(entryFileMode(entry.Mode)); err != nil {
		return err
	}
	if doChown {
		if err := f.Chown(uid, gid); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	if entry.ModTimeNS != 0 {
		mt := time.Unix(0, entry.ModTimeNS).UTC()
		if err := root.Chtimes(entry.Path, mt, mt); err != nil {
			return err
		}
	}
	return nil
}

func entryFileMode(mode uint32) fs.FileMode {
	fm := fs.FileMode(mode & 0777)
	if mode&01000 != 0 {
		fm |= fs.ModeSticky
	}
	return fm
}

func makeTreeWritable(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		return nil
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return nil
	}
	_ = os.Chmod(p, 0700)
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		_ = makeTreeWritable(filepath.Join(p, e.Name()))
	}
	return nil
}
