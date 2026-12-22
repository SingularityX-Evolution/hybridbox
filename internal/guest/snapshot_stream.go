package guest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

const workspaceRootPath = "/workspace"

// ExportWorkspaceStream syncs the guest filesystem and streams the canonical
// /workspace tree to out using the self-delimited snapshot frame protocol.
func ExportWorkspaceStream(ctx context.Context, out io.Writer) error {
	syncWorkspace()
	return ExportWorkspaceDir(ctx, workspaceRootPath, out)
}

// ExportWorkspaceDir exports rootDir as a canonical snapshot frame stream.
func ExportWorkspaceDir(ctx context.Context, rootDir string, out io.Writer) error {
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
	if err := ImportWorkspaceDir(ctx, workspaceRootPath, in, chownSBX); err != nil {
		return err
	}
	syncWorkspace()
	return nil
}

// ImportWorkspaceDir unpacks a canonical snapshot frame stream into rootDir
// using an os.OpenRoot staging directory on the same mount for atomic swap.
func ImportWorkspaceDir(ctx context.Context, rootDir string, in io.Reader, chownSBX bool) error {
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

	var uid, gid int
	doChown := false
	if chownSBX {
		u, g, ok := lookupSBXOwner()
		if ok {
			uid, gid, doChown = u, g, true
		}
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	stageName := ".sbx-snapshot-stage-" + hex.EncodeToString(rnd[:])
	stageDir := filepath.Join(rootDir, stageName)
	if err := os.Mkdir(stageDir, 0700); err != nil {
		return err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = makeTreeWritable(stageDir)
			_ = os.RemoveAll(stageDir)
		}
	}()

	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return err
	}
	defer stageRoot.Close()

	seen := make(map[string]string)
	var dirs []protocol.SnapshotEntry
	var symlinks []protocol.SnapshotEntry

	err = snapshot.ReadFrameStream(ctx, in, snapshot.DefaultTreeLimits(), func(entry protocol.SnapshotEntry, r io.Reader) error {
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
	if err != nil {
		return err
	}

	// Verify no symlink collides with any already-created ancestor directory.
	for _, entry := range symlinks {
		if err := stageRoot.Symlink(entry.LinkTarget, entry.Path); err != nil {
			return err
		}
		if doChown {
			_ = stageRoot.Lchown(entry.Path, uid, gid)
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
				return err
			}
		}
		if err := stageRoot.Chmod(entry.Path, entryFileMode(entry.Mode)); err != nil {
			return err
		}
		if entry.ModTimeNS != 0 {
			mt := time.Unix(0, entry.ModTimeNS).UTC()
			_ = stageRoot.Chtimes(entry.Path, mt, mt)
		}
	}

	topNames, err := readDirNames(stageDir)
	if err != nil {
		return err
	}
	if err := stageRoot.Close(); err != nil {
		return err
	}

	// Clear old workspace entries (preserving lost+found and stageName) and move staged items in.
	existing, err := readDirNames(rootDir)
	if err != nil {
		return err
	}
	wsRoot, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer wsRoot.Close()

	for _, name := range existing {
		if name == stageName || name == "lost+found" {
			continue
		}
		_ = makeTreeWritable(filepath.Join(rootDir, name))
		if err := wsRoot.RemoveAll(name); err != nil {
			return err
		}
	}
	for _, name := range topNames {
		if name == "lost+found" || name == stageName {
			continue
		}
		if err := wsRoot.Rename(stageName+"/"+name, name); err != nil {
			return fmt.Errorf("promote staged entry %q: %w", name, err)
		}
	}
	if err := wsRoot.Remove(stageName); err != nil {
		return err
	}
	cleanupStage = false
	if doChown {
		_ = os.Lchown(rootDir, uid, gid)
	}
	return nil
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
		_ = root.Chtimes(entry.Path, mt, mt)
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
