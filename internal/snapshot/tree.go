package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	MaxSnapshotEntries      = 100_000
	MaxSnapshotLogicalBytes = 64 << 30 // 64 GiB
	MaxSingleFileBytes      = 16 << 30 // 16 GiB
	MaxChunkCipherBytes     = 32 << 20 // 32 MiB
	MaxManifestBytes        = 32 << 20 // 32 MiB
)

// TreeLimits constrains snapshot traversal and extraction against resource bombs.
type TreeLimits struct {
	MaxEntries      int
	MaxLogicalBytes int64
	MaxFileBytes    int64
}

// DefaultTreeLimits returns the standard anti-bomb limits for workspace trees.
func DefaultTreeLimits() TreeLimits {
	return TreeLimits{
		MaxEntries:      MaxSnapshotEntries,
		MaxLogicalBytes: MaxSnapshotLogicalBytes,
		MaxFileBytes:    MaxSingleFileBytes,
	}
}

func (l TreeLimits) normalize() TreeLimits {
	if l.MaxEntries <= 0 {
		l.MaxEntries = MaxSnapshotEntries
	}
	if l.MaxLogicalBytes <= 0 {
		l.MaxLogicalBytes = MaxSnapshotLogicalBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = MaxSingleFileBytes
	}
	return l
}

// ImportOptions configures workspace tree extraction behavior.
type ImportOptions struct {
	Limits  TreeLimits
	SetUID  int
	SetGID  int
	Chown   bool
	KeepDir bool // Keep existing top-level lost+found directory on ext4 mounts.
}

// ExportTree walks rootDir safely inside an os.OpenRoot confinement boundary,
// accepting only regular files, directories, and workspace-internal symlinks,
// and rejecting devices, FIFOs, sockets, setuid/setgid bits, and escape paths.
func ExportTree(ctx context.Context, rootDir string, limits TreeLimits, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	limits = limits.normalize()
	if rootDir == "" {
		return errors.New("workspace root directory is required")
	}
	info, err := os.Lstat(rootDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("workspace root must be a real directory")
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()

	var totalEntries int
	var totalBytes int64
	return walkRootExport(ctx, root, "", limits, &totalEntries, &totalBytes, emit)
}

func walkRootExport(ctx context.Context, root *os.Root, relDir string, limits TreeLimits, totalEntries *int, totalBytes *int64, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	openPath := "."
	if relDir != "" {
		openPath = relDir
	}
	dirFile, err := root.Open(openPath)
	if err != nil {
		return err
	}
	names, err := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if err != nil {
		return err
	}
	slices.Sort(names)

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\:\x00") {
			return errors.New("unsafe workspace filename")
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		st, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		mode := st.Mode()
		// Skip ext4 system lost+found directory at workspace root.
		if rel == "lost+found" && mode.IsDir() && mode&os.ModeSymlink == 0 {
			continue
		}
		if mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return fmt.Errorf("forbidden setuid/setgid bit on workspace entry %q", rel)
		}
		*totalEntries++
		if *totalEntries > limits.MaxEntries {
			return errors.New("workspace entry count exceeds snapshot limit")
		}

		perm := uint32(mode.Perm())
		if mode&os.ModeSticky != 0 {
			perm |= 01000
		}

		switch {
		case mode&os.ModeSymlink != 0:
			target, err := root.Readlink(rel)
			if err != nil {
				return err
			}
			// Symlink mode bits are non-portable across OSes (Linux always 0777,
			// macOS umask-dependent); normalize to canonical 0777 for cross-platform trees.
			entry := protocol.SnapshotEntry{
				Path:       rel,
				Type:       "symlink",
				Mode:       0777,
				ModTimeNS:  st.ModTime().UTC().UnixNano(),
				LinkTarget: target,
			}
			if err := ValidateEntrySafety(entry); err != nil {
				return fmt.Errorf("rejected workspace symlink %q: %w", rel, err)
			}
			if err := emit(entry, nil); err != nil {
				return err
			}
		case mode.IsDir():
			entry := protocol.SnapshotEntry{
				Path:      rel,
				Type:      "dir",
				Mode:      perm,
				ModTimeNS: st.ModTime().UTC().UnixNano(),
			}
			if err := ValidateEntrySafety(entry); err != nil {
				return fmt.Errorf("rejected workspace dir %q: %w", rel, err)
			}
			if err := emit(entry, nil); err != nil {
				return err
			}
			if err := walkRootExport(ctx, root, rel, limits, totalEntries, totalBytes, emit); err != nil {
				return err
			}
		case mode.IsRegular():
			size := st.Size()
			if size < 0 || size > limits.MaxFileBytes {
				return fmt.Errorf("workspace file %q exceeds single-file limit", rel)
			}
			if size > limits.MaxLogicalBytes-*totalBytes {
				return errors.New("workspace logical size exceeds snapshot limit")
			}
			*totalBytes += size
			entry := protocol.SnapshotEntry{
				Path:      rel,
				Type:      "file",
				Mode:      perm,
				Size:      size,
				ModTimeNS: st.ModTime().UTC().UnixNano(),
			}
			if err := validateEntryHeader(entry); err != nil {
				return fmt.Errorf("rejected workspace file %q: %w", rel, err)
			}
			if err := emitRegularFile(root, rel, entry, emit); err != nil {
				return err
			}
		default:
			return fmt.Errorf("forbidden special file type in workspace %q", rel)
		}
	}
	return nil
}

func emitRegularFile(root *os.Root, rel string, entry protocol.SnapshotEntry, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("workspace file %q changed type during export", rel)
	}
	cr := &countingReader{r: io.LimitReader(f, entry.Size)}
	if err := emit(entry, cr); err != nil {
		return err
	}
	if cr.n != entry.Size {
		return fmt.Errorf("workspace file %q size changed during export", rel)
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// ValidateEntrySafety enforces the Type A whitelist, relative workspace bounds,
// no suid/sgid bits, and explicit rejection of forbidden guest mounts/secrets paths.
func ValidateEntrySafety(e protocol.SnapshotEntry) error {
	if err := validateEntryHeader(e); err != nil {
		return err
	}
	if e.Type == "file" && len(e.ChunkDigests) > 0 {
		return e.Validate()
	}
	if e.Type != "file" {
		return e.Validate()
	}
	return nil
}

func validateEntryHeader(e protocol.SnapshotEntry) error {
	if !fs.ValidPath(e.Path) || e.Path == "." || strings.ContainsAny(e.Path, "\\:\x00") {
		return errors.New("invalid relative workspace path")
	}
	if e.Mode&^01777 != 0 || e.Size < 0 {
		return errors.New("invalid entry permissions or size")
	}
	if hasForbiddenSegment(e.Path) {
		return errors.New("forbidden workspace path")
	}
	switch e.Type {
	case "file":
		if e.LinkTarget != "" {
			return errors.New("unexpected link target on regular file")
		}
	case "dir":
		if e.Size != 0 || e.LinkTarget != "" {
			return errors.New("invalid directory metadata")
		}
	case "symlink":
		if e.Size != 0 {
			return errors.New("invalid symlink size")
		}
		if err := e.Validate(); err != nil {
			return err
		}
		if hasForbiddenLinkTarget(e.LinkTarget) {
			return errors.New("forbidden symlink target")
		}
	default:
		return errors.New("unsupported workspace entry type")
	}
	return nil
}

func hasForbiddenSegment(rel string) bool {
	if rel == "lost+found" || strings.HasPrefix(rel, "lost+found/") {
		return true
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func hasForbiddenLinkTarget(target string) bool {
	if path.IsAbs(target) {
		return true
	}
	for _, forbidden := range []string{"/run/sbx-secrets", "/run/sbx-mounts", "/data/", "/etc/hybridbox"} {
		if strings.Contains(target, forbidden) {
			return true
		}
	}
	return false
}

// ImportTree validates entries, clears rootDir under an os.OpenRoot boundary,
// and unpacks all directories, files, and relative symlinks safely without
// ever following symlinks or escaping rootDir.
func ImportTree(ctx context.Context, rootDir string, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error), opts ImportOptions) error {
	limits := opts.Limits.normalize()
	if len(entries) > limits.MaxEntries {
		return errors.New("snapshot entry count exceeds import limit")
	}
	var totalBytes int64
	sorted := append([]protocol.SnapshotEntry(nil), entries...)
	slices.SortFunc(sorted, func(a, b protocol.SnapshotEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	seen := make(map[string]string, len(sorted))
	for _, e := range sorted {
		if err := validateEntryHeader(e); err != nil {
			return err
		}
		if seen[e.Path] != "" {
			return errors.New("duplicate snapshot entry path")
		}
		for parent := path.Dir(e.Path); parent != "."; parent = path.Dir(parent) {
			if typ := seen[parent]; typ != "" && typ != "dir" {
				return errors.New("non-directory ancestor in snapshot")
			}
		}
		if e.Type == "file" {
			if e.Size > limits.MaxFileBytes {
				return errors.New("snapshot file exceeds single-file import limit")
			}
			if e.Size > limits.MaxLogicalBytes-totalBytes {
				return errors.New("snapshot logical size exceeds import limit")
			}
			totalBytes += e.Size
		}
		seen[e.Path] = e.Type
	}

	if err := os.MkdirAll(rootDir, 0755); err != nil {
		return err
	}
	info, err := os.Lstat(rootDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("workspace target root must be a real directory")
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()

	if err := clearRootContents(root, opts.KeepDir); err != nil {
		return err
	}

	var dirs []protocol.SnapshotEntry
	var symlinks []protocol.SnapshotEntry

	for _, e := range sorted {
		if err := ctx.Err(); err != nil {
			_ = clearRootContents(root, opts.KeepDir)
			return err
		}
		switch e.Type {
		case "dir":
			if err := ensureParentDirs(root, e.Path, opts); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
			if err := mkdirIfMissing(root, e.Path, 0755, opts); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
			dirs = append(dirs, e)
		case "file":
			if err := ensureParentDirs(root, path.Dir(e.Path), opts); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
			if err := unpackFile(ctx, root, e, open, opts); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
		case "symlink":
			if err := ensureParentDirs(root, path.Dir(e.Path), opts); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
			symlinks = append(symlinks, e)
		}
	}

	// Create symlinks after all regular files are placed to guarantee no file
	// write can ever traverse a newly created symlink.
	for _, e := range symlinks {
		if err := root.Symlink(e.LinkTarget, e.Path); err != nil {
			_ = clearRootContents(root, opts.KeepDir)
			return err
		}
		if opts.Chown {
			if err := root.Lchown(e.Path, opts.SetUID, opts.SetGID); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
		}
		if e.ModTimeNS != 0 {
			mt := time.Unix(0, e.ModTimeNS).UTC()
			if err := setSymlinkModTime(rootDir, e.Path, mt); err != nil {
				_ = clearRootContents(root, opts.KeepDir)
				return err
			}
		}
	}

	// Apply directory permissions and timestamps deepest-first so read-only
	// directories never block child creation.
	slices.SortFunc(dirs, func(a, b protocol.SnapshotEntry) int {
		da := strings.Count(a.Path, "/")
		db := strings.Count(b.Path, "/")
		if da != db {
			return db - da
		}
		return strings.Compare(b.Path, a.Path)
	})
	for _, e := range dirs {
		if opts.Chown {
			if err := root.Lchown(e.Path, opts.SetUID, opts.SetGID); err != nil {
				return err
			}
		}
		if err := root.Chmod(e.Path, fileModeFromEntry(e.Mode)); err != nil {
			return err
		}
		if e.ModTimeNS != 0 {
			mt := time.Unix(0, e.ModTimeNS).UTC()
			if err := root.Chtimes(e.Path, mt, mt); err != nil {
				return err
			}
		}
	}
	if opts.Chown {
		if err := os.Lchown(filepath.Clean(rootDir), opts.SetUID, opts.SetGID); err != nil {
			return err
		}
	}
	return nil
}

func clearRootContents(root *os.Root, keepLostAndFound bool) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		if keepLostAndFound && name == "lost+found" {
			continue
		}
		if err := makeWritableTree(root, name); err != nil {
			return err
		}
		if err := root.RemoveAll(name); err != nil {
			return err
		}
	}
	return nil
}

func makeWritableTree(root *os.Root, rel string) error {
	st, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return nil
	}
	_ = root.Chmod(rel, 0700)
	d, err := root.Open(rel)
	if err != nil {
		return err
	}
	children, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	for _, child := range children {
		if err := makeWritableTree(root, rel+"/"+child); err != nil {
			return err
		}
	}
	return nil
}

func ensureParentDirs(root *os.Root, dirPath string, opts ImportOptions) error {
	if dirPath == "" || dirPath == "." {
		return nil
	}
	parts := strings.Split(dirPath, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if err := mkdirIfMissing(root, cur, 0755, opts); err != nil {
			return err
		}
	}
	return nil
}

func mkdirIfMissing(root *os.Root, rel string, mode fs.FileMode, opts ImportOptions) error {
	st, err := root.Lstat(rel)
	if err == nil {
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path conflict at directory %q", rel)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := root.Mkdir(rel, mode); err != nil {
		return err
	}
	if opts.Chown {
		if err := root.Lchown(rel, opts.SetUID, opts.SetGID); err != nil {
			return err
		}
	}
	return nil
}

func unpackFile(ctx context.Context, root *os.Root, e protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error), opts ImportOptions) error {
	f, err := root.OpenFile(e.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	if e.Size > 0 {
		rc, err := open(e)
		if err != nil {
			return err
		}
		n, copyErr := copyContext(ctx, f, io.LimitReader(rc, e.Size+1))
		closeErr := rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if n != e.Size {
			return fmt.Errorf("file %q byte count mismatch: got %d want %d", e.Path, n, e.Size)
		}
	}
	if err := f.Chmod(fileModeFromEntry(e.Mode)); err != nil {
		return err
	}
	if opts.Chown {
		if err := f.Chown(opts.SetUID, opts.SetGID); err != nil {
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
	if e.ModTimeNS != 0 {
		mt := time.Unix(0, e.ModTimeNS).UTC()
		if err := root.Chtimes(e.Path, mt, mt); err != nil {
			return err
		}
	}
	return nil
}

func copyContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

func fileModeFromEntry(mode uint32) fs.FileMode {
	fm := fs.FileMode(mode & 0777)
	if mode&01000 != 0 {
		fm |= fs.ModeSticky
	}
	return fm
}
