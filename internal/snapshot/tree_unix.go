//go:build unix

package snapshot

import (
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func setSymlinkModTime(rootDir, relPath string, modTime time.Time) error {
	ts := unix.NsecToTimespec(modTime.UTC().UnixNano())
	full := filepath.Join(rootDir, filepath.FromSlash(relPath))
	return unix.UtimesNanoAt(unix.AT_FDCWD, full, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
}
