//go:build linux

package egress

import (
	"os"

	"golang.org/x/sys/unix"
)

func openLocalFile(path string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, errUnavailable
	}
	return os.NewFile(uintptr(fd), "locality"), nil
}
