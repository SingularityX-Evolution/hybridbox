//go:build !windows

package upgrader

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const live = "hbx"

type platformDir struct {
	fd  int
	dev uint64
}

func openDirectory(dir string) (platformDir, error) {
	const flags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_RDONLY
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return platformDir{}, err
	}
	var st unix.Stat_t
	for _, part := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		next, e := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if e != nil {
			return platformDir{}, e
		}
		fd = next
		if unix.Fstat(fd, &st) != nil || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) || (st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) {
			unix.Close(fd)
			return platformDir{}, errUnsafe
		}
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
		unix.Close(fd)
		return platformDir{}, errUnsafe
	}
	return platformDir{fd, uint64(st.Dev)}, nil
}
func (d platformDir) Close() error { return unix.Close(d.fd) }
func (d platformDir) openFile(name string, flag int) (*os.File, error) {
	fd, e := unix.Openat(d.fd, name, flag|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&06077 != 0 || st.Nlink != 1 || int(st.Uid) != os.Geteuid() || uint64(st.Dev) != d.dev {
		unix.Close(fd)
		return nil, errUnsafe
	}
	return os.NewFile(uintptr(fd), name), nil
}
func lockBusy(err error) bool  { return err == unix.EWOULDBLOCK }
func tryLock(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
func fileID(f *os.File) (string, error) {
	var st unix.Stat_t
	e := unix.Fstat(int(f.Fd()), &st)
	return fmt.Sprintf("%x:%x", st.Dev, st.Ino), e
}
func (d platformDir) remove(name string) error {
	if e := unix.Unlinkat(d.fd, name, 0); e != nil {
		return e
	}
	return unix.Fsync(d.fd)
}
func (d platformDir) move(from, to string, replace bool) error {
	if !replace {
		var st unix.Stat_t
		if unix.Fstatat(d.fd, to, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return errUnsafe
		}
	}
	if e := unix.Renameat(d.fd, from, d.fd, to); e != nil {
		return e
	}
	return unix.Fsync(d.fd)
}

// An independent, fsynced copy keeps the previous slot available across
// the one atomic replacement of the live pathname.
func (s *StateStore) publish(j *Journal) error {
	if e := s.copyImage(live, live+".old", j.Previous.Digest); e != nil {
		return e
	}
	return s.move(live+".new", live, true)
}
func (s *StateStore) restore(j *Journal) error {
	return s.move(live+".old", live, true)
}
func (s *StateStore) oldMatches(im image, j *Journal) bool { return im.Digest == j.Previous.Digest }
