//go:build !windows

package websso

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Pin every directory component, including the key's parents. Never follow a
// symlink, or reopen the snapshot directory by name for subsequent commits.
func storeDir(path string, create bool) (*os.File, error) {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || path == "/" {
		return nil, errStore
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/") {
		if part == "" {
			continue
		}
		child, err := unix.Openat(fd, part, flags, 0)
		if create && errors.Is(err, unix.ENOENT) && unix.Mkdirat(fd, part, 0700) == nil {
			child, err = unix.Openat(fd, part, flags, 0)
		}
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = child
	}
	return os.NewFile(uintptr(fd), filepath.Dir(path)), nil
}

func readPrivate(dir *os.File, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 ||
		stat.Nlink != 1 || stat.Size <= 0 || stat.Size > limit {
		return nil, errStore
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != stat.Size {
		return nil, errStore
	}
	return data, nil
}

func openStore(path, keyPath string) (*sessionStore, []byte, []byte, error) {
	keys, err := storeDir(keyPath, false)
	if err != nil {
		return nil, nil, nil, err
	}
	defer keys.Close()
	key, err := readPrivate(keys, filepath.Base(keyPath), 32)
	if err != nil || len(key) != 32 {
		return nil, nil, nil, errStore
	}
	dir, err := storeDir(path, true)
	if err != nil {
		return nil, nil, nil, err
	}
	// One gateway per directory. This also excludes two independent
	// processes from refreshing the same rotating grant during a hot swap.
	var stat unix.Stat_t
	fd := int(dir.Fd())
	if unix.Fstat(fd, &stat) != nil || stat.Mode&0777 != 0700 || int(stat.Uid) != os.Geteuid() ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		dir.Close()
		return nil, nil, nil, errStore
	}
	name := filepath.Base(path)
	sealed, err := readPrivate(dir, name, maxStoreBytes)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		dir.Close()
		return nil, nil, nil, err
	}
	return &sessionStore{dir: dir, name: name}, key, sealed, nil
}

func (st *sessionStore) checkPath() error {
	dir := int(st.dir.Fd())
	var stat unix.Stat_t
	if err := unix.Fstatat(dir, st.name, &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) &&
		(err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 || stat.Nlink != 1) {
		return errStore
	}
	return nil
}

func (st *sessionStore) write(data []byte) error {
	if err := st.checkPath(); err != nil {
		return err
	}
	dir := int(st.dir.Fd())
	tmp := ".session-" + random()
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer unix.Unlinkat(dir, tmp, 0)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errStore
	}
	if err := unix.Renameat(dir, tmp, dir, st.name); err != nil {
		return err
	}
	return st.dir.Sync()
}

// If a revocation or a one-time rotation cannot be committed, a restart
// must not silently fall back to replaying the previous snapshot.
func (st *sessionStore) discard() error {
	if err := st.checkPath(); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(st.dir.Fd()), st.name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return st.dir.Sync()
}
