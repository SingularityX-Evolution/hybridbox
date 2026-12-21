//go:build !windows

package egress

import (
	"errors"
	"net"
	"os"
	"path/filepath"
)

// validateUnixListener accepts only a private Unix stream socket: an absolute
// path inside a 0700 non-symlink directory, itself a 0600 non-symlink socket.
func validateUnixListener(l net.Listener) error {
	u, ok := l.(*net.UnixListener)
	if !ok || u.Addr().Network() != "unix" {
		return errors.New("supplied proxy listener must be a private Unix stream socket")
	}
	path := u.Addr().String()
	if !filepath.IsAbs(path) {
		return errors.New("Unix proxy socket path must be absolute")
	}
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil || !dir.IsDir() || dir.Mode()&os.ModeSymlink != 0 || dir.Mode().Perm() != 0700 {
		return errors.New("Unix proxy socket requires a private 0700 parent directory")
	}
	st, e := os.Lstat(path)
	if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0600 {
		return errors.New("Unix proxy socket must have mode 0600")
	}
	return nil
}
