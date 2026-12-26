//go:build linux || darwin

package guest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var errSSHAccess = errors.New("isolated SSH identity or filesystem check failed")

// OpenSSH inetd mode needs a real connected socket on fd 0 and 1.
func sshPair(ctx context.Context) (*net.TCPConn, *os.File, error) {
	ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return nil, nil, e
	}
	defer ln.Close()
	client, e := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", ln.Addr().String())
	if e != nil {
		return nil, nil, e
	}
	_ = ln.SetDeadline(time.Now().Add(time.Second))
	peer, e := ln.AcceptTCP()
	ln.Close()
	if e != nil {
		client.Close()
		return nil, nil, e
	}
	defer peer.Close()
	if peer.RemoteAddr().String() != client.LocalAddr().String() {
		client.Close()
		return nil, nil, errSSHAccess
	}
	f, e := peer.File()
	if e != nil {
		client.Close()
		return nil, nil, e
	}
	return client.(*net.TCPConn), f, nil
}

// A clean input EOF is only a TCP half-close. Keep sshd alive for its final
// output and exit status. The caller closes conn and reaps sshd on return.
func bridgeSSH(ctx context.Context, conn *net.TCPConn, in io.Reader, out io.Writer) error {
	done := make(chan error, 2)
	go func() {
		if _, err := io.Copy(conn, in); err != nil {
			done <- err
			return
		}
		if err := conn.CloseWrite(); err != nil {
			done <- err
		}
	}()
	go func() { _, err := io.Copy(out, conn); done <- err }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		if err != nil {
			return fmt.Errorf("SSH bridge: %w", err)
		}
		return nil
	}
}

// dir is the caller's already validated, locked revision directory. Take
// ownership of its descriptor. Readdirnames avoids path-based stat calls and
// includes orphaned temporary files left behind when an sshWrite was killed.
func retireSSHRevision(slot int, name string, dir *os.File) error {
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	fd := int(dir.Fd())
	for _, entry := range names {
		var st unix.Stat_t
		if err = unix.Fstatat(fd, entry, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("unexpected non-regular SSH projection entry")
		}
	}
	for _, entry := range names {
		if err = unix.Unlinkat(fd, entry, 0); err != nil && err != unix.ENOENT {
			return err
		}
	}
	if err = unix.Unlinkat(slot, name, unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return unix.Fsync(slot)
}
