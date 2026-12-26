package guest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

var errSSHAccess = errors.New("isolated SSH identity or filesystem check failed")

func sshDirectory(parent int, name string, mode uint32, gid int, create bool) (int, error) {
	made := false
	if create {
		err := unix.Mkdirat(parent, name, 0700)
		if err != nil && err != unix.EEXIST {
			return -1, err
		}
		made = err == nil
	}
	fd, e := unix.Openat(parent, name, unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_RDONLY, 0)
	if e != nil {
		return -1, e
	}
	var st unix.Stat_t
	if made && (unix.Fchown(fd, 0, gid) != nil || unix.Fchmod(fd, mode) != nil || unix.Fsync(parent) != nil) ||
		unix.Fstat(fd, &st) != nil || st.Uid != 0 || int(st.Gid) != gid || st.Mode&07777 != mode {
		unix.Close(fd)
		return -1, errSSHAccess
	}
	return fd, nil
}

func sshFile(dir int, name string, mode uint32, gid int) ([]byte, error) {
	fd, e := unix.Openat(dir, name, unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Nlink != 1 || int(st.Gid) != gid || st.Mode != unix.S_IFREG|mode || st.Size > 8192 {
		return nil, errSSHAccess
	}
	return io.ReadAll(io.LimitReader(f, 8193))
}

func sshWrite(dir int, name string, mode uint32, gid int, data []byte) error {
	if old, e := sshFile(dir, name, mode, gid); e == nil && bytes.Equal(old, data) {
		return nil
	} else if e != nil && e != unix.ENOENT {
		return e
	}
	temp := protocol.NewID("tmp")
	fd, e := unix.Openat(dir, temp, unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer unix.Unlinkat(dir, temp, 0)
	f := os.NewFile(uintptr(fd), temp)
	_, e = f.Write(data)
	if errors.Join(e, f.Chown(0, gid), f.Chmod(os.FileMode(mode)), f.Sync(), f.Close()) != nil {
		return errSSHAccess
	}
	if unix.Renameat(dir, temp, dir, name) != nil || unix.Fsync(dir) != nil {
		return errSSHAccess
	}
	got, e := sshFile(dir, name, mode, gid)
	if e != nil || !bytes.Equal(got, data) {
		return errSSHAccess
	}
	return nil
}

func sshProjection(p protocol.SSHProjection, apply bool) (string, error) {
	if os.Geteuid() != 0 || !protocol.ValidID(p.SandboxID) || !protocol.ValidID(p.Slot) || !strings.HasPrefix(p.Slot, "slot-") || p.Revision < 1 || p.BootID == "" || len(p.Digest) != 64 {
		return "", errSSHAccess
	}
	for path, want := range map[string]string{"/etc/hybridbox/sandbox-id": p.SandboxID, "/proc/sys/kernel/random/boot_id": p.BootID} {
		data, e := os.ReadFile(path)
		if e != nil || strings.TrimSpace(string(data)) != want {
			return "", errSSHAccess
		}
	}
	sbx, e := user.Lookup("sbx")
	if e != nil {
		return "", e
	}
	gid, e := strconv.Atoi(sbx.Gid)
	if e != nil || gid <= 0 {
		return "", errSSHAccess
	}
	run, e := unix.Open("/run", unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", e
	}
	defer unix.Close(run)
	root, e := sshDirectory(run, "hbx-ssh", 0711, 0, apply)
	if e != nil {
		return "", e
	}
	defer unix.Close(root)
	if e = unix.Flock(root, unix.LOCK_EX); e != nil {
		return "", e
	}
	slot, e := sshDirectory(root, p.Slot, 0750, gid, apply)
	if e != nil {
		return "", e
	}
	defer unix.Close(slot)
	rev := strconv.FormatInt(p.Revision, 10)
	marker := []byte(rev + " " + p.Digest)
	raw, e := sshFile(slot, "current", 0600, 0)
	if e != nil && (!apply || e != unix.ENOENT) {
		return "", e
	}
	var old int64
	if e == nil {
		parts := strings.Fields(string(raw))
		if len(parts) != 2 {
			return "", errSSHAccess
		}
		old, e = strconv.ParseInt(parts[0], 10, 64)
		if e != nil || old < 1 || old > p.Revision || ((!apply || old == p.Revision) && !bytes.Equal(raw, marker)) {
			return "", errSSHAccess
		}
	}
	path := filepath.Join("/run/hbx-ssh", p.Slot, rev)
	if apply {
		if e = validateSSHKeys(p.Keys, p.Digest); e != nil {
			return "", e
		}
		// Retire the previous directory before committing the new watermark.
		// A crash leaves the slot inaccessible until the next reconciliation.
		if old > 0 && old != p.Revision {
			name := strconv.FormatInt(old, 10)
			d, err := sshDirectory(slot, name, 0750, gid, false)
			if err == nil {
				for _, file := range []string{"authorized_keys", "sshd_config"} {
					if err = unix.Unlinkat(d, file, 0); err != nil && err != unix.ENOENT {
						unix.Close(d)
						return "", err
					}
				}
				unix.Close(d)
				if err = unix.Unlinkat(slot, name, unix.AT_REMOVEDIR); err != nil {
					return "", err
				}
			} else if err != unix.ENOENT {
				return "", err
			}
		}
		if len(p.Keys) > 0 {
			d, e := sshDirectory(slot, rev, 0750, gid, true)
			if e != nil {
				return "", e
			}
			defer unix.Close(d)
			if e = sshWrite(d, "authorized_keys", 0640, gid, []byte(strings.Join(p.Keys, "\n")+"\n")); e != nil {
				return "", e
			}
			if e = sshWrite(d, "sshd_config", 0600, 0, sshConfig(path)); e != nil {
				return "", e
			}
		}
		return "", sshWrite(slot, "current", 0600, 0, marker)
	}
	d, e := sshDirectory(slot, rev, 0750, gid, false)
	if e != nil {
		return "", e
	}
	defer unix.Close(d)
	data, e := sshFile(d, "authorized_keys", 0640, gid)
	if e != nil || len(data) == 0 || validateSSHKeys(strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"), p.Digest) != nil {
		return "", errSSHAccess
	}
	cfg, e := sshFile(d, "sshd_config", 0600, 0)
	if e != nil || !bytes.Equal(cfg, sshConfig(path)) {
		return "", errSSHAccess
	}
	sshd, e := sshDirectory(run, "sshd", 0755, 0, true)
	if e != nil {
		return "", e
	}
	unix.Close(sshd)
	return path + "/sshd_config", nil
}

func applySSHKeys(req Request) Reply {
	if req.SSHKeys == nil || req.BootID != req.SSHKeys.BootID {
		return Reply{Error: "invalid SSH operation"}
	}
	p := *req.SSHKeys
	if _, e := sshProjection(p, true); e != nil {
		return Reply{Error: "SSH projection rejected"}
	}
	p.Keys = nil
	return Reply{SSHState: &p}
}

// OpenSSH inetd mode needs a real connected socket on fd 0 and 1.
func sshPair(ctx context.Context) (net.Conn, *os.File, error) {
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
	return client, f, nil
}

func ServeSSH(ctx context.Context, in io.Reader, out io.Writer) error {
	var n uint32
	if binary.Read(in, binary.BigEndian, &n) != nil || n == 0 || n > 4096 {
		return errSSHAccess
	}
	buf := make([]byte, n)
	if _, e := io.ReadFull(in, buf); e != nil {
		return e
	}
	var q protocol.SSHServe
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.Version != 1 || q.Profile != protocol.SSHShell || len(q.Projection.Keys) != 0 {
		return errSSHAccess
	}
	path, e := sshProjection(q.Projection, false)
	if e != nil {
		return e
	}
	raw, e := os.ReadFile("/etc/ssh/ssh_host_ed25519_key")
	if e != nil {
		return e
	}
	signer, e := ssh.ParsePrivateKey(raw)
	if e != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(signer.PublicKey()) != q.HostKeySHA256 {
		return errSSHAccess
	}
	if e = exec.CommandContext(ctx, "/usr/sbin/sshd", "-t", "-f", path).Run(); e != nil {
		return errSSHAccess
	}
	conn, f, e := sshPair(ctx)
	if e != nil {
		return e
	}
	defer conn.Close()
	cmd := exec.Command("/usr/sbin/sshd", "-i", "-f", path)
	cmd.Stdin = f
	cmd.Stdout = f
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	e = cmd.Start()
	f.Close()
	if e != nil {
		return e
	}
	defer func() { _ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL); _ = cmd.Wait() }()
	if _, e = out.Write([]byte{1}); e != nil {
		return e
	}
	done := make(chan error, 2)
	go func() { _, err := io.Copy(conn, in); _ = conn.(*net.TCPConn).CloseWrite(); done <- err }()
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
