package guest

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"golang.org/x/sys/unix"
)

const blankMarker = "/run/hybridbox-blank"

func blankWorkspace() bool {
	var st unix.Statfs_t
	dir, err := os.Lstat("/workspace")
	if err != nil || !dir.IsDir() || dir.Sys().(*syscall.Stat_t).Uid != guestUID || dir.Sys().(*syscall.Stat_t).Gid != guestGID || unix.Statfs("/workspace", &st) != nil || st.Type != unix.EXT4_SUPER_MAGIC {
		return false
	}
	root, err := os.Stat("/")
	if err != nil || dir.Sys().(*syscall.Stat_t).Dev == root.Sys().(*syscall.Stat_t).Dev {
		return false
	}
	for _, path := range []string{"/workspace", "/data", "/run/sbx-secrets", "/run/sbx-mounts"} {
		files, err := os.ReadDir(path)
		if err != nil && !(path != "/workspace" && errors.Is(err, os.ErrNotExist)) {
			return false
		}
		for _, f := range files {
			if path != "/workspace" || f.Name() != "lost+found" || !f.IsDir() {
				return false
			}
			if sub, err := os.ReadDir("/workspace/lost+found"); err != nil || len(sub) > 0 {
				return false
			}
		}
	}
	return true
}

func claimWarmVM(ctx context.Context, q Request) Reply {
	denied := Reply{Error: "warm claim rejected"}
	c := q.WarmClaim
	if c == nil || os.Geteuid() != 0 || os.Getenv("SUDO_UID") != "1000" || !protocol.ValidID(c.SandboxID) || len(c.Entropy) != 64 || runtimeutil.WarmKey(c.AuthorizedKey) == "" || !runtimeutil.WarmBootID.MatchString(q.BootID) {
		return denied
	}
	const identity = "/etc/hybridbox/sandbox-id"
	const host = "/etc/ssh/ssh_host_ed25519_key"
	const keys = "/home/sbx/.ssh/authorized_keys"
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != q.BootID {
		return denied
	}
	if _, err = os.Lstat(identity); !errors.Is(err, os.ErrNotExist) {
		return denied
	}
	marker, err := os.Lstat(blankMarker)
	if err != nil || !marker.Mode().IsRegular() || marker.Sys().(*syscall.Stat_t).Uid != 0 || !blankWorkspace() {
		return denied
	}
	old, err := os.ReadFile(keys)
	if err != nil || runtimeutil.WarmKey(string(old)) == "" || runtimeutil.WarmKey(string(old)) == runtimeutil.WarmKey(c.AuthorizedKey) {
		return denied
	}
	// The rename consumes the sole authorization before any mutation. Even a
	// partial failure is terminal. Only the host can provision a new blank.
	if os.Rename(blankMarker, blankMarker+".consumed") != nil {
		return denied
	}
	// Mix independent node entropy into the kernel pool and request a CRNG
	// reseed before asking OpenSSH to generate the guest-only private key.
	rng, err := os.OpenFile("/dev/urandom", os.O_WRONLY, 0)
	if err != nil {
		return denied
	}
	_, err = rng.Write(append(c.Entropy, randBytes()...))
	if err == nil {
		err = unix.IoctlSetInt(int(rng.Fd()), unix.RNDRESEEDCRNG, 0)
	}
	rng.Close()
	if err != nil {
		return denied
	}
	tmp, err := os.MkdirTemp("/etc/ssh", ".rotate-")
	if err != nil {
		return denied
	}
	defer os.RemoveAll(tmp)
	if exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", tmp+"/key").Run() != nil {
		return denied
	}
	pub, err := os.ReadFile(tmp + "/key.pub")
	if err != nil || runtimeutil.WarmKey(string(pub)) == "" {
		return denied
	}
	if os.Rename(tmp+"/key", host) != nil || os.Rename(tmp+"/key.pub", host+".pub") != nil {
		return denied
	}
	if replaceWarmFile(identity, c.SandboxID+"\n", 0644, 0) != nil || replaceWarmFile(keys, runtimeutil.WarmKey(c.AuthorizedKey)+"\n", 0600, guestUID) != nil {
		return denied
	}
	for _, name := range []string{"host_key", "host_key.pub", "authorized_keys"} {
		if err = os.Remove("/run/hybridbox-seed/" + name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return denied
		}
	}
	// replaceWarmFile synced the identity and authorized keys before rename.
	// Persist the generated pair and every rename before sshd can accept a
	// tenant connection, even if the host immediately force-stops the VM.
	for _, path := range []string{host, host + ".pub", filepath.Dir(host), filepath.Dir(identity), filepath.Dir(keys)} {
		f, err := os.Open(path)
		if err != nil || errors.Join(f.Sync(), f.Close()) != nil {
			return denied
		}
	}
	if exec.CommandContext(ctx, "/usr/bin/systemctl", "reload", "ssh.service").Run() != nil {
		return denied
	}
	return Reply{BootID: q.BootID, SandboxID: c.SandboxID, HostKey: runtimeutil.WarmKey(string(pub))}
}
func randBytes() []byte { b := make([]byte, 64); rand.Read(b); return b }

func replaceWarmFile(path, value string, mode os.FileMode, uid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".claim-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(value)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Chown(uid, uid)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
