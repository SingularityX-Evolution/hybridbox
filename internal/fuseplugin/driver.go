// Package fuseplugin executes typed FUSE adapters without exposing credentials
// in process arguments or shell commands.
package fuseplugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ErrCredentialCleanup is reported independently of the launch outcome.
var ErrCredentialCleanup = Diagnostic(protocol.StorageMountFailed, "temporary credential cleanup incomplete")

type Driver struct {
	Name       string
	Binary     string
	RuntimeDir string
	MountRoot  string
	FuseDevice string
	LookPath   func(string) (string, error)
	// Command optionally scopes a launch to a guest service with private DNS.
	Command func(context.Context, string, string, []string) *exec.Cmd

	mu      sync.Mutex
	mounted map[string]bool
	claims  map[string]bool
}

func Diagnostic(code, message string) error {
	return &protocol.StorageDiagnostic{Code: code, Message: message}
}

func regularPlugin(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 && st.Mode().Perm()&0022 == 0
}

func (d *Driver) Installed() bool { return regularPlugin(d.Binary) }

func (d *Driver) Preflight() error {
	if !d.Installed() {
		return Diagnostic(protocol.StoragePluginNotInstalled, fmt.Sprintf("storage plugin %q is not installed on this node; install the storage plugin or run without FUSE mounts", d.Name))
	}
	info, err := os.Stat(d.FuseDevice)
	if err != nil || info.IsDir() {
		return Diagnostic(protocol.FuseUnavailable, "FUSE device is unavailable")
	}
	return nil
}

func secretValue(secrets map[string]map[string]string, ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	document, ok := secrets[ref]
	if !ok {
		return "", errors.New("storage secret document unavailable")
	}
	value, ok := document["VALUE"]
	if !ok || value == "" || len(document) != 1 || len(value) > protocol.MaxStorageSecretValue || strings.ContainsRune(value, 0) {
		return "", errors.New("invalid storage secret document")
	}
	return value, nil
}

func writeSecret(dir, name, value string) (*os.File, error) {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errors.New("cannot stage storage credential")
	}
	if _, err := io.WriteString(f, value); err != nil || f.Chmod(0600) != nil {
		_ = f.Truncate(0)
		_ = f.Close()
		return nil, errors.New("cannot stage storage credential")
	}
	return f, nil
}

func (d *Driver) prepareTarget(target string) (string, error) {
	if err := protocol.ValidateStorageMountTarget(target); err != nil {
		return "", Diagnostic(protocol.InvalidMountTarget, err.Error())
	}
	if d.MountRoot == "" || !filepath.IsAbs(d.MountRoot) || filepath.Clean(d.MountRoot) != d.MountRoot {
		return "", errors.New("invalid storage mount root")
	}
	if err := os.MkdirAll(d.MountRoot, 0755); err != nil {
		return "", errors.New("storage mount root unavailable")
	}
	rootInfo, err := os.Lstat(d.MountRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("storage mount root is unsafe")
	}
	actual := filepath.Join(d.MountRoot, strings.TrimPrefix(target, "/data/"))
	if info, err := os.Lstat(actual); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", Diagnostic(protocol.InvalidMountTarget, "mount target must not be a symlink or non-directory")
		}
	} else if os.IsNotExist(err) {
		if err := os.Mkdir(actual, 0755); err != nil {
			return "", errors.New("cannot create storage mount target")
		}
	} else {
		return "", errors.New("cannot inspect storage mount target")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mounted[target] || d.claims[target] {
		return "", Diagnostic(protocol.InvalidMountTarget, "duplicate active storage mount")
	}
	if d.claims == nil {
		d.claims = map[string]bool{}
	}
	d.claims[target] = true
	return actual, nil
}

func appendObjectArgs(args []string, endpoint, bucket string) []string {
	if endpoint != "" {
		args = append(args, "--endpoint", endpoint)
	}
	if bucket != "" {
		args = append(args, "--bucket", bucket)
	}
	return args
}

func (d *Driver) Mount(ctx context.Context, p protocol.StorageProfile, mount protocol.Mount, secrets map[string]map[string]string) (retErr error) {
	normalized, err := protocol.NormalizeStorageProfile(p)
	if err != nil {
		return Diagnostic(protocol.InvalidStorageProfile, "invalid typed storage profile")
	}
	p = normalized
	if p.Driver != d.Name {
		return Diagnostic(protocol.InvalidStorageDriver, "storage profile and plugin driver differ")
	}
	if err := d.Preflight(); err != nil {
		return err
	}
	if err := protocol.ValidateStorageProfile(p); err != nil {
		return Diagnostic(protocol.InvalidStorageProfile, "invalid typed storage profile")
	}
	target, err := d.prepareTarget(mount.Target)
	if err != nil {
		return err
	}
	defer func() {
		d.mu.Lock()
		delete(d.claims, mount.Target)
		d.mu.Unlock()
	}()
	if d.RuntimeDir == "" || !filepath.IsAbs(d.RuntimeDir) || filepath.Clean(d.RuntimeDir) != d.RuntimeDir {
		return errors.New("invalid storage runtime directory")
	}
	if err := os.MkdirAll(d.RuntimeDir, 0700); err != nil {
		return errors.New("storage runtime directory unavailable")
	}
	runtimeInfo, err := os.Lstat(d.RuntimeDir)
	if err != nil || !runtimeInfo.IsDir() || runtimeInfo.Mode()&os.ModeSymlink != 0 || runtimeInfo.Mode().Perm()&0077 != 0 {
		return errors.New("storage runtime directory must be private and not a symlink")
	}
	dir, err := os.MkdirTemp(d.RuntimeDir, "mount-")
	if err != nil {
		return errors.New("storage credential directory unavailable")
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			retErr = errors.Join(retErr, ErrCredentialCleanup)
		}
	}()
	if err := os.Chmod(dir, 0700); err != nil {
		return errors.New("storage credential directory unavailable")
	}

	// Only the guest stages Protocol v1 files, under its private /run tree.
	// Keep the original descriptors so a rename cannot redirect cleanup.
	var files []*os.File
	defer func() {
		for _, f := range files {
			truncateErr := f.Truncate(0)
			if err := f.Close(); err != nil || truncateErr != nil {
				retErr = errors.Join(retErr, ErrCredentialCleanup)
			}
		}
	}()
	args := []string{"mount"}
	stage := func(ref, name, flag string) error {
		value, err := secretValue(secrets, ref)
		if err != nil {
			return err
		}
		f, err := writeSecret(dir, name, value)
		if err != nil {
			return err
		}
		files = append(files, f)
		args = append(args, flag, f.Name())
		return nil
	}
	switch d.Name {
	case protocol.StorageDriverLayerFS:
		c := p.LayerFS
		args = append(args, "--store", c.StoreName)
		if err := stage(c.StoreDSNSecretRef, "store-dsn", "--dsn-file"); err != nil {
			return err
		}
		if c.Branch != "" {
			args = append(args, "--branch", c.Branch)
		}
		args = appendObjectArgs(args, c.Endpoint, c.Bucket)
		if c.AccessKeySecretRef != "" {
			if err := stage(c.AccessKeySecretRef, "access-key", "--access-key-file"); err != nil {
				return err
			}
			if err := stage(c.SecretKeySecretRef, "secret-key", "--secret-key-file"); err != nil {
				return err
			}
		}
	case protocol.StorageDriverJuiceFS:
		c := p.JuiceFS
		args = append(args, "--volume", c.VolumeName)
		if err := stage(c.MetaURLSecretRef, "meta-url", "--meta-url-file"); err != nil {
			return err
		}
		if c.StorageType != "" {
			args = append(args, "--storage", c.StorageType)
		}
		args = appendObjectArgs(args, c.Endpoint, c.Bucket)
		if c.AccessKeySecretRef != "" {
			if err := stage(c.AccessKeySecretRef, "access-key", "--access-key-file"); err != nil {
				return err
			}
			if err := stage(c.SecretKeySecretRef, "secret-key", "--secret-key-file"); err != nil {
				return err
			}
		}
	case protocol.StorageDriverSSHFS:
		c := p.SSHFS
		args = append(args, "--host", c.Host, "--port", strconv.Itoa(c.Port), "--user", c.User, "--remote-path", c.RemotePath, "--strict-host-key-checking=yes")
		if err := stage(c.PrivateKeySecretRef, "private-key", "--identity-file"); err != nil {
			return err
		}
		if c.KnownHostsSecretRef != "" {
			if err := stage(c.KnownHostsSecretRef, "known-hosts", "--known-hosts-file"); err != nil {
				return err
			}
		} else {
			args = append(args, "--host-key-fingerprint", c.HostKeyFingerprint)
		}
	case protocol.StorageDriverOSSFS:
		c := p.OSSFS
		args = append(args, "--endpoint", c.Endpoint, "--bucket", c.Bucket)
		if c.Region != "" {
			args = append(args, "--region", c.Region)
		}
		if c.Prefix != "" {
			args = append(args, "--prefix", c.Prefix)
		}
		if c.UsePathStyle {
			args = append(args, "--use-path-style")
		}
		if err := stage(c.AccessKeyIDSecretRef, "access-key-id", "--access-key-id-file"); err != nil {
			return err
		}
		if err := stage(c.SecretAccessKeySecretRef, "secret-access-key", "--secret-access-key-file"); err != nil {
			return err
		}
	default:
		return Diagnostic(protocol.InvalidStorageDriver, "unsupported storage driver")
	}
	if mount.ReadOnly || p.ReadOnly {
		args = append(args, "--read-only")
	}
	args = append(args, target)
	if info, err := os.Lstat(target); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Diagnostic(protocol.InvalidMountTarget, "mount target changed before plugin launch")
	}
	var cmd *exec.Cmd
	if d.Command != nil {
		cmd = d.Command(ctx, dir, d.Binary, args)
	} else {
		cmd = exec.CommandContext(ctx, d.Binary, args...)
	}
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + dir}
	if err := runSilent(cmd); err != nil {
		return Diagnostic(protocol.StorageMountFailed, "storage plugin mount failed; plugin output withheld")
	}
	d.mu.Lock()
	if d.mounted == nil {
		d.mounted = map[string]bool{}
	}
	d.mounted[mount.Target] = true
	d.mu.Unlock()
	return nil
}

func (d *Driver) Health(mount protocol.Mount) (bool, error) {
	if err := protocol.ValidateStorageMountTarget(mount.Target); err != nil {
		return false, err
	}
	d.mu.Lock()
	mounted := d.mounted[mount.Target]
	d.mu.Unlock()
	if !mounted {
		return false, Diagnostic(protocol.StorageMountUnavailable, "storage mount is not active")
	}
	info, err := os.Lstat(filepath.Join(d.MountRoot, strings.TrimPrefix(mount.Target, "/data/")))
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0, nil
}

func (d *Driver) Unmount(ctx context.Context, mount protocol.Mount) error {
	if err := protocol.ValidateStorageMountTarget(mount.Target); err != nil {
		return err
	}
	target := filepath.Join(d.MountRoot, strings.TrimPrefix(mount.Target, "/data/"))
	lookPath := d.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	for attempt := 0; attempt < 3; attempt++ {
		for _, name := range []string{"fusermount3", "fusermount", "umount"} {
			if ctx.Err() != nil {
				return Diagnostic(protocol.StorageUnmountFailed, "storage unmount cancelled")
			}
			path, err := lookPath(name)
			if err != nil {
				continue
			}
			flag := "-u"
			if name == "umount" {
				flag = "--"
			}
			cmd := exec.CommandContext(ctx, path, flag, target)
			cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
			if err := runSilent(cmd); err == nil {
				d.mu.Lock()
				delete(d.mounted, mount.Target)
				delete(d.claims, mount.Target)
				d.mu.Unlock()
				if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
					return Diagnostic(protocol.StorageUnmountFailed, "mount directory cleanup failed")
				}
				return nil
			}
		}
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	return Diagnostic(protocol.StorageUnmountFailed, "storage unmount failed after bounded retries")
}

// Direct descriptors avoid copy goroutines waiting for a daemon to close pipes.
func runSilent(cmd *exec.Cmd) error {
	dev, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer dev.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = dev, dev, dev
	cmd.WaitDelay = 2 * time.Second
	return cmd.Run()
}
