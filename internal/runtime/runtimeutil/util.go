// Package runtimeutil contains the small shared host-runtime boundary.
package runtimeutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ToolchainHealth never prints extra fields in the pinned SSH identity probe.
const ToolchainHealth = "; findmnt -rn -M /opt/toolchains -t ext4 -O ro,nodev,nosuid >/dev/null; test -x /opt/toolchains/bin/node"

type Runner interface {
	Run(context.Context, []string, []byte, string, ...string) ([]byte, error)
}
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), env...)
	c.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	b, e := c.Output()
	if e != nil {
		if exit, ok := e.(*exec.ExitError); ok {
			exit.Stderr = stderr.Bytes()
		}
		return b, fmt.Errorf("%s: %w: %s", filepath.Base(name), e, strings.TrimSpace(stderr.String()))
	}
	return b, nil
}
func ShortID(prefix, id string) string {
	h := sha256.Sum256([]byte(id))
	return prefix + hex.EncodeToString(h[:5])
}

// SameMachine excludes observations, mounts, and the locally approved helper
// binary location. Helper upgrades are digest-verified separately; changing the
// image, owner, resources, or isolation policy still conflicts with the VM.
func SameMachine(a, b protocol.Sandbox) bool {
	a.Environment.HelperPath = ""
	b.Environment.HelperPath = ""
	return a.Toolchains == b.Toolchains && a.ID == b.ID && a.Name == b.Name && a.NodeID == b.NodeID &&
		a.Owner == b.Owner && a.Project == b.Project && a.Runtime == b.Runtime &&
		a.Environment == b.Environment && reflect.DeepEqual(a.Resources, b.Resources) &&
		reflect.DeepEqual(a.Capsule, b.Capsule) && a.VolumeID == b.VolumeID && a.VolumeDurability.Normalized() == b.VolumeDurability.Normalized() && a.WorkDiskID == b.WorkDiskID && a.FromSnapshotID == b.FromSnapshotID && a.TrustedLab == b.TrustedLab &&
		reflect.DeepEqual(a.NetworkPolicy, b.NetworkPolicy) && reflect.DeepEqual(a.WorkloadIdentity, b.WorkloadIdentity)
}

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidSHA(s string) bool { return digest.MatchString(s) }
func VerifyFile(path, want string) error {
	if !ValidSHA(want) {
		return errors.New("a lowercase SHA256 digest is required")
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return VerifyOpenFile(f, want)
}

// VerifyOpenFile hashes the same descriptor whose identity the caller checked.
// The caller supplies a newly opened file and retains ownership of it.
func VerifyOpenFile(f *os.File, want string) error {
	if !ValidSHA(want) {
		return errors.New("a lowercase SHA256 digest is required")
	}
	s, e := f.Stat()
	if e != nil {
		return e
	}
	if !s.Mode().IsRegular() {
		return errors.New("image is not a regular file")
	}
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return e
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("image SHA256 mismatch")
	}
	return nil
}
func AtomicJSON(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return AtomicWrite(path, append(b, '\n'), 0600)
}
func AtomicWrite(path string, b []byte, mode os.FileMode) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".write-")
	if e != nil {
		return e
	}
	p := f.Name()
	defer os.Remove(p)
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(p, path)
}

// SyncDir makes a preceding atomic rename durable before acknowledging it.
func SyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func ReadJSON(path string, v any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}

// InitRoot refuses adoption of arbitrary preexisting directories and symlinked roots.
func InitRoot(root, kind string) error {
	if !filepath.IsAbs(root) {
		return errors.New("runtime state directory must be absolute")
	}
	if s, e := os.Lstat(root); e == nil && s.Mode()&os.ModeSymlink != 0 {
		return errors.New("runtime state directory is a symlink")
	}
	marker := filepath.Join(root, ".sbx-owner")
	b, e := os.ReadFile(marker)
	if e == nil {
		if string(b) != kind+"\n" {
			return errors.New("runtime ownership mismatch")
		}
		return nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	entries, e := os.ReadDir(root)
	if e == nil && len(entries) > 0 {
		return errors.New("refusing to adopt nonempty runtime directory")
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e = os.MkdirAll(root, 0700); e != nil {
		return e
	}
	return AtomicWrite(marker, []byte(kind+"\n"), 0600)
}
func Lock(root string) (func(), error) {
	f, e := os.OpenFile(filepath.Join(root, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); e != nil {
		f.Close()
		return nil, e
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func CopyFile(src, dst string) error {
	in, e := os.Open(src)
	if e != nil {
		return e
	}
	defer in.Close()
	out, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = io.Copy(out, in)
	if e == nil {
		e = out.Sync()
	}
	ce := out.Close()
	if e != nil {
		os.Remove(dst)
		return e
	}
	return ce
}
