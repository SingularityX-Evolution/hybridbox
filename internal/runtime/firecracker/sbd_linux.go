//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/sbd"
)

// Create a temporary private node in the verified jail. Never change the
// permissions of the host device, nor follow a path supplied by the VMM.
func (h *Helper) putDataDrive(ctx context.Context, r fcRecord, path string) (err error) {
	var source unix.Stat_t
	if err = unix.Lstat(path, &source); err != nil {
		return err
	}
	if source.Mode&unix.S_IFMT != unix.S_IFBLK || unix.Major(source.Rdev) != 43 {
		return sbd.ErrRange
	}
	dir, err := unix.Open(h.root(r), unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	const name = "sbd-data"
	if err = unix.Mknodat(dir, name, unix.S_IFBLK|0600, int(source.Rdev)); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Unlinkat(dir, name, 0)) }()
	fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var node unix.Stat_t
	if unix.Fstat(fd, &node) != nil || node.Mode&unix.S_IFMT != unix.S_IFBLK || node.Rdev != source.Rdev || node.Nlink != 1 {
		return sbd.ErrRange
	}
	if err = unix.Fchownat(fd, "", h.Config.UID, h.Config.GID, unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	call := h.dataCall()
	return API(ctx, filepath.Join(h.root(r), "api.sock"), "PUT", call.path, call.body, nil)
}

// ServeDataDrive runs only in the private root child. Descriptor 3 holds
// the session lock and descriptor 4 pins the verified VMM proc directory.
func ServeDataDrive(ctx context.Context) (err error) {
	lock, proc := os.NewFile(3, "owner"), os.NewFile(4, "vmm")
	defer lock.Close()
	defer proc.Close()
	var in driveInput
	if err = json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		return err
	}
	h := Helper{Config: in.Config}
	if err = h.validateConfig(); err != nil {
		return err
	}
	r, err := h.read(in.ID)
	if err != nil {
		return err
	}
	marker := h.dataState(r) + ".result"
	defer func() {
		result := "stopped"
		if err != nil {
			result = "failed"
		}
		err = errors.Join(err, runtimeutil.AtomicWrite(marker, []byte(result), 0600))
	}()
	policy, enabled, err := h.drivePolicy(r)
	if err != nil || !enabled {
		return sbd.ErrRange
	}
	if err = verifyJailProcess(h.procPath(proc), h.root(r), r.Name); err != nil {
		return err
	}
	// The local backend and WAL belong exclusively to this instance. No
	// network lease authority or automatic remote takeover is implied.
	dir := filepath.Join(h.dir(in.ID), "sbd")
	wal := filepath.Join(dir, "wal")
	if err = os.MkdirAll(wal, 0700); err != nil {
		return err
	}
	b, err := sbd.NewDirectoryBackend(filepath.Join(dir, "objects"))
	if err != nil {
		return err
	}
	if err = SecurePath(wal); err != nil {
		return err
	}
	if err = SecurePath(filepath.Join(dir, "objects")); err != nil {
		return err
	}
	for _, name := range []string{dir, h.dir(in.ID)} {
		f, e := os.Open(name)
		if e != nil {
			return e
		}
		if e = errors.Join(f.Sync(), f.Close()); e != nil {
			return e
		}
	}
	_, err = b.Current(ctx, in.ID)
	create := errors.Is(err, os.ErrNotExist)
	if err != nil && !create {
		return err
	}
	const ttl = 30 * time.Second
	f := sbd.NewLeaseFence(1, ttl)
	defer f.Revoke()
	v, err := sbd.Open(ctx, sbd.Options{Backend: b, Directory: wal, VolumeID: in.ID, WriterEpoch: 1, Size: policy.Size, Create: create, Fence: f})
	if err != nil {
		return err
	}
	return runDrive(ctx, v, policy.SealOnStop, func() (dataDevice, error) {
		return sbd.AttachKernel(ctx, v, sbd.KernelConfig{Slots: policy.Slots})
	}, func(dev dataDevice) error {
		if e := h.putDataDrive(ctx, r, dev.Path()); e != nil {
			return e
		}
		if e := runtimeutil.AtomicWrite(marker, []byte("ready "+strconv.Itoa(in.PID)), 0600); e != nil {
			return e
		}
		stopping, cancel := context.WithCancel(ctx)
		exited := make(chan error, 1)
		joined := make(chan struct{})
		go func() { defer close(joined); exited <- h.waitForExit(stopping, proc) }()
		defer func() { cancel(); <-joined }()
		tick := time.NewTicker(ttl / 3)
		defer tick.Stop()
		for {
			select {
			case e := <-exited:
				return e
			case <-ctx.Done():
				return ctx.Err()
			case <-dev.Done():
				return errors.New("SBD device lost")
			case <-tick.C:
				m, e := b.Current(ctx, in.ID)
				if e != nil || m.WriterEpoch != 1 || f.Renew(1, ttl) != nil {
					return sbd.ErrFenced
				}
			}
		}
	})
}
