//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// Create a temporary private node in the verified jail. Never change the
// permissions of the host device, nor follow a path supplied by the VMM.
func (h *Helper) putDataDrive(ctx context.Context, r fcRecord, dev dataDevice) (err error) {
	wantRdev := dev.Rdev()
	var source unix.Stat_t
	if err = unix.Lstat(dev.Path(), &source); err != nil {
		return err
	}
	if source.Mode&unix.S_IFMT != unix.S_IFBLK || !matchesNBD(unix.Major(wantRdev), wantRdev, uint64(source.Rdev)) {
		return bds.ErrRange
	}
	dir, err := unix.Open(h.root(r), unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	const name = "bds-data"
	if err = unix.Mknodat(dir, name, unix.S_IFBLK|0600, int(wantRdev)); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Unlinkat(dir, name, 0)) }()
	fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var node unix.Stat_t
	if unix.Fstat(fd, &node) != nil || node.Mode&unix.S_IFMT != unix.S_IFBLK || uint64(node.Rdev) != wantRdev || node.Nlink != 1 {
		return bds.ErrRange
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
	binary := os.NewFile(5, "helper")
	if binary == nil {
		return bds.ErrRange
	}
	if err = binary.Close(); err != nil {
		return err
	}
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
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
	return h.withDriveOwner(r, lock, proc, func(policy BDSDrive, marker string) error {
		return h.serveDrive(ctx, r, in, proc, policy, marker)
	})
}

func (h *Helper) serveDrive(ctx context.Context, r fcRecord, in driveInput, proc *os.File, policy BDSDrive, marker string) error {
	if r.Sandbox.VolumeID != "" {
		remote, err := connectDrive(in, r.Sandbox)
		if err != nil {
			return err
		}
		if err = runtimeutil.AtomicJSON(h.dataState(r)+".layout", remote.layout); err != nil {
			remote.Close()
			return err
		}
		return runDrive(ctx, remote, policy,
			func() error { return writeDriveMarker(marker, "sealing") },
			func() (dataDevice, error) {
				if err := writeDriveMarker(h.dataState(r)+".slot", "attaching"); err != nil {
					return nil, err
				}
				return remote.attach(ctx, policy)
			},
			func(dev dataDevice) error { return h.serveDevice(ctx, r, in, proc, marker, dev, nil) })
	}
	// The local backend and WAL belong exclusively to this instance. No
	// network lease authority or automatic remote takeover is implied.
	dir := filepath.Join(h.dir(in.ID), "bds")
	wal := filepath.Join(dir, "wal")
	if err := os.MkdirAll(wal, 0700); err != nil {
		return err
	}
	b, err := bds.NewDirectoryBackend(filepath.Join(dir, "objects"))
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
	f := bds.NewLeaseFence(1, ttl)
	defer f.Revoke()
	// The local-only disk and its WAL share a failure domain. Shipping a
	// second copy here would consume scratch space without surviving host loss.
	v, err := bds.Open(ctx, bds.Options{Backend: b, Directory: wal, VolumeID: in.ID, WriterEpoch: 1, Size: policy.Size, Create: create, Fence: f,
		MicroSegmentInterval: new(time.Duration)})
	if err != nil {
		return err
	}
	return runDrive(ctx, v, policy, func() error {
		// Only this directory-backed worker owns the local lease. Remote
		// sessions must continue renewing with their authority during Seal.
		if err := f.Renew(1, policy.sealBudget()+time.Second); err != nil {
			return err
		}
		return writeDriveMarker(marker, "sealing")
	}, func() (dataDevice, error) {
		return bds.AttachKernel(ctx, v, bds.KernelConfig{Slots: policy.Slots})
	}, func(dev dataDevice) error {
		return h.serveDevice(ctx, r, in, proc, marker, dev, func() error {
			m, e := b.Current(ctx, in.ID)
			if e != nil || m.WriterEpoch != 1 || f.Renew(1, ttl) != nil {
				return bds.ErrFenced
			}
			return nil
		})
	})
}

func (h *Helper) serveDevice(ctx context.Context, r fcRecord, in driveInput, proc *os.File, marker string, dev dataDevice, renew func() error) error {
	if r.Sandbox.VolumeID != "" {
		if err := recordDriveSlot(marker, dev); err != nil {
			return err
		}
	}
	if e := h.putDataDrive(ctx, r, dev); e != nil {
		return e
	}
	if e := writeDriveMarker(marker, "ready "+strconv.Itoa(in.PID)); e != nil {
		return e
	}
	stopping, cancel := context.WithCancel(ctx)
	exited := make(chan error, 1)
	joined := make(chan struct{})
	go func() { defer close(joined); exited <- h.waitForExit(stopping, proc) }()
	defer func() { cancel(); <-joined }()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case e := <-exited:
			return e
		case <-ctx.Done():
			return ctx.Err()
		case <-dev.Done():
			return errors.New("BDS device lost")
		case <-tick.C:
			if renew != nil {
				if err := renew(); err != nil {
					return err
				}
			}
		}
	}
}
