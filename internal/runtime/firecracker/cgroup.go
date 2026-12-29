package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Only package tests substitute kernel pseudo-files and process signaling.
// No host configuration or agent request can select these paths.
type kernelAccess struct {
	idleSlot func(int, uint64) (io.Closer, error)
	cgroups  string
	proc     string
	signal   func(*os.File) error
	rmdir    func(string) error
	device   func(string) (string, error)
}

func (h *Helper) cgroupRoot() string {
	if h.kernel.cgroups != "" {
		return h.kernel.cgroups
	}
	return "/sys/fs/cgroup"
}

func checkControllers(root string) error {
	b, err := os.ReadFile(filepath.Join(root, "cgroup.controllers"))
	if err != nil {
		return fmt.Errorf("cgroup v2 required: %w", err)
	}
	for _, name := range []string{"cpu", "memory", "pids", "io"} {
		if !slices.Contains(strings.Fields(string(b)), name) {
			return fmt.Errorf("missing required cgroup v2 controller %s", name)
		}
	}
	return nil
}

func (h *Helper) group(r fcRecord) string {
	return filepath.Join(h.cgroupRoot(), h.Config.CgroupV2.parent(), r.Name)
}

func (h *Helper) ioMax(r fcRecord) (string, error) {
	resolve := blockDevice
	if h.kernel.device != nil {
		resolve = h.kernel.device
	}
	device, err := resolve(filepath.Join(h.root(r), "rootfs.ext4"))
	if err != nil {
		return "", err
	}
	work, err := resolve(filepath.Join(h.root(r), "workspace.ext4"))
	if err != nil || work != device {
		return "", errors.New("work and root drives must share a verifiable block device")
	}
	if r.overlay() {
		extra := []string{"rootfs-delta.ext4"}
		if r.Origin == "" {
			extra = append(extra, "seed.img")
		}
		for _, name := range extra {
			dev, err := resolve(filepath.Join(h.root(r), name))
			if err != nil || dev != device {
				return "", errors.New("overlay drive on unexpected device")
			}
		}
	}
	disk, _ := h.Config.rates()
	return disk.ioMax(device), nil
}

func (disk Rate) ioMax(device string) string {
	return fmt.Sprintf("%s rbps=%d wbps=%d riops=%d wiops=%d", device, disk.BytesPerSecond, disk.BytesPerSecond, disk.OpsPerSecond, disk.OpsPerSecond)
}

// Jailer v1.17 src/jailer/src/env.rs splits --cgroup on every '=' and
// rejects more than one. Install io.max (which requires nested '=') in
// the exact same child before exec. Jailer sets CPU, memory and pids.
func (h *Helper) prepareCgroup(r fcRecord) error {
	line, err := h.ioMax(r)
	if err != nil {
		return err
	}
	dir := h.cgroupRoot()
	for part := range strings.SplitSeq(h.Config.CgroupV2.parent()+"/"+r.Name, "/") {
		if err := checkControllers(dir); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte("+cpu +memory +pids +io"), 0); err != nil {
			return err
		}
		dir = filepath.Join(dir, part)
		if err := os.Mkdir(dir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := SecurePath(dir); err != nil {
			return err
		}
	}
	procs, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil || len(procs) != 0 {
		return errors.New("refusing to reuse an occupied or unverifiable VM cgroup")
	}
	if err := disableSwap(dir); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "io.max"), []byte(line), 0)
}

func disableSwap(dir string) error {
	// Do not create a file when the kernel lacks swap accounting.
	f, err := os.OpenFile(filepath.Join(dir, "memory.swap.max"), os.O_WRONLY|os.O_TRUNC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString("0")
	return errors.Join(err, f.Close())
}

// A real cgroup always exposes cgroup.procs. A missing VM directory is
// normal before first boot and after retirement. Other errors are not
// evidence of an empty group.
func (h *Helper) groupPIDs(r fcRecord) ([]string, error) {
	if !protocol.ValidID(r.Name) {
		return nil, errors.New("invalid VM cgroup name")
	}
	dir := h.group(r)
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !fi.IsDir() {
		return nil, errors.New("cannot verify VM cgroup directory")
	}
	path := filepath.Join(dir, "cgroup.procs")
	if h.kernel.cgroups == "" {
		if err := SecurePath(path); err != nil {
			if errors.Is(err, os.ErrNotExist) && groupGone(dir) {
				return nil, nil
			}
			return nil, fmt.Errorf("cannot trust cgroup.procs: %v", err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if (errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENODEV)) && groupGone(dir) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read cgroup.procs: %v", err)
	}
	return strings.Fields(string(b)), nil
}

// Capacity can race retirement between Lstat and reading cgroup.procs.
// A missing control file inside a surviving group must still fail closed.
func groupGone(dir string) bool {
	_, err := os.Lstat(dir)
	return errors.Is(err, os.ErrNotExist)
}

// Recheck membership before every rmdir. Only a verified empty cgroup
// returning EBUSY is eligible for the bounded kernfs retirement delay.
func (h *Helper) retireGroup(ctx context.Context, r fcRecord) error {
	remove := os.Remove
	if h.kernel.rmdir != nil {
		remove = h.kernel.rmdir
	}
	delays := [...]time.Duration{20, 50, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		pids, err := h.groupPIDs(r)
		if err != nil {
			return err
		}
		if len(pids) != 0 {
			return errors.New("VM cgroup remains populated")
		}
		if pids == nil {
			break
		}
		err = remove(h.group(r))
		if err == nil || errors.Is(err, os.ErrNotExist) {
			break
		}
		if !errors.Is(err, syscall.EBUSY) || attempt == len(delays) {
			return fmt.Errorf("retire VM cgroup %s after %d attempts: %w", r.Name, attempt+1, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delays[attempt] * time.Millisecond):
		}
	}
	if err := os.Remove(h.pidPath(r)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove VMM pid file: %w", err)
	}
	return nil
}

func (h *Helper) verifyCgroup(r fcRecord) error {
	pid, err := h.process(r)
	if err != nil {
		return err
	}
	line, err := h.ioMax(r)
	if err != nil {
		return err
	}
	return verifyGroupFiles(h.group(r), pid, cgroupLimits(r.Sandbox.Resources), line)
}

func verifyGroupFiles(dir string, pid int, limits []string, ioMax string) error {
	b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(pid) {
		return errors.New("VMM cgroup membership mismatch")
	}
	for _, limit := range limits {
		name, want, _ := strings.Cut(limit, "=")
		b, err = os.ReadFile(filepath.Join(dir, name))
		if err != nil || strings.TrimSpace(string(b)) != want {
			return fmt.Errorf("VMM cgroup %s not enforced", name)
		}
	}
	b, err = os.ReadFile(filepath.Join(dir, "memory.swap.max"))
	if !errors.Is(err, os.ErrNotExist) && (err != nil || strings.TrimSpace(string(b)) != "0") {
		return errors.New("VMM cgroup memory.swap.max not enforced")
	}
	b, err = os.ReadFile(filepath.Join(dir, "io.max"))
	if err != nil {
		return err
	}
	want := strings.Fields(ioMax)
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != want[0] {
			continue
		}
		for _, value := range want[1:] {
			if !slices.Contains(fields, value) {
				return errors.New("VMM io.max mismatch")
			}
		}
		return nil
	}
	return errors.New("VMM io.max missing")
}
