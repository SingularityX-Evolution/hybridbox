package firecracker

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func (h *Helper) limits() protocol.NodeLimits {
	if h.Config.Limits != nil {
		l := *h.Config.Limits
		l.MaxVMs = min(l.MaxVMs, h.Config.MaxVMs)
		return l
	}
	l := protocol.DefaultNodeLimits()
	l.MaxVCPU = 1024
	l.MaxMemoryMiB = 16 * 1024 * 1024
	l.MaxVMs = h.Config.MaxVMs
	l.MinFreeDiskGiB = 1
	return l
}

func (h *Helper) vmLimits() protocol.VMLimits {
	l := h.limits()
	// Firecracker v1.17's machine-config API supports at most 32 vCPUs.
	return h.Config.VMLimits.Intersect(l.VMLimits).Intersect(protocol.VMLimits{
		MaxVCPUPerVM: min(32, l.MaxVCPU), MaxMemoryMiBPerVM: l.MaxMemoryMiB, MaxDiskGiBPerVM: l.MaxDiskGiB,
	})
}

// Call after restrict so the returned limits match host admission.
func (h *Helper) effectiveLimits() *protocol.NodeLimits {
	limits := h.limits()
	limits.VMLimits = h.vmLimits()
	return &limits
}

func (h *Helper) restrict(q Request) error {
	if q.Limits != nil {
		if err := q.Limits.Validate(); err != nil {
			return err
		}
		l := h.limits()
		l.MaxVCPU = min(l.MaxVCPU, q.Limits.MaxVCPU)
		l.MaxMemoryMiB = min(l.MaxMemoryMiB, q.Limits.MaxMemoryMiB)
		l.MaxDiskGiB = min(l.MaxDiskGiB, q.Limits.MaxDiskGiB)
		l.MinFreeDiskGiB = max(l.MinFreeDiskGiB, q.Limits.MinFreeDiskGiB)
		l.MaxVMs = min(l.MaxVMs, q.Limits.MaxVMs)
		l.VMLimits = l.VMLimits.Intersect(q.Limits.VMLimits)
		h.Config.Limits = &l
	}
	if q.VMLimits != nil {
		if err := q.VMLimits.Validate(); err != nil {
			return err
		}
		h.Config.VMLimits = h.Config.VMLimits.Intersect(*q.VMLimits)
	}
	return nil
}

func (h *Helper) capacity(exclude string) (protocol.NodeCapacity, error) {
	return h.measureCapacity(exclude, false)
}
func (h *Helper) measureCapacity(exclude string, tenant bool) (protocol.NodeCapacity, error) {
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return protocol.NodeCapacity{}, err
	}
	defer unlock()
	return h.measureLocked(exclude, tenant)
}

func (h *Helper) measureLocked(exclude string, tenant bool) (protocol.NodeCapacity, error) {
	c, err := runtimeutil.HostCapacity(runtimeutil.ExistingCapacityPath(h.Config.StateDir))
	if err != nil {
		return c, err
	}
	entries, err := os.ReadDir(filepath.Join(h.Config.StateDir, "instances"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	// Resolve outstanding workspace reservations against the same directory
	// listing used for committed bytes. A concurrent .partial rename can then
	// never charge the same workspace twice or leave it unaccounted for.
	pendingWork := make(map[string]int64)
	for _, entry := range entries {
		r, err := h.read(entry.Name())
		if err != nil {
			return c, err
		}
		if r.Deleted {
			continue
		}
		missingDelta := r.overlay()
		if missingDelta {
			if info, err := os.Lstat(filepath.Join(h.root(r), "rootfs-delta.ext4")); err == nil && info.Mode().IsRegular() {
				missingDelta = false
				c.CommittedDiskBytes += info.Size()
				c.ManagedDiskBytes += min(info.Size(), allocatedBytes(info))
			} else if !errors.Is(err, os.ErrNotExist) {
				return c, errors.New("invalid root delta")
			}
		}
		if r.Sandbox.ID == exclude {
			continue
		}
		reserved, err := h.launchReserved(r.Sandbox.ID)
		if err != nil {
			return c, err
		}
		if reserved {
			if r.Sandbox.VolumeID == "" {
				pendingWork[r.Sandbox.WorkDiskID+".ext4"] = int64(r.Sandbox.Resources.DiskGiB) * runtimeutil.GiB
			}
			if missingDelta {
				c.ReservedDiskBytes += runtimeutil.GiB
			}
		}
		// Only pool CPU and RAM are reclaimable in tenant reports.
		if tenant && r.Blank {
			continue
		}
		if reserved {
			c.ReservedVMs++
			c.ReservedVCPU += r.Sandbox.Resources.VCPU
			c.ReservedMemoryMiB += r.Sandbox.Resources.MemoryMiB
			continue
		}
		if _, err = h.process(r); err == nil {
			c.RunningVMs++
			c.AllocatedVCPU += r.Sandbox.Resources.VCPU
			c.AllocatedMemoryMiB += r.Sandbox.Resources.MemoryMiB
		} else if !errors.Is(err, os.ErrNotExist) {
			return c, err
		}
	}
	entries, err = os.ReadDir(filepath.Join(h.Config.StateDir, "workdisks"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".ext4" {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return c, errors.New("cannot verify Firecracker workspace capacity")
		}
		delete(pendingWork, entry.Name())
		c.CommittedDiskBytes += info.Size()
		// st_blocks includes shared XFS extents. Never count them as private.
		if _, err = os.Lstat(filepath.Join(h.Config.StateDir, "workdisks", entry.Name()+".shared")); errors.Is(err, os.ErrNotExist) {
			if disk, ok := info.Sys().(*syscall.Stat_t); ok {
				c.ManagedDiskBytes += min(info.Size(), disk.Blocks*512)
			}
		} else if err != nil {
			return c, err
		}
	}
	for _, size := range pendingWork {
		c.ReservedDiskBytes += size
	}
	return c, nil
}

func checkAdmission(limits protocol.NodeLimits, perVM protocol.VMLimits, c protocol.NodeCapacity, r protocol.Resources, additionalDisk int64) error {
	if !perVM.Allows(r) || r.VCPU > 1 && r.VCPU%2 != 0 {
		return errors.New("sandbox exceeds configured Firecracker resource budget or vCPU topology")
	}
	if c.RunningVMs+c.ReservedVMs+1 > limits.MaxVMs ||
		c.AllocatedVCPU+c.ReservedVCPU+r.VCPU > min(c.TotalVCPU, limits.MaxVCPU) ||
		c.AllocatedMemoryMiB+c.ReservedMemoryMiB+r.MemoryMiB > min(c.TotalMemoryMiB, limits.MaxMemoryMiB) {
		return errors.New("target node Firecracker CPU, memory or VM budget reached")
	}
	additionalDisk += c.ReservedDiskBytes
	if c.CommittedDiskBytes+additionalDisk > int64(limits.MaxDiskGiB)*runtimeutil.GiB ||
		c.DiskFreeBytes < (int64(limits.MinFreeDiskGiB)+5)*runtimeutil.GiB+max(0, c.CommittedDiskBytes-c.ManagedDiskBytes)+additionalDisk {
		return errors.New("target node Firecracker workspace or free disk budget reached")
	}
	return nil
}

// Caller holds the catalog lock.
func (h *Helper) admit(rec fcRecord) error {
	r := rec.Sandbox
	c, err := h.measureLocked(r.ID, false)
	if err != nil {
		return err
	}
	var additional int64
	work := filepath.Join(h.Config.StateDir, "workdisks", r.WorkDiskID+".ext4")
	if r.VolumeID != "" {
		additional = 320 << 20
	} else if _, err = os.Stat(work); errors.Is(err, os.ErrNotExist) {
		additional = int64(r.Resources.DiskGiB) * runtimeutil.GiB
	} else if err != nil {
		return err
	}
	if rec.overlay() {
		if _, err = os.Lstat(filepath.Join(h.root(rec), "rootfs-delta.ext4")); errors.Is(err, os.ErrNotExist) {
			additional += runtimeutil.GiB
		} else if err != nil {
			return err
		}
	}
	return checkAdmission(h.limits(), h.vmLimits(), c, r.Resources, additional)
}
