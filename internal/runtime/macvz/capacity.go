package macvz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

const gib = int64(1 << 30)

var ErrCapacityBusy = errors.New("runtime operation in progress")

// Capacity reads only this installation's records and dedicated Lima home.
// The same runtime lock protects this snapshot and create/start admission.
func (a *Adapter) Capacity(ctx context.Context) (protocol.NodeCapacity, error) {
	return a.capacity(ctx, true)
}
func (a *Adapter) capacity(ctx context.Context, tenant bool) (protocol.NodeCapacity, error) {
	if err := ctx.Err(); err != nil {
		return protocol.NodeCapacity{}, err
	}
	if err := runtimeutil.InitRoot(a.cfg.StateDir, "hybridbox/mac-vz/v1"); err != nil {
		return protocol.NodeCapacity{}, err
	}
	lock, err := os.OpenFile(filepath.Join(a.cfg.StateDir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return protocol.NodeCapacity{}, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return protocol.NodeCapacity{}, ErrCapacityBusy
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return a.measureCapacity(ctx, "", tenant)
}

func (a *Adapter) capacityLocked(ctx context.Context, exclude string) (protocol.NodeCapacity, error) {
	return a.measureCapacity(ctx, exclude, false)
}
func (a *Adapter) measureCapacity(ctx context.Context, exclude string, tenant bool) (protocol.NodeCapacity, error) {
	c, err := runtimeutil.HostCapacity(a.cfg.StateDir)
	if err != nil {
		return c, err
	}
	// Count actual allocated blocks, not the sparse virtual disk's maximum size.
	accounting := a.cfg.AccountingRoot
	if accounting == "" {
		accounting = a.cfg.StateDir
	}
	err = filepath.WalkDir(accounting, func(path string, entry fs.DirEntry, err error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if s, ok := info.Sys().(*syscall.Stat_t); ok {
			c.ManagedDiskBytes += s.Blocks * 512
		}
		return nil
	})
	if err != nil {
		return c, err
	}
	states := map[string]string{}
	if _, err := os.Stat(a.home()); err == nil {
		raw, err := a.lima(ctx, "list", "--json")
		if err != nil {
			return c, errors.New("cannot verify owned Lima inventory")
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		for {
			if err := ctx.Err(); err != nil {
				return c, err
			}
			var item struct {
				Name   string `json:"name"`
				Status string `json:"status"`
			}
			if err := dec.Decode(&item); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return c, errors.New("invalid Lima inventory")
			}
			if item.Name == "" || states[item.Name] != "" {
				return c, errors.New("ambiguous Lima inventory")
			}
			states[item.Name] = item.Status
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	entries, err := os.ReadDir(filepath.Join(a.cfg.StateDir, "instances"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	known := map[string]bool{}
	retained := map[string]bool{}
	var shared int64
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		r, err := a.read(entry.Name())
		if err != nil {
			return c, errors.New("cannot verify owned machine record")
		}
		known[r.Name] = true
		if !retained[r.Disk] {
			if _, diskErr := os.Stat(filepath.Join(a.home(), "_disks", r.Disk)); diskErr == nil {
				retained[r.Disk] = true
				c.CommittedDiskBytes += int64(r.Sandbox.Resources.DiskGiB) * gib
				if r.SourceLabel != "" {
					shared += int64(r.Sandbox.Resources.DiskGiB) * gib
				}
			} else if !errors.Is(diskErr, os.ErrNotExist) {
				return c, diskErr
			}
		}
		if r.Deleted {
			continue
		}
		if r.SourceLabel != "" && !r.ClonePending {
			shared += 5 * gib
			c.CommittedDiskBytes += 5 * gib
		}
		if r.Sandbox.ID == exclude || tenant && r.Blank {
			continue
		}
		switch {
		case states[r.Name] == "Running":
			c.RunningVMs++
			c.AllocatedVCPU += r.Sandbox.Resources.VCPU
			c.AllocatedMemoryMiB += r.Sandbox.Resources.MemoryMiB
		case states[r.Name] == "Stopped" && r.Allocation == nil:
		default:
			// Passive Stopped observations cannot release a pending allocation.
			// Running is counted once, even when the completion reply was lost.
			c.ReservedVMs++
			c.ReservedVCPU += r.Sandbox.Resources.VCPU
			c.ReservedMemoryMiB += r.Sandbox.Resources.MemoryMiB
			if r.Allocation != nil {
				c.ReservedDiskBytes += r.Allocation.DiskBytes
			} else {
				c.ReservedDiskBytes += allocationDiskBytes(r.Sandbox, true)
			}
		}
	}
	for name := range states {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		if !known[name] {
			return c, errors.New("unregistered VM exists in managed Lima directory")
		}
	}
	// APFS st_blocks can include shared extents, including the template.
	// Never credit those bytes against a clone's future private writes.
	if shared > 0 {
		// The existing sparse charge may already cover part of this amount.
		c.ReservedDiskBytes += max(0, shared-max(0, c.CommittedDiskBytes-c.ManagedDiskBytes))
	}
	return c, nil
}

func checkAdmission(limits protocol.NodeLimits, c protocol.NodeCapacity, s protocol.Sandbox, newCompute bool) error {
	return checkAdmissionBytes(limits, c, s, allocationDiskBytes(s, newCompute))
}

func allocationDiskBytes(s protocol.Sandbox, newCompute bool) int64 {
	if newCompute {
		return (int64(s.Resources.DiskGiB) + 5) * gib
	}
	return gib
}

func checkAdmissionBytes(limits protocol.NodeLimits, c protocol.NodeCapacity, s protocol.Sandbox, reserve int64) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if c.TotalVCPU > 0 && c.AllocatedVCPU+c.ReservedVCPU+s.Resources.VCPU > c.TotalVCPU {
		return errors.New("target node physical vCPU capacity exceeded")
	}
	if c.TotalMemoryMiB > 0 && c.AllocatedMemoryMiB+c.ReservedMemoryMiB+s.Resources.MemoryMiB > c.TotalMemoryMiB {
		return errors.New("target node physical memory capacity exceeded")
	}
	if c.RunningVMs+c.ReservedVMs+1 > limits.MaxVMs {
		return errors.New("target node VM budget reached")
	}
	if c.AllocatedVCPU+c.ReservedVCPU+s.Resources.VCPU > limits.MaxVCPU {
		return errors.New("target node vCPU budget reached")
	}
	if c.AllocatedMemoryMiB+c.ReservedMemoryMiB+s.Resources.MemoryMiB > limits.MaxMemoryMiB {
		return errors.New("target node memory budget reached")
	}
	if c.DiskFreeBytes-max(0, c.CommittedDiskBytes-c.ManagedDiskBytes)-c.ReservedDiskBytes-reserve < int64(limits.MinFreeDiskGiB)*gib {
		return fmt.Errorf("target node disk: %.2f GiB free, %.2f GiB requested/reserved, %d GiB minimum free required", float64(c.DiskFreeBytes)/float64(gib), float64(c.ReservedDiskBytes+reserve)/float64(gib), limits.MinFreeDiskGiB)
	}
	if max(c.ManagedDiskBytes, c.CommittedDiskBytes)+c.ReservedDiskBytes+reserve > int64(limits.MaxDiskGiB)*gib {
		return errors.New("target node managed disk budget reached")
	}
	return nil
}

func (a *Adapter) admitLocked(ctx context.Context, s protocol.Sandbox, newCompute bool) error {
	c, err := a.capacityLocked(ctx, s.ID)
	if err != nil {
		return err
	}
	return checkAdmission(a.limits(), c, s, newCompute)
}

// Persist admission while holding the same lock as the runtime mutation. A
// retry keeps its original bounded disk reservation instead of accumulating it.
func (a *Adapter) reserveAllocationLocked(ctx context.Context, r *record, newCompute bool) error {
	c, err := a.capacityLocked(ctx, r.Sandbox.ID)
	if err != nil {
		return err
	}
	reserve := allocationDiskBytes(r.Sandbox, newCompute)
	if r.Allocation != nil && r.Allocation.DiskBytes > reserve {
		reserve = r.Allocation.DiskBytes
	}
	if err := checkAdmissionBytes(a.limits(), c, r.Sandbox, reserve); err != nil {
		return err
	}
	r.Allocation = &allocationReservation{DiskBytes: reserve}
	return a.write(*r)
}
