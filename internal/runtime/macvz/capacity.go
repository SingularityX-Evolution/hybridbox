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
	return a.measureCapacity(ctx, "", tenant, make(map[string]int64))
}

// Return disk commitments in workspaces so a retry uses the same inventory
// as the admission check, even if Lima is still materializing the disk.
func (a *Adapter) measureCapacity(ctx context.Context, exclude string, tenant bool, workspaces map[string]int64) (protocol.NodeCapacity, error) {
	return a.measureWithReceipt(ctx, exclude, tenant, workspaces, nil)
}

func (a *Adapter) measureWithReceipt(ctx context.Context, exclude string, tenant bool, workspaces map[string]int64, proof *protocol.TeardownReceipt) (protocol.NodeCapacity, error) {
	c, err := a.hostCapacity(a.cfg.StateDir)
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
	cloned := map[string]bool{}
	local := map[string]int64{}
	var shared, rawCommit int64
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		r, err := a.read(entry.Name())
		if err != nil {
			return c, errors.New("cannot verify owned machine record")
		}
		known[r.Name] = true
		dir := filepath.Join(a.home(), "_disks", r.Disk)
		path := filepath.Join(dir, "datadisk")
		if r.EphemeralWorkDisk {
			path = a.diskDir(r)
			if !safeDirs(filepath.Dir(path)) {
				return c, errors.New("unsafe ephemeral disk parent")
			}
			if info, err := os.Lstat(path); err == nil {
				if !info.IsDir() {
					return c, errors.New("invalid ephemeral disk directory")
				}
				workspaces[path] = int64(r.Sandbox.Resources.DiskGiB) * gib
				local[path] = workspaces[path]
			} else if !errors.Is(err, os.ErrNotExist) {
				return c, err
			}
		} else if _, ok := workspaces[path]; !ok && r.Sandbox.VolumeID == "" {
			if _, diskErr := os.Stat(dir); diskErr == nil {
				workspaces[path] = int64(r.Sandbox.Resources.DiskGiB) * gib
			} else if !errors.Is(diskErr, os.ErrNotExist) {
				return c, diskErr
			}
		}
		if proof != nil && r.Sandbox.ID == proof.SandboxID && r.WorkDiskID == proof.WorkDiskID && r.Disk == proof.LimaDiskName {
			// Attribute the entry in this ledger, independent of concurrent admissions.
			slots, disk := 0, workspaces[path]
			if !r.Deleted || r.Allocation != nil || states[r.Name] != "" {
				slots = 1
			}
			if r.Allocation != nil {
				disk += r.uncommittedBytes(r.Allocation.DiskBytes, 0)
			}
			proof.NodeSlotContribution, proof.NodeDiskContributionBytes = &slots, &disk
		}
		if r.SourceLabel != "" {
			cloned[path] = true
		}
		if r.Deleted {
			continue
		}
		system := filepath.Join(a.home(), r.Name, "disk")
		if r.usesBDS() {
			if _, err := os.Stat(system); err == nil {
				workspaces[system] = 5 * gib
			} else if !errors.Is(err, os.ErrNotExist) {
				return c, err
			}
			if !r.EphemeralWorkDisk && r.VolumePending && (states[r.Name] == "Running" || r.Allocation == nil) {
				shared += volumeBudget
			}
		}
		if r.SourceLabel != "" && !r.ClonePending {
			shared += 5 * gib
			cloned[system] = true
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
			reserve := r.allocationBytes(true)
			if r.Allocation != nil {
				reserve = r.Allocation.DiskBytes
			}
			c.ReservedDiskBytes += r.uncommittedBytes(reserve, workspaces[system])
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
	for path, size := range workspaces {
		if cloned[path] {
			shared += size
		} else {
			rawCommit += size
		}
	}
	// APFS may include shared extents in st_blocks for every clone. Only
	// private workspace blocks can offset future workspace writes. Other
	// installation files (including templates) enter both ledgers once.
	var base, raw int64
	accounting := a.cfg.AccountingRoot
	if accounting == "" {
		accounting = a.cfg.StateDir
	}
	// Runtime state may live outside AccountingRoot. Count each private
	// workspace once and offset only its own reservation. WAL rotation
	// and local checkpoint replacement can retire a file during the scan.
	for path, reserve := range local {
		used, err := a.localDiskBytes(ctx, filepath.Base(path))
		if err != nil {
			return c, err
		}
		raw += min(reserve, used)
		base += max(0, used-reserve)
	}
	err = filepath.WalkDir(accounting, func(path string, entry fs.DirEntry, err error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			return err
		}
		if _, ok := local[path]; ok && entry.IsDir() {
			return filepath.SkipDir
		}
		if cloned[path] || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if s, ok := info.Sys().(*syscall.Stat_t); ok {
			bytes := s.Blocks * 512
			if size, ok := workspaces[path]; ok {
				raw += min(size, bytes)
			} else {
				base += bytes
			}
		}
		return nil
	})
	if err != nil {
		return c, err
	}
	c.ManagedDiskBytes = base + raw
	c.CommittedDiskBytes = base + shared + rawCommit
	return c, nil
}

func (a *Adapter) localDiskBytes(ctx context.Context, id string) (int64, error) {
	parent, err := a.diskParent(false)
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	root, err := privateRoot(parent, id)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	var used int64
	err = fs.WalkDir(root.FS(), ".", func(_ string, entry fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		used += info.Sys().(*syscall.Stat_t).Blocks * 512
		return nil
	})
	return used, err
}

func checkAdmission(limits protocol.NodeLimits, c protocol.NodeCapacity, s protocol.Sandbox, newCompute bool) error {
	return checkAdmissionBytes(limits, c, s, allocationDiskBytes(s, newCompute))
}

// Reserve the default 256 MiB WAL and a 64 MiB cache per live writer.
const volumeBudget = 320 << 20

func allocationDiskBytes(s protocol.Sandbox, newCompute bool) int64 {
	if s.VolumeID != "" {
		if newCompute {
			return 5*gib + volumeBudget
		}
		return volumeBudget
	}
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

func (r record) allocationBytes(newCompute bool) int64 {
	if newCompute && r.DiskOrigin != "" {
		// The retained datadisk is already in the committed ledger.
		return 5 * gib
	}
	return allocationDiskBytes(r.Sandbox, newCompute)
}

// Keep the durable create marker, but reserve only bytes not already
// committed by the same inventory on a retry or a passive observation.
func (r record) uncommittedBytes(reserve, systemCommit int64) int64 {
	if r.EphemeralWorkDisk && r.VolumePending {
		return max(0, reserve-systemCommit-int64(r.Sandbox.Resources.DiskGiB)*gib)
	}
	if r.Sandbox.VolumeID != "" {
		if reserve == allocationDiskBytes(r.Sandbox, true) {
			reserve -= systemCommit
		}
		if r.VolumePending && r.Allocation == nil {
			// A transitional VM without a marker already charges shared.
			reserve -= volumeBudget
		}
		return reserve
	}
	if r.DiskOrigin != "" && r.SourceLabel != "" && !r.ClonePending && reserve == r.allocationBytes(true) {
		return 0
	}
	return reserve
}

func (a *Adapter) admitLocked(ctx context.Context, s protocol.Sandbox, reserve int64) error {
	c, err := a.measureCapacity(ctx, s.ID, false, make(map[string]int64))
	if err != nil {
		return err
	}
	return checkAdmissionBytes(a.limits(), c, s, reserve)
}

// Persist admission while holding the same lock as the runtime mutation. A
// retry keeps its original bounded disk reservation instead of accumulating it.
func (a *Adapter) reserveAllocationLocked(ctx context.Context, r *record, newCompute bool) error {
	workspaces := make(map[string]int64)
	c, err := a.measureCapacity(ctx, r.Sandbox.ID, false, workspaces)
	if err != nil {
		return err
	}
	reserve := r.allocationBytes(newCompute)
	if r.Allocation != nil && r.Allocation.DiskBytes > reserve {
		reserve = r.Allocation.DiskBytes
	}
	system := filepath.Join(a.home(), r.Name, "disk")
	if err := checkAdmissionBytes(a.limits(), c, r.Sandbox, r.uncommittedBytes(reserve, workspaces[system])); err != nil {
		return err
	}
	r.Allocation = &allocationReservation{DiskBytes: reserve}
	return a.write(*r)
}
