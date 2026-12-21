package runtimeutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const GiB = int64(1 << 30)

func HostCapacity(path string) (protocol.NodeCapacity, error) {
	c := protocol.NodeCapacity{TotalVCPU: runtime.NumCPU()}
	var err error
	c.TotalMemoryMiB, err = hostMemoryMiB()
	if err != nil {
		return c, err
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(path, &disk); err != nil {
		return c, err
	}
	c.DiskFreeBytes = int64(disk.Bavail) * int64(disk.Bsize)
	return c, nil
}

func parseMemTotal(raw string) (int, error) {
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "MemTotal:" && f[2] == "kB" {
			n, err := strconv.Atoi(f[1])
			if err == nil && n >= 256*1024 {
				return n / 1024, nil
			}
		}
	}
	return 0, errors.New("host memory capacity unavailable")
}

func NUMANodes() int {
	if runtime.GOOS != "linux" {
		return 1
	}
	nodes, err := os.ReadDir("/sys/devices/system/node")
	if err != nil {
		return 1
	}
	count := 0
	for _, d := range nodes {
		suffix, numeric := strings.CutPrefix(d.Name(), "node")
		if !numeric {
			continue
		}
		if _, err := strconv.Atoi(suffix); err == nil {
			count++
		}
	}
	return max(count, 1)
}

func Topology(c protocol.NodeCapacity, limits protocol.NodeLimits, perVM protocol.VMLimits) protocol.NodeCapabilities {
	cpu := protocol.IntersectLimit(c.TotalVCPU, limits.MaxVCPU)
	mem := protocol.IntersectLimit(c.TotalMemoryMiB, limits.MaxMemoryMiB)
	// Reserve space for the root image and runtime artifacts.
	disk := max(0, min(int(c.DiskFreeBytes/GiB)-limits.MinFreeDiskGiB, limits.MaxDiskGiB)-5)
	return protocol.NodeCapabilities{
		VMLimits:  (protocol.VMLimits{MaxVCPUPerVM: cpu, MaxMemoryMiBPerVM: mem, MaxDiskGiBPerVM: disk}).Intersect(perVM),
		TotalVCPU: c.TotalVCPU, AllocatableVCPU: cpu, TotalMemoryMiB: c.TotalMemoryMiB,
		AllocatableMemoryMiB: mem, NUMANodes: NUMANodes(), GPUDevices: []protocol.GPUDeviceCapability{},
	}
}

// ExistingCapacityPath finds the filesystem for a runtime root before creation.
func ExistingCapacityPath(path string) string {
	for path != "." && path != "/" {
		if _, err := os.Stat(path); err == nil {
			return path
		}
		path = filepath.Dir(path)
	}
	return path
}
