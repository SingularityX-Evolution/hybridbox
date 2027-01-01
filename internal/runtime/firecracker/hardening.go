package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// Rate describes one drive or one direction on eth0. Require both dimensions
// when overriding a default. A zero bucket disables that part of Firecracker's
// limiter. Use a fixed one-second refill and no one-time burst.
type Rate struct {
	BytesPerSecond int64 `json:"bytes_per_second"`
	OpsPerSecond   int64 `json:"ops_per_second"`
}

type CgroupPolicy struct {
	Parent string `json:"parent,omitempty"`
}

func (c CgroupPolicy) parent() string {
	if c.Parent == "" {
		return "hybridbox.slice"
	}
	return c.Parent
}

func (c HostConfig) rates() (Rate, Rate) {
	disk, network := Rate{64 << 20, 4096}, Rate{16 << 20, 16384}
	if c.DiskRate != nil {
		disk = *c.DiskRate
	}
	if c.NetworkRate != nil {
		network = *c.NetworkRate
	}
	return disk, network
}

func (c *HostConfig) UnmarshalJSON(data []byte) error {
	type plain HostConfig
	var cfg plain
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for name, value := range fields {
		switch strings.ToLower(name) {
		case "seccomp_level", "seccomp_filter", "seccomp_filter_sha256", "disk_rate", "network_rate", "cgroup_v2":
			if string(value) == "null" {
				return fmt.Errorf("%s may not be null", name)
			}
		}
	}
	*c = HostConfig(cfg)
	return c.validateHardening()
}

func (c HostConfig) validateHardening() error {
	if c.SeccompLevel != nil && *c.SeccompLevel != 2 {
		return errors.New("seccomp_level must be 2")
	}
	if c.SeccompFilter != "" && (!filepath.IsAbs(c.SeccompFilter) || filepath.Clean(c.SeccompFilter) != c.SeccompFilter) {
		return errors.New("seccomp_filter requires an absolute path")
	}
	if c.SeccompFilterSHA256 != "" && (c.SeccompFilter == "" || !runtimeutil.ValidSHA(c.SeccompFilterSHA256)) {
		return errors.New("seccomp_filter_sha256 requires a filter and a lowercase SHA256 digest")
	}
	disk, network := c.rates()
	if disk.BytesPerSecond < 1 || disk.BytesPerSecond > 512<<20 || disk.OpsPerSecond < 1 || disk.OpsPerSecond > 65536 ||
		network.BytesPerSecond < 1 || network.BytesPerSecond > 128<<20 || network.OpsPerSecond < 1 || network.OpsPerSecond > 131072 {
		return errors.New("invalid disk_rate or network_rate: both bandwidth and ops must be positive and bounded")
	}
	parent := c.CgroupV2.parent()
	if len(parent) > 240 {
		return errors.New("cgroup_v2 parent too long")
	}
	for part := range strings.SplitSeq(parent, "/") {
		if part == "" || part[0] == '.' || part[0] == '-' || strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
			return errors.New("cgroup_v2 parent must be a safe relative path")
		}
	}
	return nil
}

type bucket struct {
	Size       int64 `json:"size"`
	RefillTime int   `json:"refill_time"`
}

type limiter struct {
	Bandwidth bucket `json:"bandwidth"`
	Ops       bucket `json:"ops"`
}

func (r Rate) limiter() limiter {
	return limiter{bucket{r.BytesPerSecond, 1000}, bucket{r.OpsPerSecond, 1000}}
}

type bootCall struct {
	path string
	body map[string]any
}

// Older records can omit the architecture. Firecracker runs native guests.
func effectiveArch(arch string) string {
	arch = strings.ToLower(strings.TrimSpace(arch))
	if arch == "" {
		return runtime.GOARCH
	}
	return arch
}

func (h *Helper) bootCalls(r fcRecord) []bootCall {
	console := "console=ttyS0 reboot=k panic=1 pci=off"
	if effectiveArch(r.Sandbox.Environment.Arch) == "arm64" {
		console = "console=ttyAMA0 panic=1"
	}
	// Avoid synchronous serial writes for routine boot messages. Kernel
	// diagnostics remain in the guest ring buffer.
	args := console + " quiet root=/dev/vda rw ip=172.30.0.2::172.30.0.1:255.255.255.252:sbx:eth0:off"
	if n := r.Sandbox.NetworkPolicy; n != nil && n.Locality != nil && n.Locality.IPv6Deny {
		args += " ipv6.disable=1"
	}
	if c := r.Sandbox.Capsule; c != nil {
		args = strings.Replace(args, ":sbx:eth0:off", ":"+c.Hostname+":eth0:off", 1)
	}
	if r.overlay() {
		args = strings.Replace(args, "/dev/vda rw", "/dev/vda ro init=/sbin/hybridbox-init", 1)
		if r.Origin == "" {
			args += " hybridbox.seed=" + r.SeedSHA
		}
	}
	if r.Sandbox.Toolchains {
		device := "vdc"
		if r.overlay() {
			device = "vdd"
			if r.Origin == "" {
				device = "vde"
			}
		}
		args += " hbx.toolchains=" + device
	}
	disk, network := h.Config.rates()
	drive := func(name string) bootCall {
		return bootCall{"/drives/" + name, map[string]any{
			"drive_id": name, "path_on_host": "/" + name + ".ext4", "is_root_device": name == "rootfs",
			"is_read_only": name == "rootfs" && r.overlay(), "rate_limiter": disk.limiter(),
		}}
	}
	calls := []bootCall{
		{"/machine-config", map[string]any{"vcpu_count": r.Sandbox.Resources.VCPU, "mem_size_mib": r.Sandbox.Resources.MemoryMiB}},
		{"/boot-source", map[string]any{"kernel_image_path": "/vmlinux", "boot_args": args}},
		drive("rootfs"), drive("workspace"),
		{"/network-interfaces/eth0", map[string]any{
			"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "06:00:ac:10:00:02",
			"rx_rate_limiter": network.limiter(), "tx_rate_limiter": network.limiter(),
		}},
	}
	if r.Sandbox.VolumeID != "" {
		calls[3] = h.dataCall()
	}
	if r.overlay() {
		if r.Origin == "" {
			seed := drive("seed")
			seed.body["path_on_host"] = "/seed.img"
			seed.body["is_read_only"] = true
			calls = append(calls, seed)
		}
		overlay := drive("overlay")
		overlay.body["path_on_host"] = "/rootfs-delta.ext4"
		calls = append(calls, overlay)
	}
	if r.Sandbox.Toolchains {
		layer := drive("toolchains")
		layer.body["is_read_only"] = true
		calls = append(calls, layer)
	}
	return calls
}

func cgroupLimits(r protocol.Resources) []string {
	// Reserve one quarter core for device emulation and bounded VMM memory
	// for thread stacks, page tables and disk cache. pids.max counts threads.
	return []string{
		fmt.Sprintf("cpu.max=%d 100000", r.VCPU*100000+25000),
		fmt.Sprintf("memory.max=%d", (int64(r.MemoryMiB)+256+int64(r.VCPU)*16+int64(r.MemoryMiB)/32)<<20),
		fmt.Sprintf("pids.max=%d", 64+4*r.VCPU),
	}
}

func (h *Helper) jailerArgs(r fcRecord) []string {
	c := h.Config
	args := []string{"--id", r.Name, "--exec-file", c.Firecracker, "--uid", strconv.Itoa(c.UID), "--gid", strconv.Itoa(c.GID),
		"--chroot-base-dir", filepath.Join(c.StateDir, "jails"), "--netns", "/var/run/netns/" + r.Name,
		"--daemonize", "--new-pid-ns", "--resource-limit", "no-file=256", "--cgroup-version", "2", "--parent-cgroup", c.CgroupV2.parent()}
	for _, limit := range cgroupLimits(r.Sandbox.Resources) {
		args = append(args, "--cgroup", limit)
	}
	args = append(args, "--", "--api-sock", "/api.sock")
	if c.SeccompFilter != "" {
		return append(args, "--seccomp-filter", "/seccomp.bpf")
	}
	// v1.17.0 selects its embedded advanced filters when neither
	// --no-seccomp nor --seccomp-filter is supplied.
	return args
}

func (h *Helper) preflight(ctx context.Context) error {
	if err := checkControllers(h.cgroupRoot()); err != nil {
		return err
	}
	help, err := h.run(ctx, nil, h.Config.Firecracker, "--help")
	if err != nil {
		return err
	}
	// Help advertises the CLI surface only. verifySeccomp also checks
	// every thread after InstanceStart, including for the embedded policy.
	if !slices.ContainsFunc(strings.Fields(string(help)), func(token string) bool {
		return strings.Trim(token, "[]") == "--seccomp-filter"
	}) {
		return errors.New("Firecracker lacks --seccomp-filter")
	}
	if h.Config.SeccompFilter == "" {
		return nil
	}
	_, err = h.filterBytes()
	return err
}

func (h *Helper) filterBytes() ([]byte, error) {
	path := h.Config.SeccompFilter
	if err := SecurePath(path); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<20 {
		return nil, errors.New("invalid seccomp filter file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if want := h.Config.SeccompFilterSHA256; want != "" && ImageDigest(data) != want {
		return nil, errors.New("seccomp filter SHA256 mismatch")
	}
	return data, nil
}

func (h *Helper) installFilter(r fcRecord) error {
	if h.Config.SeccompFilter == "" {
		return nil
	}
	b, err := h.filterBytes()
	if err != nil {
		return err
	}
	return runtimeutil.AtomicWrite(filepath.Join(h.root(r), "seccomp.bpf"), b, 0444)
}

func (h *Helper) verifySeccomp(r fcRecord) error {
	_, proc, err := h.ownedProcess(r)
	if err != nil {
		return err
	}
	defer proc.Close()
	tasks := filepath.Join(h.procPath(proc), "task")
	// v1.17 applies the VMM thread filter just after the preboot API
	// returns. Hold this same proc fd across that brief transition.
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		err = verifyThreadFilters(tasks, r.Sandbox.Resources.VCPU)
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func verifyThreadFilters(tasks string, vcpus int) error {
	entries, err := os.ReadDir(tasks)
	if err != nil || len(entries) < vcpus+2 {
		return errors.New("cannot verify Firecracker VMM, API and vCPU threads")
	}
	for _, t := range entries {
		b, err := os.ReadFile(filepath.Join(tasks, t.Name(), "status"))
		if err != nil || !bytes.Contains(b, []byte("\nSeccomp:\t2\n")) {
			return fmt.Errorf("Firecracker thread %s lacks seccomp mode 2", t.Name())
		}
	}
	return nil
}
