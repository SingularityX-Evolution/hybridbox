package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestHardeningConfigRejectsDowngradeAndUnlimitedRates(t *testing.T) {
	for _, raw := range []string{
		`{"seccomp_level":null}`, `{"disk_rate":null}`, `{"seccomp_level":0}`, `{"seccomp_level":1}`, `{"seccomp_level":3}`,
		`{"seccomp_filter_sha256":"abc"}`, `{"seccomp_filter":"/root/filter","seccomp_filter_sha256":"bad"}`, `{"no_seccomp":true}`, `{"disable_seccomp":true}`, `{"seccomp_filter":"../untrusted"}`,
		`{"disk_rate":{}}`, `{"disk_rate":{"bytes_per_second":10,"ops_per_second":0}}`,
		`{"disk_rate":{"bytes_per_second":536870913,"ops_per_second":1}}`,
		`{"disk_rate":{"bytes_per_second":1,"ops_per_second":65537}}`,
		`{"network_rate":{"bytes_per_second":0,"ops_per_second":1}}`,
		`{"network_rate":{"bytes_per_second":134217729,"ops_per_second":10}}`,
		`{"network_rate":{"bytes_per_second":1,"ops_per_second":131073}}`,
		`{"cgroup_v2":{"enabled":false}}`, `{"cgroup_v2":{"parent":"../root"}}`,
		`{"cgroup_v2":{"parent":"/system.slice"}}`, `{"cgroup_v2":{"parent":"a//b"}}`,
	} {
		var c HostConfig
		if err := json.Unmarshal([]byte(raw), &c); err == nil {
			t.Errorf("unsafe config accepted %s", raw)
		}
	}
}

func TestPreflightAcceptsStockCLIAndChecksOptionalPin(t *testing.T) {
	h := &Helper{Config: HostConfig{Firecracker: "/bin/fake-vmm"}}
	h.kernel.cgroups = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cgroupRoot(), "cgroup.controllers"), []byte("cpu io memory pids"), 0600); err != nil {
		t.Fatal(err)
	}
	help := " --seccomp-filter <path>\n  --no-seccomp\n"
	h.Run = commandFunc(func(_ context.Context, bin string, args ...string) ([]byte, error) {
		if bin != h.Config.Firecracker || !slices.Equal(args, []string{"--help"}) {
			t.Fatal(bin, args)
		}
		return []byte(help), nil
	})
	if err := h.preflight(context.Background()); err != nil {
		t.Fatal("stock v1.17 rejected", err)
	}
	help = "[--seccomp-filter <seccomp-filter>]"
	if err := h.preflight(context.Background()); err != nil {
		t.Fatal("optional filter syntax rejected", err)
	}
	help = "--no-seccomp --seccomp-filter-disabled"
	if err := h.preflight(context.Background()); err == nil {
		t.Fatal("missing filter option ignored")
	}
	// Use an unrelated root-owned binary solely as a file integrity fixture.
	// Firecracker itself validates the seccompiler format.
	path, err := filepath.EvalSymlinks("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	h.Config.SeccompFilter = path
	data, err := h.filterBytes()
	if err != nil {
		t.Fatal(err)
	}
	h.Config.SeccompFilterSHA256 = ImageDigest(data)
	if _, err := h.filterBytes(); err != nil {
		t.Fatal(err)
	}
	h.Config.SeccompFilterSHA256 = strings.Repeat("0", 64)
	if _, err := h.filterBytes(); err == nil {
		t.Fatal("filter pin ignored")
	}
}

func TestJailerEnforcesSeccompAndCgroups(t *testing.T) {
	h := Helper{Config: HostConfig{StateDir: "/state", Firecracker: "/bin/firecracker"}}
	r := fcRecord{Name: "sabc", Sandbox: upgradeFixture(t)}
	args := h.jailerArgs(r)
	i := slices.Index(args, "--")
	if i < 0 || !slices.Equal(args[i+1:], []string{"--api-sock", "/api.sock"}) || slices.Contains(args, "--no-seccomp") || slices.Contains(args, "--seccomp-level") {
		t.Fatal(args)
	}
	if !slices.Equal(args[slices.Index(args, "--cgroup-version"):i], []string{
		"--cgroup-version", "2", "--parent-cgroup", "hybridbox.slice",
		"--cgroup", "cpu.max=225000 100000", "--cgroup", "memory.max=2516582400", "--cgroup", "pids.max=72",
	}) {
		t.Fatal(args)
	}
	h.Config.SeccompFilter = "/trusted/seccomp_filter.bpf"
	h.Config.CgroupV2.Parent = "tenant.slice/vms"
	if args = h.jailerArgs(r); slices.Contains(args, "--no-seccomp") || slices.Contains(args, "--seccomp-level") || !slices.Equal(args[i+1:], []string{"--api-sock", "/api.sock", "--seccomp-filter", "/seccomp.bpf"}) ||
		h.group(r) != "/sys/fs/cgroup/tenant.slice/vms/sabc" {
		t.Fatal(args)
	}
}

func TestSeccompRequiresEveryVMMThread(t *testing.T) {
	tasks := t.TempDir()
	for _, id := range []string{"1", "2", "3"} {
		if err := runtimeutil.AtomicWrite(filepath.Join(tasks, id, "status"), []byte("Name:\tfirecracker\nSeccomp:\t2\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := verifyThreadFilters(tasks, 1); err != nil {
		t.Fatal(err)
	}
	if verifyThreadFilters(tasks, 2) == nil {
		t.Fatal("accepted a missing vCPU thread")
	}
	if err := os.WriteFile(filepath.Join(tasks, "2", "status"), []byte("Name:\tapi\nSeccomp:\t0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyThreadFilters(tasks, 1) == nil {
		t.Fatal("accepted an unfiltered API thread")
	}
}

func TestBootRateLimiterWireFormat(t *testing.T) {
	for _, tc := range []struct {
		config, disk, network string
	}{
		{`{}`, `{"bandwidth":{"size":67108864,"refill_time":1000},"ops":{"size":4096,"refill_time":1000}}`, `{"bandwidth":{"size":16777216,"refill_time":1000},"ops":{"size":16384,"refill_time":1000}}`},
		{`{"seccomp_level":2,"disk_rate":{"bytes_per_second":67108864,"ops_per_second":512},"network_rate":{"bytes_per_second":123456,"ops_per_second":345}}`, `{"bandwidth":{"size":67108864,"refill_time":1000},"ops":{"size":512,"refill_time":1000}}`, `{"bandwidth":{"size":123456,"refill_time":1000},"ops":{"size":345,"refill_time":1000}}`},
	} {
		var h Helper
		if err := json.Unmarshal([]byte(tc.config), &h.Config); err != nil {
			t.Fatal(err)
		}
		want := map[string]map[string]string{
			"/drives/rootfs":           {"rate_limiter": tc.disk},
			"/drives/workspace":        {"rate_limiter": tc.disk},
			"/network-interfaces/eth0": {"rx_rate_limiter": tc.network, "tx_rate_limiter": tc.network},
		}
		for _, call := range h.bootCalls(fcRecord{}) {
			for k, v := range want[call.path] {
				b, err := json.Marshal(call.body[k])
				if err != nil || string(b) != v {
					t.Fatalf("%s %s: %s %v", call.path, k, b, err)
				}
			}
			delete(want, call.path)
		}
		if len(want) != 0 {
			t.Fatal("missing device", want)
		}
	}
}

func TestCgroupRequiresControllersAndEnforcedValues(t *testing.T) {
	dir := t.TempDir()
	put := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if checkControllers(dir) == nil {
		t.Fatal("missing cgroup v2 accepted")
	}
	put("cgroup.controllers", "cpu memory pids")
	if checkControllers(dir) == nil {
		t.Fatal("missing io controller accepted")
	}
	put("cgroup.controllers", "cpu io memory pids")
	if err := checkControllers(dir); err != nil {
		t.Fatal(err)
	}
	limits := cgroupLimits(protocol.Resources{VCPU: 2, MemoryMiB: 2048})
	for _, line := range limits {
		k, v, _ := strings.Cut(line, "=")
		put(k, v)
	}
	want := Rate{4096, 32}.ioMax("8:0")
	if want != "8:0 rbps=4096 wbps=4096 riops=32 wiops=32" {
		t.Fatal(want)
	}
	put("io.max", want)
	put("cgroup.procs", "123")
	if err := verifyGroupFiles(dir, 123, limits, want); err != nil {
		t.Fatal(err)
	}
	if err := disableSwap(dir); err != nil {
		t.Fatal("kernel without swap control", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "memory.swap.max")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created missing swap controller")
	}
	put("memory.swap.max", "max")
	if err := verifyGroupFiles(dir, 123, limits, want); err == nil {
		t.Fatal("unlimited swap accepted")
	}
	if err := disableSwap(dir); err != nil {
		t.Fatal(err)
	}
	if err := verifyGroupFiles(dir, 123, limits, want); err != nil {
		t.Fatal("swap limit missing", err)
	}
	for k, v := range map[string]string{"cgroup.procs": "124", "cpu.max": "max 100000", "pids.max": "max", "memory.max": "max", "io.max": "8:0 rbps=4096 wbps=max riops=32 wiops=32"} {
		b, _ := os.ReadFile(filepath.Join(dir, k))
		put(k, v)
		if verifyGroupFiles(dir, 123, limits, want) == nil {
			t.Errorf("unenforced %s", k)
		}
		put(k, strings.TrimSpace(string(b)))
	}
}

func TestDiskReserveFailureDoesNotPublishPartialDisk(t *testing.T) {
	if diskSpaceOK(9, 8, 2) || !diskSpaceOK(10, 8, 2) || diskSpaceOK(100, 1, 0) {
		t.Fatal("invalid reserve boundary")
	}
	h := Helper{reserveDisk: func(*os.File, int64) error { return errors.New("quota exhausted") }}
	path := filepath.Join(t.TempDir(), "work.ext4")
	if err := h.ensureWorkDisk(context.Background(), path, runtimeutil.GiB); err == nil || !strings.Contains(err.Error(), "quota exhausted") {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".partial"} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed reservation published", p)
		}
	}
	if err := os.WriteFile(path, []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	if h.ensureWorkDisk(context.Background(), path, runtimeutil.GiB) == nil {
		t.Fatal("wrong size disk accepted")
	}
	if b, _ := os.ReadFile(path); string(b) != "retained" {
		t.Fatal("retained data changed")
	}
}

func TestInetGuardsPrecedeEstablishedAndCoverBothDirections(t *testing.T) {
	for _, p := range []*protocol.NetworkPolicy{nil, {AllowPublicInternet: true}, {L4Allowlist: []protocol.L4Endpoint{{Address: "10.2.4.8", Port: 9443}}}} {
		rules := rootRules("sabc", "hsabc", "169.254.0.2", p)
		if !strings.HasPrefix(rules, "create table inet sbx_sabc\ntable inet sbx_sabc {\n") || strings.Contains(rules, "table ip ") || strings.Contains(rules, "%!") {
			t.Fatal(rules)
		}
		if !strings.Contains(rules, "chain output { type filter hook output priority -10; policy accept;\n  oifname \"hsabc\" meta nfproto ipv6 drop\n") {
			t.Fatal("missing host IPv6 output guard", rules)
		}
		input, forward, ok := strings.Cut(rules, " chain forward {")
		if !ok {
			t.Fatal(rules)
		}
		for _, chain := range []string{input, forward} {
			drop := strings.Index(chain, `iifname "hsabc" meta nfproto ipv6 drop`)
			allow := strings.Index(chain, `iifname "hsabc" ip saddr 169.254.0.2 ct state established accept`)
			if drop < 0 || allow <= drop || !strings.Contains(chain, `iifname "hsabc" drop`) {
				t.Fatal(chain)
			}
		}
		if !strings.Contains(forward, `oifname "hsabc" meta nfproto ipv6 drop`) || strings.Contains(rules, "masquerade") != routedPolicy(p) ||
			!strings.Contains(namespaceRules(p), "meta nfproto ipv6 drop\n  ct state") {
			t.Fatal(rules)
		}
	}
}
