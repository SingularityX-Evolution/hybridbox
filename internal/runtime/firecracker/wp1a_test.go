package firecracker

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestWP1aFirecrackerAdmission(t *testing.T) {
	h := &Helper{Config: HostConfig{MaxVMs: 4}}
	c := protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: 64 * runtimeutil.GiB}
	r := protocol.Resources{VCPU: 4, MemoryMiB: 8192, DiskGiB: 12}
	if err := checkAdmission(h.limits(), h.vmLimits(), c, r, 12*runtimeutil.GiB); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*protocol.NodeCapacity){
		"cpu":           func(c *protocol.NodeCapacity) { c.AllocatedVCPU = 5 },
		"memory":        func(c *protocol.NodeCapacity) { c.AllocatedMemoryMiB = 8193 },
		"disk":          func(c *protocol.NodeCapacity) { c.CommittedDiskBytes = 9 * runtimeutil.GiB },
		"physical disk": func(c *protocol.NodeCapacity) { c.DiskFreeBytes = 17 * runtimeutil.GiB },
	} {
		t.Run(name, func(t *testing.T) {
			changed := c
			mutate(&changed)
			if err := checkAdmission(h.limits(), h.vmLimits(), changed, r, 12*runtimeutil.GiB); err == nil {
				t.Fatal("oversubscribed capacity")
			}
		})
	}
	h.Config.MaxVCPUPerVM = 2
	if err := checkAdmission(h.limits(), h.vmLimits(), c, r, 12*runtimeutil.GiB); err == nil {
		t.Fatal("configured per-VM quota bypass")
	}
}

func TestWP1aFirecrackerPolicyAndVsockPayload(t *testing.T) {
	policy := &protocol.NetworkPolicy{
		PreferVsock:   true,
		L4Allowlist:   []protocol.L4Endpoint{{Address: "10.2.4.8", Port: 9443}},
		VsockForwards: []protocol.VsockForward{{GuestPort: 8443, HostEndpointKey: "gateway"}},
	}
	rules := namespaceRules(policy)
	for _, exact := range []string{`policy drop`, `ct state established accept`, `iifname "tap0" oifname "uplink" ip saddr 172.30.0.2 ip daddr 10.2.4.8 tcp dport 9443 ct state new accept`} {
		if !strings.Contains(rules, exact) {
			t.Fatalf("missing rule %q in %s", exact, rules)
		}
	}
	if strings.Contains(rules, "ip daddr !=") || strings.Contains(rules, "related") {
		t.Fatal("unexpected generalized outbound allowance")
	}
	host := rootRules("testvm", "htestvm", "169.254.0.2", policy)
	if !strings.Contains(host, `iifname "htestvm" drop`) || !strings.Contains(host, `ip daddr 10.2.4.8 tcp dport 9443`) {
		t.Fatal(host)
	}
	h := &Helper{Config: HostConfig{VsockEndpoints: map[string]string{"gateway": "/run/gateway.sock"}}}
	if err := h.validateNetwork(&protocol.NetworkPolicy{VsockForwards: []protocol.VsockForward{{GuestPort: 8443, HostEndpointKey: "other"}}}); err == nil {
		t.Fatal("arbitrary host endpoint accepted")
	}
	payload, err := json.Marshal(vsockPayload(policy))
	if err != nil || string(payload) != `{"guest_cid":3,"uds_path":"/vsock.sock"}` || vsockPayload(nil) != nil {
		t.Fatalf("incorrect /vsock payload: %s %v", payload, err)
	}
	if target := h.vsockTarget(fcRecord{Name: "testvm"}, 8443); !strings.HasSuffix(target, "/vsock.sock_8443") {
		t.Fatal(target)
	}
}

func TestWP1aNftKernelSyntax(t *testing.T) {
	if os.Getenv("SBX_TEST_NFT") != "1" {
		t.Skip("requires an isolated Linux network namespace with nftables")
	}
	p := &protocol.NetworkPolicy{L4Allowlist: []protocol.L4Endpoint{{Address: "10.2.4.8", Port: 9443}}}
	for _, contents := range []string{
		namespaceRules(p), rootRules("testvm", "htestvm", "169.254.0.2", p),
		namespaceRules(nil), rootRules("testvm", "htestvm", "169.254.0.2", nil),
		rootRules("testvm", "htestvm", "169.254.0.2", &protocol.NetworkPolicy{AllowPublicInternet: true}),
	} {
		cmd := exec.Command("nft", "--check", "--file", "-")
		cmd.Stdin = strings.NewReader(contents)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft rejected generated rules: %v\n%s\n%s", err, out, contents)
		}
	}
}

func TestAgentCapacityRestrictedByHost(t *testing.T) {
	host := protocol.DefaultNodeLimits()
	host.MaxVMs, host.MaxDiskGiB, host.MaxVCPU, host.MaxMemoryMiB = 9, 48, 12, 16384
	for _, tc := range []struct {
		name      string
		cfg       Config
		vms, disk int
	}{
		{"defaults", Config{}, 8, 48},
		{"count", Config{MaxVMs: 3}, 3, 48},
		{"disk", Config{MaxDiskGiB: 30}, 8, 30},
		{"both", Config{MaxVMs: 6, MaxDiskGiB: 40}, 6, 40},
		{"stricter host", Config{MaxVMs: 12, MaxDiskGiB: 80}, 8, 48},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.VMLimits.MaxDiskGiBPerVM = 4
			a := New(tc.cfg)
			for _, action := range []string{"probe", "capacity", "create", "start", "claim-blank", "resize"} {
				h := Helper{Config: HostConfig{Limits: &host, MaxVMs: 8}}
				q := a.resourceRequest(action)
				if (q.Limits == nil) != (tc.cfg.MaxVMs == 0 && tc.cfg.MaxDiskGiB == 0) {
					t.Fatalf("%s: unexpected request limits %+v", action, q.Limits)
				}
				if err := h.restrict(q); err != nil {
					t.Fatal(err)
				}
				l := h.effectiveLimits()
				if l.MaxVMs != tc.vms || l.MaxDiskGiB != tc.disk || l.MaxDiskGiBPerVM != 4 ||
					l.MaxVCPU != host.MaxVCPU || l.MaxMemoryMiB != host.MaxMemoryMiB || l.MinFreeDiskGiB != host.MinFreeDiskGiB {
					t.Fatalf("%s: %+v", action, l)
				}
				c := protocol.NodeCapacity{RunningVMs: tc.vms - 1, TotalVCPU: 12, TotalMemoryMiB: 16384,
					DiskFreeBytes: 128 * runtimeutil.GiB, CommittedDiskBytes: int64(tc.disk-2) * runtimeutil.GiB, ReservedDiskBytes: runtimeutil.GiB}
				r := protocol.Resources{VCPU: 1, MemoryMiB: 512, DiskGiB: 1}
				if err := checkAdmission(*l, h.vmLimits(), c, r, runtimeutil.GiB); err != nil {
					t.Fatalf("%s at both limits: %v", action, err)
				}
				c.ReservedVMs++
				if err := checkAdmission(*l, h.vmLimits(), c, r, runtimeutil.GiB); err == nil {
					t.Fatalf("%s exceeded VM budget", action)
				}
				c.ReservedVMs--
				if err := checkAdmission(*l, h.vmLimits(), c, r, runtimeutil.GiB+1); err == nil {
					t.Fatalf("%s exceeded disk budget", action)
				}
			}
		})
	}
}
