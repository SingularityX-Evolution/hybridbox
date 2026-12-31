package firecracker

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func capsuleTestRecord(t *testing.T) fcRecord {
	t.Helper()
	p := protocol.LocalityProfile{ID: "locked", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	c, err := protocol.NewCapsuleBinding(protocol.Volume{ID: protocol.NewID("vol"), Project: p.Project}, p)
	if err != nil {
		t.Fatal(err)
	}
	return fcRecord{Sandbox: protocol.Sandbox{ID: "box", Name: "box", NodeID: "node", WorkDiskID: "work", Resources: protocol.Resources{VCPU: 1, MemoryMiB: 512, DiskGiB: 1}, Runtime: "linux-firecracker", Project: p.Project, VolumeID: c.VolumeID, Capsule: &c, NetworkPolicy: &protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, ProxyPublicWeb: true, EgressProfileID: p.EgressProfileID, EgressNodeID: p.EgressNodeID}}, CoW: protocol.CoWModeCopy}
}

func TestCapsuleBootHostname(t *testing.T) {
	r := capsuleTestRecord(t)
	for _, want := range []string{r.Sandbox.Capsule.Hostname, "sbx"} {
		args := new(Helper).bootCalls(r)[1].body["boot_args"].(string)
		found := false
		for _, arg := range strings.Fields(args) {
			if strings.HasPrefix(arg, "ip=") {
				fields := strings.Split(arg, ":")
				if len(fields) != 7 || fields[4] != want || fields[5] != "eth0" || fields[6] != "off" {
					t.Fatal("incorrect kernel hostname")
				}
				found = true
			}
		}
		if !found {
			t.Fatal("network boot argument missing")
		}
		r.Sandbox.Capsule = nil
	}
}

func TestLocalityColdOnly(t *testing.T) {
	b, spec := warmRequest(t)
	a := New(Config{Runner: &warmHost{}})
	defer a.Close()
	if err := a.ConfigureWarmPool(t.Context(), []protocol.WarmPoolBucket{spec}, map[string]protocol.Environment{b.Environment.ID: b.Environment}); err != nil {
		t.Fatal(err)
	}
	waitWarmHost(t, func() bool { return a.WarmPoolStatus(t.Context()).Buckets[0].Ready == 1 })
	locked := b
	locked.NetworkPolicy = capsuleTestRecord(t).Sandbox.NetworkPolicy
	locked.NetworkPolicy.Locality.Project = b.Project
	if err := locked.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := a.ClaimWarmVM(t.Context(), locked); err != nil || claimed || a.WarmPoolStatus(t.Context()).Buckets[0].Ready != 1 {
		t.Fatal("locality consumed a warm guest")
	}
	if _, claimed, err := a.ClaimWarmVM(t.Context(), b); err != nil || !claimed {
		t.Fatal("ordinary warm claim failed", err)
	}
}

// Re-exec in a fresh UTS namespace and a disposable chroot. Never change the
// test runner's hostname or touch the host's /etc.
func TestCapsuleGuestProbe(t *testing.T) {
	if os.Getenv("HBX_CAPSULE_PROBE") != "1" {
		return
	}
	parent, err := os.Stat("/proc/" + strconv.Itoa(os.Getppid()) + "/ns/uts")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Stat("/proc/self/ns/uts")
	if err != nil || os.SameFile(parent, self) {
		t.Fatal("UTS namespace not isolated")
	}
	var c protocol.CapsuleBinding
	if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chroot("."); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir("/"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Sethostname([]byte(c.Hostname)); err != nil {
		t.Fatal(err)
	}
	if err := guest.VerifyCapsule(c); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove("/etc/localtime"); err != nil {
		t.Fatal(err)
	}
	if guest.VerifyCapsule(c) == nil {
		t.Fatal("guest accepted missing timezone link")
	}
}

func TestCapsuleEgressColdReconcile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated UTS and chroot")
	}
	for _, name := range []string{"python3", "mkfs.ext4", "debugfs", "truncate"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip("missing " + name)
		}
	}
	root := t.TempDir()
	h := &Helper{Config: HostConfig{StateDir: root}}
	r := capsuleTestRecord(t)
	if err := os.MkdirAll(h.dir(r.Sandbox.ID), 0700); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(root, "rootfs.ext4")
	dir := filepath.Join(root, "guest")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if err := exec.CommandContext(t.Context(), name, args...).Run(); err != nil {
			t.Fatal(name, err)
		}
	}
	run("truncate", "-s", "32M", disk)
	run("mkfs.ext4", "-q", disk)
	debug := func(cmd string) { t.Helper(); run("debugfs", "-w", "-R", cmd, disk) }
	for _, d := range []string{"/etc", "/etc/default", "/etc/profile.d", "/etc/apt", "/etc/apt/apt.conf.d"} {
		debug("mkdir " + d)
	}
	debug("symlink /etc/localtime /usr/share/zoneinfo/Etc/UTC")
	if err := h.capsuleFiles(t.Context(), r, disk, true); err != nil {
		t.Fatal(err)
	}
	debug("rdump /etc " + dir)
	// Run the very same Python payload as the agent, inside the extracted guest.
	run("python3", "-c", "import pathlib, tempfile, os, sys\nos.chroot(sys.argv[1]); os.chdir('/')\n"+guest.InstallEgressEnvironment, dir)
	env, err := os.ReadFile(filepath.Join(dir, "etc/environment"))
	if err != nil || strings.Count(string(env), "\n") < 9 || !strings.Contains(string(env), "https_proxy=") {
		t.Fatal("proxy environment missing")
	}
	// Persist the modified files back into the original private disk.
	for _, file := range []string{"/etc/environment", "/etc/profile.d/sbx-egress.sh", "/etc/apt/apt.conf.d/90-sbx-egress"} {
		debug("rm " + file)
		debug("write " + filepath.Join(dir, file) + " " + file)
	}
	stored, err := exec.Command("debugfs", "-R", "cat /etc/environment", disk).Output()
	if err != nil || string(stored) != string(env) {
		t.Fatal("proxy changes missing from disk")
	}
	probe := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCapsuleGuestProbe$")
	probe.Dir = dir
	probe.Env = append(os.Environ(), "HBX_CAPSULE_PROBE=1")
	probe.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUTS}
	raw, err := json.Marshal(r.Sandbox.Capsule)
	if err != nil {
		t.Fatal(err)
	}
	probe.Stdin = strings.NewReader(string(raw))
	if out, err := probe.CombinedOutput(); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("isolated UTS unavailable")
		}
		t.Fatalf("guest verify: %v %s", err, out)
	}
	if err := h.capsuleFiles(t.Context(), r, disk, false); err != nil {
		t.Fatal(err)
	}
	debug("rm /etc/localtime")
	debug("symlink /etc/localtime /usr/share/zoneinfo/Etc/UTC")
	if h.capsuleFiles(t.Context(), r, disk, false) == nil {
		t.Fatal("cold start accepted wrong localtime")
	}
}
