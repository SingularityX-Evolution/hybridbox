package macvz

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

const testBoot = "9c97e248-88cb-4801-9c50-d1674345f087"

func testSSHKey(tag string) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"+strings.Repeat(tag, 32)))
}

type vzWarmRunner struct {
	state, vm, digest, id string
	reject                bool
}

func (f *vzWarmRunner) Run(_ context.Context, _ []string, in []byte, bin string, args ...string) ([]byte, error) {
	cmd := args[len(args)-1]
	switch bin {
	case "ssh-keygen":
		if err := os.WriteFile(cmd, []byte("new"), 0600); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(cmd+".pub", []byte(testSSHKey("n")), 0600)
	case "ssh":
		if len(in) > 0 {
			var req guest.Request
			if err := json.Unmarshal(in, &req); err != nil || req.Action != "claim-warm-vm" || req.WarmClaim == nil || len(req.WarmClaim.Entropy) != 64 || req.WarmClaim.AuthorizedKey != testSSHKey("n") || req.BootID != testBoot {
				return nil, errors.New("bad claim")
			}
			if f.reject {
				return nil, errors.New("guest rejected")
			}
			f.id = req.WarmClaim.SandboxID
			return json.Marshal(guest.Reply{HostKey: testSSHKey("h"), SandboxID: f.id, BootID: testBoot})
		}
		digest := f.digest + "  /usr/local/bin/sbx-guest-helper\n"
		if cmd == runtimeutil.HelperDigestCommand {
			return []byte(digest), nil
		}
		if strings.Contains(cmd, "hybridbox-blank") {
			return []byte("blank\n" + testBoot + "\n" + digest), nil
		}
		return []byte(f.id + "\n" + testBoot + "\n" + digest), nil
	case "/usr/bin/sandbox-exec":
		return nil, nil
	}
	switch args[1] {
	case "--version":
		return []byte("limactl version 2.2.1"), nil
	case "list":
		if f.state == "" {
			return nil, nil
		}
		return json.Marshal(map[string]string{"name": f.vm, "status": f.state})
	case "stop":
		f.state = "Stopped"
		return nil, nil
	case "delete":
		f.state = ""
		return nil, nil
	}
	return nil, errors.New("unexpected action")
}

func warmFixture(t *testing.T) (*Adapter, *vzWarmRunner, record, protocol.Sandbox) {
	a, _, s := fixture(t)
	unlock, err := a.begin()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	blank := warmpool.Blank("mac-vz", s.Environment, s.Resources)
	helper, err := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if err != nil {
		t.Fatal(err)
	}
	r := record{Blank: true, Sandbox: blank, Name: runtimeutil.ShortID("s", blank.ID), Disk: runtimeutil.ShortID("w", blank.ID), Dir: filepath.Dir(a.recPath(blank.ID)), Port: 59677, HelperSHA256: helper.SHA256}
	f := &vzWarmRunner{vm: r.Name, state: "Running", digest: helper.SHA256}
	a.run = f
	if err = a.write(r); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"user_key", "user_key.pub", "host_key", "host_key.pub", "known_hosts"} {
		if err = os.WriteFile(filepath.Join(r.Dir, name), []byte(testSSHKey("o")), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return a, f, r, s
}

func TestWarmTemplateClaimAndRestart(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin runtime")
	}
	for _, reject := range []bool{false, true} {
		a, f, r, s := warmFixture(t)
		f.reject = reject
		cfg, err := a.template(r)
		if err != nil || !strings.Contains(string(cfg), "touch /run/hybridbox-blank") || strings.Contains(string(cfg), r.Sandbox.ID) || strings.Contains(string(cfg), "\u003e\u003e /home/sbx/.ssh/authorized_keys") {
			t.Fatal("invalid blank script", err, string(cfg))
		}
		result, err := a.claim(t.Context(), warmpool.VM{Blank: r.Sandbox, BootID: testBoot}, s)
		if reject {
			if err == nil {
				t.Fatal("rejected claim became ready")
			}
			if err = a.discard(t.Context(), r.Sandbox); err != nil || f.state != "" {
				t.Fatal("failed claim survived", err)
			}
			continue
		}
		if err != nil || !result.Ready || result.ID != s.ID || result.BootID != testBoot {
			t.Fatal(result, err)
		}
		claimed, err := a.read(s.ID)
		if err != nil || claimed.Blank || claimed.Origin != r.Sandbox.ID || claimed.Disk != r.Disk || claimed.Name != r.Name {
			t.Fatal(claimed, err)
		}
		if _, err = os.Stat(r.Dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("retained pool credentials")
		}
		cfg, err = a.template(claimed)
		if err != nil || strings.Contains(string(cfg), "hybridbox-blank") || strings.Contains(string(cfg), "base64 -d") || !strings.Contains(string(cfg), s.ID) {
			t.Fatal("stale provisioning", err)
		}
		if err = a.discard(t.Context(), s); err == nil {
			t.Fatal("discarded tenant")
		}
	}
}

func TestStoppedGoldenCloneAndIsolation(t *testing.T) {
	a, f, r, s := warmFixture(t)
	mode, err := a.ConfigureCoW(t.Context(), protocol.CoWModeAuto)
	if err != nil || mode != protocol.CoWModeCopy && mode != protocol.CoWModeReflink {
		t.Fatal(mode, err)
	}
	if _, err = a.ConfigureCoW(t.Context(), protocol.CoWModeOverlayRO); err == nil {
		t.Fatal("unsupported mode")
	}
	key := a.goldenKey(s, r.HelperSHA256)
	r.Builder = true
	if err = a.seal(t.Context(), r, key); err == nil {
		t.Fatal("cloned running VM")
	}
	if runtime.GOOS != "darwin" {
		return
	}
	if mode != protocol.CoWModeReflink {
		t.Skip("clone support unavailable")
	}
	f.state = "Stopped"
	for _, path := range []string{filepath.Join(a.home(), r.Name, "disk"), filepath.Join(a.home(), "_disks", r.Disk, "datadisk")} {
		if err = runtimeutil.AtomicWrite(path, []byte("pristine"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = a.seal(t.Context(), r, key); err != nil {
		t.Fatal(err)
	}
	next := record{Sandbox: s, Name: "new", Disk: "work", HelperSHA256: r.HelperSHA256, SourceLabel: r.Disk}
	f.vm = next.Name
	if err = os.MkdirAll(filepath.Join(a.home(), next.Name), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(a.home(), "_disks", next.Disk), 0700); err != nil {
		t.Fatal(err)
	}
	if err = a.cloneGolden(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if err = a.cloneGolden(t.Context(), next); err == nil {
		t.Fatal("overwrote disk")
	}
	for name, path := range map[string]string{"disk": filepath.Join(a.home(), next.Name, "disk"), "datadisk": filepath.Join(a.home(), "_disks", next.Disk, "datadisk")} {
		if err = os.WriteFile(path, []byte("tenant"), 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(a.goldenPath(key), name))
		if err != nil || string(raw) != "pristine" {
			t.Fatal("template mutated")
		}
	}
}

func TestWarmCapacityAndRestartCleanup(t *testing.T) {
	a, f, r, _ := warmFixture(t)
	if err := os.MkdirAll(a.home(), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := a.capacity(t.Context(), false)
	if err != nil || raw.RunningVMs != 1 || raw.AllocatedVCPU != r.Sandbox.Resources.VCPU {
		t.Fatal(raw, err)
	}
	available, err := a.Capacity(t.Context())
	if err != nil || available.RunningVMs != 0 || available.AllocatedVCPU != 0 {
		t.Fatal(available, err)
	}
	if err = a.sweepBlanks(t.Context()); err != nil || f.state != "" {
		t.Fatal("abandoned machine survived", err)
	}
}

func TestCloneRollbackOnOccupiedDestination(t *testing.T) {
	a, f, r, s := warmFixture(t)
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin volume")
	}
	if mode, err := a.ConfigureCoW(t.Context(), protocol.CoWModeAuto); err != nil || mode != protocol.CoWModeReflink {
		t.Skip("requires APFS")
	}
	f.state = "Stopped"
	r.Builder = true
	for _, path := range []string{filepath.Join(a.home(), r.Name, "disk"), filepath.Join(a.home(), "_disks", r.Disk, "datadisk")} {
		if err := runtimeutil.AtomicWrite(path, []byte("clean"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.seal(t.Context(), r, a.goldenKey(s, r.HelperSHA256)); err != nil {
		t.Fatal(err)
	}
	next := record{Sandbox: s, Name: "new", Disk: "work", HelperSHA256: r.HelperSHA256, SourceLabel: r.Disk}
	f.vm = next.Name
	system := filepath.Join(a.home(), next.Name, "disk")
	retained := filepath.Join(a.home(), "_disks", next.Disk, "datadisk")
	if err := os.MkdirAll(filepath.Dir(system), 0700); err != nil {
		t.Fatal(err)
	}
	if err := runtimeutil.AtomicWrite(retained, []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.cloneGolden(t.Context(), next); err == nil {
		t.Fatal("overwrote retained work")
	}
	data, err := os.ReadFile(retained)
	if err != nil || string(data) != "retained" {
		t.Fatal("changed retained work")
	}
	if _, err = os.Lstat(system); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial clone survived")
	}
}

func readyTestPool(t *testing.T, a *Adapter, s protocol.Sandbox, limits protocol.NodeLimits, capacity protocol.NodeCapacity) {
	t.Helper()
	spec := protocol.WarmPoolBucket{Environment: s.Environment.ID, VCPU: s.Resources.VCPU, MemoryMiB: s.Resources.MemoryMiB, DiskGiB: s.Resources.DiskGiB, Target: 1}
	err := a.pool.Configure(t.Context(), []protocol.WarmPoolBucket{spec}, map[string]protocol.Environment{s.Environment.ID: s.Environment}, warmpool.Backend{
		Runtime: s.Runtime, Limits: limits, WorkspaceExists: a.workspaceExists,
		Capacity: func(context.Context) (protocol.NodeCapacity, error) { return capacity, nil },
		Boot: func(_ context.Context, b protocol.Sandbox) (protocol.RuntimeState, error) {
			return protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: testBoot}, nil
		},
		Claim: func(context.Context, warmpool.VM, protocol.Sandbox) (protocol.RuntimeState, error) {
			return protocol.RuntimeState{}, errors.New("unexpected claim")
		},
		Destroy: func(context.Context, protocol.Sandbox) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})
	until := time.Now().Add(3 * time.Second)
	for a.WarmPoolStatus(t.Context()).Buckets[0].Ready == 0 {
		if time.Now().After(until) {
			t.Fatal("blank unavailable")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRetainedWarmDiskMissAndColdReattach(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin runtime")
	}
	a, f, blank, s := warmFixture(t)
	blank.SourceLabel = "golden"
	if err := a.write(blank); err != nil {
		t.Fatal(err)
	}
	retained := filepath.Join(a.home(), "_disks", blank.Disk, "datadisk")
	if err := runtimeutil.AtomicWrite(retained, []byte("retained data"), 0600); err != nil {
		t.Fatal(err)
	}
	old := s
	old.ID = "sb-old"
	if _, err := a.claim(t.Context(), warmpool.VM{Blank: blank.Sandbox, BootID: testBoot}, old); err != nil {
		t.Fatal(err)
	}
	f.state = "Stopped"
	if err := a.DeleteCompute(t.Context(), old.ID); err != nil {
		t.Fatal(err)
	}
	readyTestPool(t, a, s, a.limits(), protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: 100 * gib})
	assertMiss := func(request protocol.Sandbox) {
		t.Helper()
		state, ok, err := a.ClaimWarmVM(t.Context(), request)
		if err != nil || ok || state != (protocol.RuntimeState{}) || a.WarmPoolStatus(t.Context()).Buckets[0].Ready != 1 {
			t.Fatal("retained workspace consumed a blank", state, ok, err)
		}
	}
	assertMiss(s)
	orphan := s
	orphan.WorkDiskID = "orphan"
	if err := runtimeutil.AtomicWrite(filepath.Join(a.home(), "_disks", runtimeutil.ShortID("w", orphan.WorkDiskID), "datadisk"), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	assertMiss(orphan)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	// A new machine needs fresh credentials but must use the old physical
	// workspace even when the original builder's template is unavailable.
	a.run = &fakeRunner{}
	a.cfg.LimaBinary = "/usr/bin/true"
	a.cow.Store(protocol.CoWModeReflink)
	limits := a.limits()
	limits.MaxDiskGiB = 7 // One retained GiB, five for the system, plus metadata.
	a.cfg.NodeLimits = &limits
	if state, err := a.Create(t.Context(), s); err != nil || !state.Ready {
		t.Fatal(state, err)
	}
	r, err := a.read(s.ID)
	if err != nil || r.Blank || r.Origin != "" || r.Name != runtimeutil.ShortID("s", s.ID) || r.Disk != blank.Disk || r.diskID() != blank.Sandbox.ID || r.SourceLabel != blank.SourceLabel || r.ClonePending {
		t.Fatalf("invalid retained binding: %+v %v", r, err)
	}
	if data, err := os.ReadFile(retained); err != nil || string(data) != "retained data" {
		t.Fatal("retained data lost", err)
	}
	if _, err := os.Stat(filepath.Join(a.home(), "_disks", runtimeutil.ShortID("w", s.WorkDiskID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("new workspace allocated", err)
	}
	cfg, err := a.template(r)
	if err != nil || !strings.Contains(string(cfg), `"format": false`) || !strings.Contains(string(cfg), "base64 -d") {
		t.Fatal("unsafe workspace or host provisioning", err)
	}
	c, err := a.Capacity(t.Context())
	if err != nil || c.CommittedDiskBytes-c.ManagedDiskBytes != 6*gib || c.ReservedDiskBytes != 0 {
		t.Fatal("retained workspace counted twice", c, err)
	}
}
