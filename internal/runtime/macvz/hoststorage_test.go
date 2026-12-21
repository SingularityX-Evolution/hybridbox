package macvz

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestHostTemplateHasOnlyApprovedReadOnlySharesAndSafeDiskLayout(t *testing.T) {
	a, _, s := fixture(t)
	r := record{Sandbox: s, Disk: "w1234567890", HostMounts: []hoststorage.Mount{{Dataset: "clean", Source: "/approved/mount/clean", Target: "/data/clean"}}}
	cfg := map[string]any{}
	if err := a.hostTemplate(r, cfg, "mkdir -p /workspace\n# Plain Lima skips normal disk setup\nlegacy disk commands\nchown sbx /workspace\n"); err != nil {
		t.Fatal(err)
	}
	if cfg["plain"] != false || cfg["mountType"] != "virtiofs" {
		t.Fatal("host shares require non-plain virtiofs")
	}
	mounts := cfg["mounts"].([]any)
	if len(mounts) != 1 {
		t.Fatal("unexpected extra shares")
	}
	m := mounts[0].(map[string]any)
	if m["location"] != "/approved/mount/clean" || m["mountPoint"] != "/data/clean" || m["writable"] != false {
		t.Fatalf("bad share: %v", m)
	}
	disk := cfg["additionalDisks"].([]any)[0].(map[string]any)
	if disk["format"] != false {
		t.Fatal("Lima must not reformat workspace")
	}
	p := cfg["provision"].([]any)
	boot := p[1].(map[string]any)["script"].(string)
	for _, want := range []string{"blockdev --getsize64 /dev/vdb", "wipefs --noheadings", "sfdisk /dev/vdb", "lima-w1234567890", "blkid -s LABEL", "/dev/vdb1"} {
		if !strings.Contains(boot, want) {
			t.Fatalf("disk safety check missing %q", want)
		}
	}
	system := p[2].(map[string]any)["script"].(string)
	if strings.Contains(system, "legacy disk commands") || !strings.Contains(system, "mount -o nodev,nosuid /dev/vdb1 /workspace") {
		t.Fatal("wrong host workspace layout")
	}
	f := cfg["portForwards"].([]any)[0].(map[string]any)
	if f["ignore"] != true || f["guestIPMustBeZero"] != false || f["proto"] != "any" {
		t.Fatal("automatic port forwarding remains enabled")
	}
	if _, ok := cfg["forwardAgent"]; ok {
		t.Fatal("unknown Lima field")
	}
	legacy := map[string]any{"plain": true}
	if err := a.hostTemplate(record{}, legacy, ""); err != nil || len(legacy) != 1 || legacy["plain"] != true {
		t.Fatal("legacy template changed")
	}
}

func TestHostMountHealthPinsVirtiofsTagAndReadOnly(t *testing.T) {
	m := hoststorage.Mount{Source: "/approved/mount/clean", Target: "/data/clean"}
	h := sha256.Sum256([]byte(m.Source + ":" + m.Target))
	cmd := hostMountHealthCommand([]hoststorage.Mount{m})
	for _, want := range []string{fmt.Sprintf("lima-%x", h[:8]), "-o SOURCE", "-o FSTYPE", "= virtiofs", "grep -qx ro", "--mountpoint '/data/clean'"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("health lacks %q", want)
		}
	}
}

func TestHostProbeFailureUsesFixedStageCodesWithoutGuestOutput(t *testing.T) {
	for code, want := range map[int]string{71: "HostStorageMountSourceMismatch", 72: "HostStorageMountTypeMismatch", 73: "HostStorageMountNotReadOnly", 74: "HostStorageMountUnreadable", 255: "HostStorageSSHUnavailable"} {
		err := exec.Command("/bin/sh", "-c", fmt.Sprintf("exit %d", code)).Run()
		if got := hostProbeFailure(context.Background(), fmt.Errorf("untrusted guest output: %w", err)); got != want {
			t.Fatalf("code %d: %s", code, got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := hostProbeFailure(ctx, context.Canceled); got != "HostStorageGuestProbeContextExpired" {
		t.Fatal(got)
	}
}

func TestHostRecipeCannotBeRemovedOrReplacedAndPolicyRemovalFailsClosed(t *testing.T) {
	a, _, s := fixture(t)
	r := record{Sandbox: s, HostMounts: []hoststorage.Mount{{Dataset: "clean", Target: "/data/clean", Source: "/approved/mount/clean"}}}
	if owned, err := a.checkHostRecipe(r, s); !owned || err == nil {
		t.Fatal("host -> empty recipe accepted")
	}
	// A newly approved host ID must never be added to an existing plain VM.
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	_ = os.Chmod(dir, 0700)
	file := filepath.Join(dir, "policy.json")
	data, _ := json.Marshal(map[string]hoststorage.Policy{"clean": {Project: s.Project, Owner: s.Owner, MountRoot: "/missing/mount", Subdir: "clean", Device: 1, RootInode: 2, Inode: 3}})
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	a.cfg.HostStorageFile = file
	s.Mounts = []protocol.Mount{{Dataset: "clean", Target: "/data/clean", ReadOnly: true, Required: true}}
	if _, err := a.checkHostRecipe(record{Sandbox: s}, s); err == nil {
		t.Fatal("unavailable new host source accepted")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if owned, err := a.checkHostRecipe(r, s); !owned || err == nil {
		t.Fatal("removed policy did not fail closed")
	}
}

func TestLimaAmbientOverridesRejectedForHostShares(t *testing.T) {
	a, _, _ := fixture(t)
	if err := a.rejectHostOverrides(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(a.home(), "_config"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.home(), "_config", "default.yaml"), []byte("mounts: []"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.rejectHostOverrides(); err == nil {
		t.Fatal("ambient merged defaults accepted")
	}
}

func TestStartAndCreateReplayRejectRemovingRecordedHostShare(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mac lifecycle requires Darwin")
	}
	for _, action := range []string{"start", "create"} {
		t.Run(action, func(t *testing.T) {
			a, f, s := fixture(t)
			if _, err := a.Create(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			r, err := a.read(s.ID)
			if err != nil {
				t.Fatal(err)
			}
			r.HostMounts = []hoststorage.Mount{{Dataset: "clean", Target: "/data/clean", Source: "/approved/mount/clean"}}
			if err = a.write(r); err != nil {
				t.Fatal(err)
			}
			before := len(f.calls)
			if action == "start" {
				_, err = a.Start(context.Background(), s)
			} else {
				_, err = a.Create(context.Background(), s)
			}
			if err == nil || !strings.Contains(err.Error(), "host storage policy changed") {
				t.Fatalf("host recipe removal accepted: %v", err)
			}
			for _, call := range f.calls[before:] {
				if strings.Contains(call, " start ") {
					t.Fatalf("rejected replay launched VM: %s", call)
				}
			}
		})
	}
}
