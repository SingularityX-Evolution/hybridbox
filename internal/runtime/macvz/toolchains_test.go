package macvz

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type toolchainProbeRunner struct {
	*fakeRunner
	code int
}

func (f *toolchainProbeRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	if name == "ssh" && strings.Contains(args[len(args)-1], "--mountpoint '/mnt/hbx-tools'") {
		return nil, exec.CommandContext(ctx, "/bin/sh", "-c", fmt.Sprintf("exit %d", f.code)).Run()
	}
	return f.fakeRunner.Run(ctx, env, input, name, args...)
}

func TestToolchainOnlyProbeFailure(t *testing.T) {
	a, f, s := fixture(t)
	defer a.Close()
	f.state = "Running"
	s.Toolchains = true
	r := record{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID), Dir: t.TempDir(), ToolchainSHA256: strings.Repeat("a", 64)}
	a.cfg.AccountingRoot = t.TempDir()
	dir := filepath.Join(a.cfg.AccountingRoot, "toolchains", r.ToolchainSHA256)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(r.Dir, "known_hosts"), filepath.Join(dir, "layer.ext4")} {
		if err := os.WriteFile(path, []byte("fixture"), 0444); err != nil {
			t.Fatal(err)
		}
	}
	for code, want := range map[int]string{71: "HostStorageMountSourceMismatch", 72: "HostStorageMountTypeMismatch", 73: "HostStorageMountNotReadOnly", 74: "HostStorageMountUnreadable"} {
		a.run = &toolchainProbeRunner{fakeRunner: f, code: code}
		if state, err := a.inspect(t.Context(), r); err != nil || state.Ready || state.Reason != want {
			t.Fatalf("exit %d: got %+v, %v, want %s", code, state, err, want)
		}
	}
}

func TestToolchainShareAndLazyFetch(t *testing.T) {
	a, _, s := fixture(t)
	r := record{Sandbox: s, Name: "test", Disk: "w1234567890", Dir: filepath.Dir(a.recPath(s.ID))}
	if err := os.MkdirAll(r.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"host_key", "host_key.pub", "user_key.pub"} {
		if err := os.WriteFile(filepath.Join(r.Dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a.cfg.AccountingRoot = t.TempDir()
	sha := strings.Repeat("a", 64)
	dir := filepath.Join(a.cfg.AccountingRoot, "toolchains", sha)
	calls := 0
	a.cfg.ToolchainCache = func(context.Context, protocol.Environment, int) (string, error) {
		calls++
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return sha, os.WriteFile(filepath.Join(dir, "layer.ext4"), []byte("fixture"), 0444)
	}
	if err := a.prepareToolchains(t.Context(), &r); err != nil || calls != 0 {
		t.Fatal("unexpected fetch")
	}
	r.Sandbox.Toolchains = true
	if err := a.prepareToolchains(t.Context(), &r); err != nil || calls != 1 {
		t.Fatal(err)
	}
	raw, err := a.template(r)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	m := cfg["mounts"].([]any)[0].(map[string]any)
	if cfg["mountType"] != "virtiofs" || m["location"] != dir || m["writable"] != false || m["mountPoint"] != "/mnt/hbx-tools" || !strings.Contains(string(raw), "loop,ro,noload,nodev,nosuid /mnt/hbx-tools/layer.ext4 /opt/toolchains") {
		t.Fatal("missing read-only mount")
	}
	// Locality is provisioned before the optional layer is available.
	local := r
	local.Sandbox = localitySandbox(t, s, false)
	for _, tools := range []bool{false, true} {
		local.Sandbox.Toolchains = tools
		template, err := a.template(local)
		if err != nil {
			t.Fatal(err)
		}
		var plan struct {
			Provision []struct{ Mode, Script string }
		}
		if err := json.Unmarshal(template, &plan); err != nil {
			t.Fatal(err)
		}
		var script string
		for _, step := range plan.Provision {
			if step.Mode == "system" {
				script = step.Script
			}
		}
		start := strings.Index(script, "hbx-locality initialize")
		mount := strings.Index(script, toolchainMountScript)
		if start < 0 || strings.Contains(script, "python3") || (mount >= 0) != tools || tools && mount <= start {
			t.Fatalf("locality depends on toolchain mount (tools=%t)", tools)
		}
		check := exec.CommandContext(t.Context(), "/bin/sh", "-n")
		check.Stdin = strings.NewReader(script)
		if output, err := check.CombinedOutput(); err != nil {
			t.Fatalf("invalid provision script: %v %s", err, output)
		}
	}
	r.ToolchainSHA256 = "../escape"
	if _, err = a.template(r); err == nil {
		t.Fatal("accepted traversal")
	}
	r.ToolchainSHA256 = sha
	if err = os.Symlink("/workspace", filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if _, err = a.template(r); err == nil {
		t.Fatal("exported unexpected share contents")
	}
}
