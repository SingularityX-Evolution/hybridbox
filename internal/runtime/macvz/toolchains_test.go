package macvz

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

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
