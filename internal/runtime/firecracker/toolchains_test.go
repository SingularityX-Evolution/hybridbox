package firecracker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestReadOnlyToolchainDrive(t *testing.T) {
	h := Helper{}
	for _, test := range []struct {
		mode           protocol.CoWMode
		origin, device string
	}{
		{protocol.CoWModeCopy, "", "vdc"}, {protocol.CoWModeOverlayRO, "", "vde"}, {protocol.CoWModeOverlayRO, "claimed", "vdd"},
	} {
		r := fcRecord{CoW: test.mode, Origin: test.origin}
		plain := h.bootCalls(r)
		for _, c := range plain {
			if c.path == "/drives/toolchains" {
				t.Fatal("unrequested toolchain drive")
			}
		}
		r.Sandbox.Toolchains = true
		calls := h.bootCalls(r)
		last := calls[len(calls)-1]
		if len(calls) != len(plain)+1 || last.path != "/drives/toolchains" || last.body["is_read_only"] != true || last.body["path_on_host"] != "/toolchains.ext4" ||
			!strings.Contains(calls[1].body["boot_args"].(string), "hbx.toolchains="+test.device) ||
			calls[3].path != "/drives/workspace" {
			t.Fatal(calls)
		}
	}
}

func TestToolchainJailLink(t *testing.T) {
	state, jail := t.TempDir(), t.TempDir()
	digest := strings.Repeat("b", 64)
	dir := filepath.Join(state, "toolchains", digest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "layer.ext4")
	if err := os.WriteFile(src, []byte("layer"), 0444); err != nil {
		t.Fatal(err)
	}
	if err := linkToolchains(state, jail, digest); err != nil {
		t.Fatal(err)
	}
	if err := linkToolchains(state, jail, digest); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(jail, "toolchains.ext4")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	if err := linkToolchains(state, jail, digest); err == nil {
		t.Fatal("accepted symlink in jail")
	}
	if err := linkToolchains(state, jail, "../escape"); err == nil {
		t.Fatal("accepted path as digest")
	}
}
