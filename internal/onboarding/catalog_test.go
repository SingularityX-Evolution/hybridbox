package onboarding

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestUpgradeKeepsApprovedUbuntuPair(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		state := filepath.Join(t.TempDir(), "state")
		old := protocol.Environment{ID: "ubuntu-2404-" + arch, Arch: arch, Image: filepath.Join(state, "releases/old/image.img"), ImageSHA256: strings.Repeat("a", 64)}
		if arch == "amd64" {
			old.Image, old.Kernel, old.KernelSHA256 = linuxHostFile("image"), LinuxKernelPath, strings.Repeat("b", 64)
		}
		public := old
		public.Image = "https://example.test/downloads/ubuntu"
		if err := installCatalog(state, old, public); err != nil {
			t.Fatal(err)
		}
		slim := protocol.Environment{ID: "debian-slim-" + arch, Arch: arch, ImageSHA256: strings.Repeat("c", 64)}
		r := Release{Environment: slim, Arch: arch}
		slim.Image = r.hostFile("image")
		if slim.Image == linuxHostFile("image") || r.hostFile("kernel") == LinuxKernelPath {
			t.Fatal("upgrade replaces a legacy disk or kernel")
		}
		source := slim
		source.Image = "https://example.test/downloads/base.zst"
		for range 2 {
			if err := installCatalog(state, slim, source); err != nil {
				t.Fatal(err)
			}
			for file, want := range map[string][]protocol.Environment{"environments.json": {slim, old}, "source-environments.json": {source, public}} {
				var got []protocol.Environment
				if err := readPrivate(filepath.Join(state, file), &got); err != nil || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
					t.Fatalf("%s: %v %v", file, got, err)
				}
			}
		}
		public.ImageSHA256 = strings.Repeat("d", 64)
		if err := savePrivate(filepath.Join(state, "source-environments.json"), []protocol.Environment{public}); err != nil {
			t.Fatal(err)
		}
		if installCatalog(state, slim, source) == nil {
			t.Fatal("accepted mismatched legacy digest")
		}
	}
}
