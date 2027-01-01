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

func TestLegacyUbuntuKernelMapping(t *testing.T) {
	const kernel = "https://example.test/downloads/vmlinux-linux-amd64"
	for _, tc := range []struct {
		name   string
		change func(*protocol.Environment, *protocol.Environment)
		ok     bool
	}{
		{"compressed", nil, true},
		{"plain", func(l, p *protocol.Environment) { p.Kernel = l.Kernel }, true},
		{"same URL", func(l, p *protocol.Environment) { l.Kernel, p.Kernel = kernel, kernel }, true},
		{"kernel digest", func(l, p *protocol.Environment) { p.KernelSHA256 = strings.Repeat("c", 64) }, false},
		{"id", func(l, p *protocol.Environment) { p.ID = "another" }, false},
		{"arch", func(l, p *protocol.Environment) { l.Arch = "arm64" }, false},
		{"local helper", func(l, p *protocol.Environment) { l.HelperPath = "/tmp/local" }, false},
		{"public helper", func(l, p *protocol.Environment) { p.HelperPath = "/tmp/public" }, false},
		{"empty", func(l, p *protocol.Environment) { p.Kernel = "" }, false},
		{"insecure", func(l, p *protocol.Environment) { p.Kernel = "http://example.test/downloads/vmlinux-linux-amd64.zst" }, false},
		{"other origin", func(l, p *protocol.Environment) { p.Kernel = "https://other.test/downloads/vmlinux-linux-amd64.zst" }, false},
		{"wrong path", func(l, p *protocol.Environment) { p.Kernel = kernel + "-other.zst" }, false},
		{"private URL", func(l, p *protocol.Environment) { p.Image = l.Image }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := privateTempDir(t)
			l := protocol.Environment{ID: "ubuntu-2404-amd64", Arch: "amd64", Image: linuxHostFile("image"), ImageSHA256: strings.Repeat("a", 64), Kernel: LinuxKernelPath, KernelSHA256: strings.Repeat("b", 64)}
			p := l
			p.Image, p.Kernel = "https://example.test/downloads/rootfs-linux-amd64.ext4", kernel+".zst"
			if tc.change != nil {
				tc.change(&l, &p)
			}
			if err := installCatalog(state, l, p); err != nil {
				t.Fatal(err)
			}
			slim := protocol.Environment{ID: "debian-slim-amd64", Arch: "amd64", Image: "/new"}
			if err := installCatalog(state, slim, slim); (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
			var entries []protocol.Environment
			if err := readPrivate(filepath.Join(state, "source-environments.json"), &entries); err != nil || len(entries) == 0 || entries[len(entries)-1] != p {
				t.Fatal("changed original approval")
			}
		})
	}
}
