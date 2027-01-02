package onboarding

import (
	"path/filepath"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestCatalogReplacesAllEntries(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		state := privateTempDir(t)
		old := protocol.Environment{ID: "ubuntu-24-04-" + arch, Arch: arch}
		if installCatalog(state, old, old) == nil {
			t.Fatal("accepted obsolete environment")
		}
		local := protocol.Environment{ID: "debian-slim-" + arch, Arch: arch, Image: linuxHostFile("image"), Kernel: linuxHostFile("kernel")}
		if local.Image != "/var/lib/hybridbox/images/debian-slim/rootfs.ext4" || local.Kernel != "/var/lib/hybridbox/images/debian-slim/vmlinux" {
			t.Fatal(local)
		}
		source := local
		source.Image = "https://example.test/downloads/rootfs-linux-" + arch + ".ext4.zst"
		source.Kernel = LinuxKernelURL(source.Image, arch) + ".zst"
		files := map[string]protocol.Environment{"environments.json": local, "source-environments.json": source}
		for name, env := range files {
			if err := savePrivate(filepath.Join(state, name), []protocol.Environment{env, old}); err != nil {
				t.Fatal(err)
			}
		}
		if err := installCatalog(state, local, source); err != nil {
			t.Fatal(err)
		}
		for name, env := range files {
			var got []protocol.Environment
			if err := readPrivate(filepath.Join(state, name), &got); err != nil || len(got) != 1 || got[0] != env {
				t.Fatalf("%s: %v %v", name, got, err)
			}
		}
	}
}
