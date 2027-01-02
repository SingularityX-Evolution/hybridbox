package agent

import (
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestRemovedRecipeCannotResolveToSlimDisk(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		old := protocol.Environment{ID: "ubuntu-2404-" + arch, Arch: arch, Image: "https://example.test/downloads/ubuntu", ImageSHA256: strings.Repeat("a", 64)}
		runtime := "mac-vz"
		if arch == "amd64" {
			runtime = "linux-firecracker"
			old.Kernel, old.KernelSHA256 = "https://example.test/old", strings.Repeat("c", 64)
		}
		slim := protocol.Environment{ID: "debian-slim-" + arch, Arch: arch, Image: "https://example.test/downloads/slim.zst", ImageSHA256: strings.Repeat("b", 64)}
		if arch == "amd64" {
			slim.Kernel, slim.KernelSHA256 = "https://example.test/slim", strings.Repeat("d", 64)
		}
		cfg := Config{Client: client.Config{NodeID: "node-one", Project: "poc"}, HelperPath: "/node/helper", PublishedEnvironments: []protocol.Environment{slim}}
		local := slim
		local.Image, local.HelperPath = "/node/slim/disk", cfg.HelperPath
		recipes := map[string]protocol.Environment{slim.ID: local}
		for _, state := range []string{"running", "stopped"} {
			b := protocol.Sandbox{ID: "sbx-one", Name: "legacy", NodeID: "node-one", Project: "poc", WorkDiskID: "disk-one", Runtime: runtime, Environment: old, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}}
			b.Observed = state
			if _, err := approvedSandbox(cfg, recipes, b); err == nil {
				t.Fatal("accepted removed environment")
			}
			b.Environment = slim
			if got, err := approvedSandbox(cfg, recipes, b); err != nil || got.Environment != local {
				t.Fatalf("%s %s: %v", arch, state, err)
			}
			b.Environment.ImageSHA256 = old.ImageSHA256
			if _, err := approvedSandbox(cfg, recipes, b); err == nil {
				t.Fatal("accepted changed digest")
			}
		}
	}
}

func TestSlimKernelBinding(t *testing.T) {
	local := protocol.Environment{ID: "debian-slim-amd64", Arch: "amd64", Kernel: onboarding.LinuxSlimKernelPath}
	source := local
	source.Image = "https://example.test/downloads/rootfs-linux-amd64.ext4.zst"
	source.Kernel = "https://example.test/downloads/vmlinux-linux-amd64.zst"
	if !sameKernel(source, local) {
		t.Fatal("compressed kernel not mapped to private slim path")
	}
	source.Kernel += ".other"
	if sameKernel(source, local) {
		t.Fatal("unapproved kernel mapped to private path")
	}
	local.Kernel = onboarding.LinuxKernelPath
	source.Kernel = "https://example.test/downloads/vmlinux-linux-amd64.zst"
	if sameKernel(source, local) {
		t.Fatal("unexpected kernel path accepted")
	}
}
