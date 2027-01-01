package agent

import (
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestRetainedUbuntuStillResolvesToOriginalDisk(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		old := protocol.Environment{ID: "ubuntu-2404-" + arch, Arch: arch, Image: "https://example.test/downloads/ubuntu", ImageSHA256: strings.Repeat("a", 64)}
		runtime := "mac-vz"
		if arch == "amd64" {
			runtime = "linux-firecracker"
			old.Kernel, old.KernelSHA256 = onboarding.LinuxKernelPath, strings.Repeat("c", 64)
		}
		slim := protocol.Environment{ID: "debian-slim-" + arch, Arch: arch, Image: "https://example.test/downloads/slim.zst", ImageSHA256: strings.Repeat("b", 64)}
		cfg := Config{Client: client.Config{NodeID: "node-one", Project: "poc"}, HelperPath: "/node/helper", PublishedEnvironments: []protocol.Environment{slim, old}}
		local := old
		local.Image, local.HelperPath = "/node/old/disk", cfg.HelperPath
		recipes := map[string]protocol.Environment{old.ID: local, slim.ID: slim}
		for _, state := range []string{"running", "stopped"} {
			b := protocol.Sandbox{ID: "sbx-one", Name: "legacy", NodeID: "node-one", Project: "poc", WorkDiskID: "disk-one", Runtime: runtime, Environment: old, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}}
			b.Observed = state
			if got, err := approvedSandbox(cfg, recipes, b); err != nil || got.Environment != local {
				t.Fatalf("%s %s: %v", arch, state, err)
			}
			b.Environment.ImageSHA256 = slim.ImageSHA256
			if _, err := approvedSandbox(cfg, recipes, b); err == nil {
				t.Fatal("accepted changed Ubuntu digest")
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
	local.Kernel, source.Kernel = onboarding.LinuxKernelPath, onboarding.LinuxKernelPath
	if !sameKernel(source, local) {
		t.Fatal("legacy binding rejected")
	}
}
