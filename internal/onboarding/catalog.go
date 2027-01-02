package onboarding

import (
	"errors"
	"path/filepath"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const LinuxSlimKernelPath = "/var/lib/hybridbox/images/debian-slim/vmlinux"

func linuxHostFile(name string) string {
	switch name {
	case "kernel":
		return LinuxSlimKernelPath
	case "image":
		return "/var/lib/hybridbox/images/debian-slim/rootfs.ext4"
	case "firecracker-helper":
		return "/usr/local/libexec/sbx-firecracker-helper"
	}
	return ""
}

// Old signed manifests remain readable to authenticate an upgrade's starting point.
func installableRelease(en SignedRelease, platform, arch string) (Release, error) {
	r, err := hostRelease(en, platform, arch)
	if err == nil && r.Environment.ID != "debian-slim-"+arch {
		err = errors.New("node installation requires Debian Slim for the host architecture")
	}
	return r, err
}

func installCatalog(state string, local, source protocol.Environment) error {
	if local.ID != "debian-slim-"+local.Arch || local.ID != source.ID || local.Arch != source.Arch {
		return errors.New("invalid Debian Slim catalog")
	}
	if err := savePrivate(filepath.Join(state, "environments.json"), []protocol.Environment{local}); err != nil {
		return err
	}
	return savePrivate(filepath.Join(state, "source-environments.json"), []protocol.Environment{source})
}
