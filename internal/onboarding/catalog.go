package onboarding

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Never replace the files referenced by existing Firecracker overlay records.
const LinuxSlimKernelPath = "/var/lib/hybridbox/images/debian-slim/vmlinux"

func (r Release) hostFile(name string) string {
	if r.Environment.ID == "debian-slim-"+r.Arch {
		switch name {
		case "kernel":
			return LinuxSlimKernelPath
		case "image":
			return "/var/lib/hybridbox/images/debian-slim/rootfs.ext4"
		}
	}
	return linuxHostFile(name)
}

// Retain the exact node-approved Ubuntu pair, including its original local
// paths. A stopped VZ instance can still boot from its private disk even when
// the original download is gone. Never synthesize approval from a VM request.
func installCatalog(state string, local, source protocol.Environment) error {
	localPath := filepath.Join(state, "environments.json")
	sourcePath := filepath.Join(state, "source-environments.json")
	locals, sources := []protocol.Environment{local}, []protocol.Environment{source}
	if local.ID == "debian-slim-"+local.Arch {
		var old, published []protocol.Environment
		for file, dst := range map[string]*[]protocol.Environment{localPath: &old, sourcePath: &published} {
			if err := readPrivate(file, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		legacy := "ubuntu-2404-" + local.Arch
		for _, e := range old {
			if e.ID == legacy {
				locals = append(locals, e)
			}
		}
		for _, e := range published {
			if e.ID == legacy {
				sources = append(sources, e)
			}
		}
		if len(locals) != len(sources) || len(locals) > 2 {
			return errors.New("incomplete or duplicate legacy environment")
		}
		if len(locals) == 2 {
			l, p := locals[1], sources[1]
			if l.ID != p.ID || l.Arch != p.Arch || l.Arch != local.Arch ||
				l.ImageSHA256 != p.ImageSHA256 || l.KernelSHA256 != p.KernelSHA256 ||
				l.HelperPath != "" || p.HelperPath != "" || l.Image == local.Image ||
				!validArtifactURL(p.Image) || !legacyKernelMatches(l, p) {
				return errors.New("inconsistent legacy environment")
			}
		}
	}
	if err := savePrivate(localPath, locals); err != nil {
		return err
	}
	return savePrivate(sourcePath, sources)
}

func legacyKernelMatches(local, public protocol.Environment) bool {
	if local.Kernel == "" {
		return public.Kernel == "" && local.KernelSHA256 == "" && local.Image != linuxHostFile("image")
	}
	if local.KernelSHA256 == "" {
		return false
	}
	if local.Kernel == public.Kernel {
		return local.Kernel == LinuxKernelPath || validArtifactURL(public.Kernel)
	}
	kernel := LinuxKernelURL(public.Image, public.Arch)
	return local.Kernel == LinuxKernelPath && kernel != "" && validArtifactURL(public.Kernel) &&
		strings.HasSuffix(public.Kernel, ".zst") && public.Kernel == kernel+".zst"
}
