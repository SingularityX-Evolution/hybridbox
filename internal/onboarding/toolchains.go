package onboarding

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// EnrolledToolchains uses the same trust anchor as node connect. A sandbox can
// request the layer but cannot select its URL, digest, host path or permissions.
func EnrolledToolchains(ctx context.Context, state string, env protocol.Environment, minFree int) (string, error) {
	var b Bootstrap
	var a Attempt
	if err := readPrivate(filepath.Join(state, "bootstrap.json"), &b); err != nil {
		return "", err
	}
	if err := readPrivate(filepath.Join(state, "enrollment-attempt.json"), &a); err != nil {
		return "", err
	}
	r, err := hostRelease(b.Release, "darwin", env.Arch)
	if err != nil {
		return "", err
	}
	if err = checkPinned(a, b, r); err != nil {
		return "", err
	}
	return cacheToolchains(ctx, PublicClient(), state, r, env, minFree)
}

// HostToolchains is called only after the Linux helper validates the fixed,
// root-owned envelope path. No network location is accepted from the agent.
func HostToolchains(ctx context.Context, state, manifest string, env protocol.Environment, minFree int) (string, error) {
	var en SignedRelease
	if err := readPrivate(manifest, &en); err != nil {
		return "", err
	}
	r, err := hostRelease(en, "linux", env.Arch)
	if err != nil {
		return "", err
	}
	return cacheToolchains(ctx, PublicClient(), state, r, env, minFree)
}

func cacheToolchains(ctx context.Context, client *http.Client, state string, r Release, env protocol.Environment, minFree int) (string, error) {
	if r.Environment.ID != env.ID || r.Arch != env.Arch || r.Environment.ImageSHA256 != env.ImageSHA256 || r.Environment.KernelSHA256 != env.KernelSHA256 {
		return "", errors.New("toolchains do not match the installed base")
	}
	for _, item := range r.Artifacts {
		if item.Name != "toolchains" {
			continue
		}
		raw := item.installed()
		dir, err := layerDir(state, raw.SHA256)
		if err != nil {
			return "", err
		}
		for _, p := range []string{filepath.Dir(dir), dir} {
			if err = privateDir(p); err != nil {
				return "", err
			}
		}
		// Lock the directory itself so there is no lock file in the share.
		f, err := os.Open(dir)
		if err != nil {
			return "", err
		}
		defer f.Close()
		for {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				break
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		if err != nil {
			return "", err
		}
		if err = ensureToolchainLayer(ctx, client, dir, item, minFree); err != nil {
			return "", err
		}
		if _, err = ToolchainFile(state, raw.SHA256); err != nil {
			return "", err
		}
		return raw.SHA256, nil
	}
	return "", errors.New("this release does not include toolchains")
}

// The digest directory is exported wholesale over VirtioFS. Hold its flock
// across recovery and publication, keeping all new scratch files outside it.
func ensureToolchainLayer(ctx context.Context, client *http.Client, dir string, item Artifact, minFree int) error {
	info, err := cleanToolchainTemps(dir)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "layer.ext4")
	if info != nil && matchesFile(path, item.installed()) {
		if info.Mode() != 0444 {
			return os.Chmod(path, 0444)
		}
		return nil
	}

	// Reuse the same private sibling after a killed transfer so its partial
	// files are reclaimed before checking the free-space budget.
	stage := filepath.Join(filepath.Dir(dir), ".staging-"+filepath.Base(dir))
	if err := privateDir(stage); err != nil {
		return err
	}
	stale, err := cleanToolchainTemps(stage)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, "layer.ext4")
	if stale != nil {
		if err := os.Remove(staged); err != nil {
			return err
		}
	}
	// Both the plain and zstd paths verify, chmod 0444 and sync before returning.
	if err := (downloadOptions{backoff: time.Second}).download(ctx, client, item, staged, minFree); err != nil {
		return err
	}
	return os.Rename(staged, path)
}

// Older installers created temporary files inside the share itself.
func cleanToolchainTemps(dir string) (os.FileInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var layer os.FileInfo
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return nil, errors.New("unsafe toolchain cache file")
		}
		switch {
		case name == "layer.ext4":
			layer = info
		case strings.HasPrefix(name, ".download-"), strings.HasPrefix(name, ".unpack-"):
			if err := os.Remove(path); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("unexpected toolchain cache contents")
		}
	}
	return layer, nil
}

func layerDir(state, sha string) (string, error) {
	if !filepath.IsAbs(state) || state != filepath.Clean(state) || !layerDigest.MatchString(sha) {
		return "", errors.New("invalid toolchain cache location")
	}
	if info, e := os.Lstat(state); e != nil || !info.IsDir() {
		return "", errors.New("invalid toolchain cache root")
	}
	dir := filepath.Join(state, "toolchains", sha)
	if err := noSymlinkParents(state, dir); err != nil {
		return "", err
	}
	return dir, nil
}

var layerDigest = regexp.MustCompile("^[a-f0-9]{64}$")

// ToolchainFile permits sharing only a single sealed regular file, including
// on VZ where the transport exports its enclosing directory.
func ToolchainFile(state, sha string) (string, error) {
	dir, err := layerDir(state, sha)
	if err != nil {
		return "", err
	}
	items, err := os.ReadDir(dir)
	if err != nil || len(items) != 1 || items[0].Name() != "layer.ext4" {
		return "", errors.New("unexpected toolchain cache contents")
	}
	info, err := items[0].Info()
	if err != nil || !info.Mode().IsRegular() || info.Mode() != 0444 || info.Size() == 0 {
		return "", errors.New("invalid read-only toolchain file")
	}
	return filepath.Join(dir, "layer.ext4"), nil
}
