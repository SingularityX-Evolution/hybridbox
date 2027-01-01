package onboarding

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Node identity, limits, egress policy and VM state never move. These files
// must change as one unit, including the signature used by lazy toolchains.
var releaseFiles = []string{
	"environments.json", "source-environments.json", "bootstrap.json",
	"enrollment-attempt.json", "installation.json", "relay.json",
}

const currentRelease = ".current-release"
const generationPrefix = ".release-metadata-"

// Only accept the exact aliases we create. Never follow a supplied path,
// a nested link, or a symlink in place of the private generation directory.
func metadataPath(path string) (string, error) {
	name := filepath.Base(path)
	if !slices.Contains(releaseFiles, name) {
		return path, nil
	}
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && st.Mode().IsRegular() {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	target, err := os.Readlink(path)
	if err != nil || target != filepath.Join(currentRelease, name) {
		return "", errors.New("invalid node release metadata link")
	}
	dir, err := activeGeneration(filepath.Dir(path))
	if err != nil {
		return "", errors.New("missing or unsafe node release generation")
	}
	return filepath.Join(dir, name), nil
}

func activeGeneration(state string) (string, error) {
	name, err := os.Readlink(filepath.Join(state, currentRelease))
	if err != nil {
		return "", err
	}
	if filepath.Base(name) != name || !strings.HasPrefix(name, generationPrefix) {
		return "", errors.New("invalid node release generation")
	}
	dir := filepath.Join(state, name)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", errors.New("unsafe node release generation")
	}
	return dir, nil
}

func switchLink(path, target string) error {
	tmp := filepath.Join(filepath.Dir(path), protocol.NewID("link"))
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, path)
}

// During migration each alias initially resolves to the exact previous inode.
// An interrupted migration can be retried without publishing any new data.
func linkCurrentMetadata(state string) (string, error) {
	old, err := activeGeneration(state)
	if errors.Is(err, os.ErrNotExist) {
		old, err = os.MkdirTemp(state, generationPrefix)
		if err != nil {
			return "", err
		}
		if err = switchLink(filepath.Join(state, currentRelease), filepath.Base(old)); err != nil {
			os.Remove(old)
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	for _, name := range releaseFiles {
		path := filepath.Join(state, name)
		src, err := metadataPath(path)
		if err != nil {
			return "", err
		}
		if src != path {
			continue
		}
		if st, err := os.Lstat(src); err == nil {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
				return "", errors.New("unsafe node release file")
			}
			dest := filepath.Join(old, name)
			if err := os.Link(src, dest); err != nil {
				if prev, e := os.Lstat(dest); e != nil || !os.SameFile(prev, st) {
					return "", err
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if err := switchLink(path, filepath.Join(currentRelease, name)); err != nil {
			return "", err
		}
	}
	return old, nil
}

// Keep a manually started or still shutting down Agent from racing the
// metadata switch. Release its lock before starting the new service.
func activateRelease(state, stage string) error {
	unlock, err := lockStateFile(filepath.Join(state, "agent.lock"), "stop the active node Agent before upgrading")
	if err != nil {
		return err
	}
	defer unlock()
	previous, err := linkCurrentMetadata(state)
	if err != nil {
		return err
	}
	if err := switchLink(filepath.Join(state, currentRelease), filepath.Base(stage)); err != nil {
		return err
	}
	for _, name := range releaseFiles {
		os.Remove(filepath.Join(previous, name))
	}
	os.Remove(previous)
	return nil
}
