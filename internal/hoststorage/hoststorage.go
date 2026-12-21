// Package hoststorage resolves node-owned, read-only filesystem shares. Public
// profiles contain opaque IDs; neither control requests nor guests choose paths.
package hoststorage

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const Scheme = "host-readonly://"

type Policy struct {
	Project   string `json:"project"`
	Owner     string `json:"owner"`
	MountRoot string `json:"mount_root"`
	Subdir    string `json:"subdir"`
	Device    uint64 `json:"device"`
	RootInode uint64 `json:"root_inode"`
	Inode     uint64 `json:"inode"`
}

type Mount struct {
	Dataset string `json:"dataset"`
	Target  string `json:"target"`
	Source  string `json:"source"`
	Policy  Policy `json:"policy"`
}

func IsProfile(p protocol.StorageProfile) bool { return strings.HasPrefix(p.MetaURL, Scheme) }
func ValidateProfile(p protocol.StorageProfile) error {
	if !protocol.ValidID(p.ID) || p.MetaURL != Scheme+p.ID || !p.ReadOnly || p.SecretRef != "" {
		return errors.New("host-readonly profile requires an exact opaque ID, read-only policy and no secret")
	}
	return nil
}

func Load(filename string) (map[string]Policy, error) {
	policies := map[string]Policy{}
	if filename == "" {
		return policies, nil
	}
	clean, err := filepath.EvalSymlinks(filename)
	st, e := os.Lstat(filename)
	if err != nil || e != nil || !filepath.IsAbs(filename) || clean != filename || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 256<<10 {
		return nil, errors.New("host storage policy must be a private regular absolute file without symlinks")
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) {
		return nil, errors.New("host storage policy owner differs from node user")
	}
	parent, e := os.Stat(filepath.Dir(filename))
	if e != nil || parent.Mode().Perm()&0077 != 0 {
		return nil, errors.New("host storage policy directory must be private")
	}
	f, e := os.Open(filename)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(st, opened) {
		return nil, errors.New("host storage policy changed during open")
	}
	dec := json.NewDecoder(io.LimitReader(f, 256<<10+1))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&policies); err != nil {
		return nil, errors.New("invalid host storage policy JSON")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, errors.New("trailing host storage policy data")
	}
	if len(policies) > 64 {
		return nil, errors.New("host storage policy exceeds profile limit")
	}
	for id, p := range policies {
		if !protocol.ValidID(id) || p.Project == "" || p.Owner == "" {
			return nil, errors.New("host storage policy requires explicit project and owner")
		}
		if _, e = sourceShape(p); e != nil {
			return nil, e
		}
	}
	return policies, nil
}

func sourceShape(p Policy) (string, error) {
	root := filepath.Clean(p.MountRoot)
	if root == string(filepath.Separator) || !filepath.IsAbs(root) || root != p.MountRoot || p.Subdir == "" || p.Subdir == "." || filepath.IsAbs(p.Subdir) || filepath.Clean(p.Subdir) != p.Subdir || strings.HasPrefix(p.Subdir, "..") || strings.ContainsAny(root+p.Subdir, "\x00\r\n\t") || p.Device == 0 || p.RootInode == 0 || p.Inode == 0 {
		return "", errors.New("host storage source must be an explicit pinned mounted subdirectory")
	}
	target := filepath.Join(root, p.Subdir)
	return target, nil
}

func source(p Policy) (string, error) {
	target, e := sourceShape(p)
	if e != nil {
		return "", e
	}
	root := p.MountRoot
	for _, dir := range []string{root, target} {
		resolved, e := filepath.EvalSymlinks(dir)
		st, err := os.Lstat(dir)
		if e != nil || err != nil || resolved != dir || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("host storage source unavailable or contains symlinks")
		}
	}
	r, e := os.Stat(root)
	if e != nil {
		return "", errors.New("host mount disappeared")
	}
	t, e := os.Stat(target)
	if e != nil {
		return "", errors.New("host source disappeared")
	}
	parent, e := os.Stat(filepath.Dir(root))
	if e != nil {
		return "", errors.New("host mount parent unavailable")
	}
	rs, rok := r.Sys().(*syscall.Stat_t)
	ts, tok := t.Sys().(*syscall.Stat_t)
	ps, pok := parent.Sys().(*syscall.Stat_t)
	if !rok || !tok || !pok || uint64(rs.Dev) != p.Device || uint64(ts.Dev) != p.Device || uint64(rs.Ino) != p.RootInode || uint64(ts.Ino) != p.Inode || rs.Dev == ps.Dev {
		return "", errors.New("host filesystem mount or approved source identity changed")
	}
	return target, nil
}

// Resolve is repeated for every operation/health check, so deleting, replacing
// or narrowing the private policy immediately fails closed on the node.
func Resolve(filename string, b protocol.Sandbox) ([]Mount, error) {
	policies, e := Load(filename)
	if e != nil {
		return nil, e
	}
	var out []Mount
	for _, m := range b.Mounts {
		p, ok := policies[m.Dataset]
		if !ok {
			continue
		}
		if b.Runtime != "mac-vz" || b.TrustedLab || b.Project != p.Project || b.Owner != p.Owner || !m.Required || !m.ReadOnly || !strings.HasPrefix(m.Target, "/data/") || filepath.Clean(m.Target) != m.Target || strings.ContainsAny(m.Target, "\x00\r\n\t '") {
			return nil, errors.New("host share owner, project, runtime or read-only boundary rejected")
		}
		src, e := source(p)
		if e != nil {
			return nil, e
		}
		out = append(out, Mount{Dataset: m.Dataset, Target: m.Target, Source: src, Policy: p})
	}
	return out, nil
}

func ValidateSandbox(filename string, b protocol.Sandbox, profiles []protocol.StorageProfile) error {
	hostCount := 0
	byID := map[string]protocol.StorageProfile{}
	for _, p := range profiles {
		byID[p.ID] = p
	}
	for _, m := range b.Mounts {
		p := byID[m.Dataset]
		if IsProfile(p) {
			if p.Project != b.Project {
				return errors.New("host dataset profile belongs to a different project")
			}
			if e := ValidateProfile(p); e != nil {
				return e
			}
			hostCount++
		}
	}
	resolved, e := Resolve(filename, b)
	if e != nil {
		return e
	}
	if hostCount != len(resolved) {
		return errors.New("host storage profile is not approved by this node")
	}
	if hostCount > 0 && hostCount != len(b.Mounts) {
		return errors.New("mixing host and JuiceFS mounts in one sandbox is not supported")
	}
	for _, m := range resolved {
		if !IsProfile(byID[m.Dataset]) {
			return errors.New("node host policy does not match public profile backend")
		}
	}
	return nil
}
