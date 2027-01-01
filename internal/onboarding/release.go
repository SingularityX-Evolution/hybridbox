package onboarding

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const maxReleaseBytes int64 = 8 << 30

func SupportedTarget(platform, arch string) bool {
	return platform == "darwin" && arch == "arm64" || platform == "linux" && (arch == "amd64" || arch == "arm64")
}

func requiredArtifactFiles(platform, arch string) map[string]string {
	files := map[string]string{"hbx": "hbx", "guest-helper": "sbx-guest-helper-linux-" + arch, "image": "image.img"}
	if platform == "darwin" {
		files["lima"] = "lima.tar.gz"
	} else {
		files["kernel"] = "vmlinux"
		files["firecracker-helper"] = "sbx-firecracker-helper"
	}
	return files
}

func optionalArtifactFiles(platform, arch string) map[string]string {
	return map[string]string{"toolchains": "toolchains.ext4", "juicefs": "juicefs-1.3.1-linux-" + arch + ".tar.gz"}
}

func knownArtifactFiles(platform, arch string) map[string]string {
	files := requiredArtifactFiles(platform, arch)
	maps.Copy(files, optionalArtifactFiles(platform, arch))
	return files
}

func HTTPSOrigin(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("server must be an HTTPS origin without credentials, path or query")
	}
	return strings.TrimRight(raw, "/"), nil
}
func validDownloadURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && !strings.ContainsAny(raw, " \\#")
}
func validArtifactURL(raw string) bool {
	if !validDownloadURL(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	return u.Path != "" && u.Path != "/" && path.Clean(u.Path) == u.Path &&
		!strings.ContainsAny(u.Path, "\\\x00\r\n") && !strings.Contains(strings.ToLower(u.EscapedPath()), "%2f")
}

func PublicClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	// Enrollment JSON calls have their own 30s contexts. Downloads have an
	// idle read budget instead of a fixed end-to-end deadline.
	return &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !validDownloadURL(req.URL.String()) {
			return errors.New("unsafe download redirect")
		}
		return nil
	}}
}

// CanonicalJSON produces the exact compact, sorted-key envelope pinned by
// the generated installer, independently of JSON field order on the wire.
func (en SignedRelease) CanonicalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"payload": en.Payload, "public_key": en.PublicKey, "signature": en.Signature})
}

// VerifyManifest checks the signed download list without assuming the gateway
// installs components locally. DecodeRelease additionally enforces host policy.
func VerifyManifest(en SignedRelease) (Release, error) {
	var r Release
	pub, e := base64.StdEncoding.DecodeString(en.PublicKey)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return r, errors.New("invalid release signing key")
	}
	raw, e := base64.StdEncoding.DecodeString(en.Payload)
	if e != nil || len(raw) > 1<<20 {
		return r, errors.New("invalid signed release payload")
	}
	sig, e := base64.StdEncoding.DecodeString(en.Signature)
	if e != nil || !ed25519.Verify(pub, raw, sig) {
		return r, errors.New("release signature verification failed")
	}
	if e = strictJSON(raw, &r); e != nil {
		return r, errors.New("invalid release manifest")
	}
	if !protocol.ValidID(r.Version) || !SupportedTarget(r.OS, r.Arch) || len(r.Artifacts) == 0 || len(r.Artifacts) > 16 {
		return r, errors.New("invalid release version, target or component count")
	}
	files := knownArtifactFiles(r.OS, r.Arch)
	seen := map[string]bool{}
	var total int64
	for _, a := range r.Artifacts {
		if _, ok := files[a.Name]; !ok || seen[a.Name] {
			return r, errors.New("release contains unknown or duplicate component")
		}
		seen[a.Name] = true
		digest, e := hex.DecodeString(a.SHA256)
		if e != nil || len(digest) != sha256.Size || a.SHA256 != strings.ToLower(a.SHA256) || !validArtifactURL(a.URL) || a.Size <= 0 || a.Size > maxReleaseBytes {
			return r, errors.New("invalid component URL, digest or size")
		}
		if a.Format == "zst" {
			if err := a.validateZstd(); err != nil {
				return r, err
			}
		} else if a.UnpackedSHA256 != "" {
			return r, errors.New("unexpected unpacked digest")
		} else if a.Name == "lima" {
			if a.Format != "tar.gz" || a.UnpackedSize <= 0 || a.UnpackedSize > maxReleaseBytes {
				return r, errors.New("Lima must be a bounded tar.gz package")
			}
		} else if a.Format != "file" || a.UnpackedSize != 0 {
			return r, errors.New("invalid component format")
		}
		// A lazy layer has an independent budget and is never staged at connect.
		if a.Name == "toolchains" {
			if a.Size+a.UnpackedSize > maxReleaseBytes {
				return r, errors.New("toolchains exceed the component budget")
			}
			continue
		}
		total += a.Size + a.UnpackedSize
		if total > maxReleaseBytes {
			return r, errors.New("release exceeds the component budget")
		}
	}
	return r, nil
}

func DecodeRelease(en SignedRelease) (Release, error) {
	r, e := VerifyManifest(en)
	if e != nil {
		return r, e
	}
	required := requiredArtifactFiles(r.OS, r.Arch)
	for _, a := range r.Artifacts {
		delete(required, a.Name)
		if a.Name == "kernel" && (r.Environment.Kernel != a.URL || r.Environment.KernelSHA256 != a.installed().SHA256) {
			return r, errors.New("environment kernel must match the signed kernel component")
		}
		if a.Name == "image" && (r.Environment.Image != a.URL || r.Environment.ImageSHA256 != a.installed().SHA256) {
			return r, errors.New("environment image must match the signed image component")
		}
	}
	if len(required) != 0 {
		return r, errors.New("release requires the full platform component set")
	}
	if !protocol.ValidID(r.Environment.ID) || r.Environment.Arch != r.Arch || r.OS == "darwin" && (r.Environment.Kernel != "" || r.Environment.KernelSHA256 != "") || r.Environment.HelperPath != "" {
		return r, errors.New("invalid release environment")
	}
	var relay struct {
		RegionID int               `json:"RegionID"`
		Nodes    []json.RawMessage `json:"Nodes"`
	}
	if json.Unmarshal(r.RelayRegion, &relay) != nil || relay.RegionID == 0 || len(relay.Nodes) == 0 {
		return r, errors.New("release must configure an explicit relay region")
	}
	return r, nil
}
func strictJSON(data []byte, v any) error {
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func FetchJSON(ctx context.Context, c *http.Client, method, rawURL string, body any, out any) (int, error) {
	var in io.Reader
	if body != nil {
		raw, e := json.Marshal(body)
		if e != nil {
			return 0, e
		}
		in = strings.NewReader(string(raw))
	}
	req, e := http.NewRequestWithContext(ctx, method, rawURL, in)
	if e != nil {
		return 0, e
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := c.Do(req)
	if e != nil {
		return 0, errors.New("cannot reach node enrollment service; check the HTTPS endpoint and network")
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return resp.StatusCode, errors.New("invalid enrollment response size")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never return raw upstream bodies, URLs or headers: a server may echo secrets.
		var problem struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(b, &problem)
		code := problem.Error.Code
		if !protocol.ValidID(strings.ReplaceAll(code, "_", "-")) {
			code = "request_failed"
		}
		return resp.StatusCode, fmt.Errorf("node enrollment request failed (%d %s)", resp.StatusCode, code)
	}
	if out != nil {
		if e = strictJSON(b, out); e != nil {
			return resp.StatusCode, errors.New("invalid enrollment response")
		}
	}
	return resp.StatusCode, nil
}
func diskAvailable(dir string) (int64, error) {
	var fs syscall.Statfs_t
	if e := syscall.Statfs(dir, &fs); e != nil {
		return 0, e
	}
	return int64(fs.Bavail) * int64(fs.Bsize), nil
}
func checkSpace(state string, needed int64, minFree int) error {
	free, e := diskAvailable(state)
	if e != nil {
		return e
	}
	if needed < 0 || free-needed < int64(minFree)<<30 {
		return fmt.Errorf("installation needs %.2f GiB plus %d GiB free reserve; available %.2f GiB", float64(needed)/(1<<30), minFree, float64(free)/(1<<30))
	}
	return nil
}
func matchesFile(path string, a Artifact) bool {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() != a.Size {
		return false
	}
	f, e := os.Open(path)
	if e != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == a.SHA256
}
func safeTarPath(name string) (string, error) {
	name = strings.TrimPrefix(name, "./")
	clean := path.Clean(name)
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return "", errors.New("unsafe Lima archive path")
	}
	return filepath.FromSlash(clean), nil
}
func noSymlinkParents(root, dest string) error {
	rel, e := filepath.Rel(root, dest)
	if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errors.New("archive entry escapes release")
	}
	current := root
	for _, p := range strings.Split(rel, string(os.PathSeparator)) {
		current = filepath.Join(current, p)
		st, e := os.Lstat(current)
		if e == nil && st.Mode()&os.ModeSymlink != 0 {
			return errors.New("archive entry follows a symlink")
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	return nil
}
func extractLima(archive, dest string, limit int64) error {
	if _, e := os.Lstat(dest); e == nil {
		return errors.New("refusing to overwrite an existing Lima installation")
	}
	f, e := os.Open(archive)
	if e != nil {
		return e
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		return e
	}
	defer gz.Close()
	tmp, e := os.MkdirTemp(filepath.Dir(dest), ".lima-unpack-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	tr := tar.NewReader(gz)
	var total int64
	entries := 0
	for {
		h, e := tr.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return e
		}
		entries++
		if entries > 10000 {
			return errors.New("Lima archive has too many entries")
		}
		if h.Typeflag == tar.TypeDir && (h.Name == "." || h.Name == "./") {
			continue
		}
		name, e := safeTarPath(h.Name)
		if e != nil {
			return e
		}
		target := filepath.Join(tmp, name)
		if e = noSymlinkParents(tmp, target); e != nil {
			return e
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if e = os.MkdirAll(target, 0700); e != nil {
				return e
			}
		case tar.TypeReg, tar.TypeRegA:
			if h.Size < 0 || h.Size > limit-total {
				return errors.New("Lima archive exceeds its signed unpacked size")
			}
			total += h.Size
			if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
				return e
			}
			mode := os.FileMode(0600)
			if h.Mode&0111 != 0 {
				mode = 0700
			}
			out, e := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if e != nil {
				return e
			}
			_, copyErr := io.CopyN(out, tr, h.Size)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink:
			// Lima's bin/lima symlink is permitted only within this extraction.
			if filepath.IsAbs(h.Linkname) || strings.Contains(h.Linkname, "\\") {
				return errors.New("absolute or invalid Lima symlink")
			}
			linkDest := filepath.Clean(filepath.Join(filepath.Dir(target), filepath.FromSlash(h.Linkname)))
			if e = noSymlinkParents(tmp, linkDest); e != nil {
				return e
			}
			if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
				return e
			}
			if e = os.Symlink(h.Linkname, target); e != nil {
				return e
			}
		default:
			return errors.New("unsupported Lima archive entry")
		}
	}
	executable := filepath.Join(tmp, "bin", "limactl")
	st, e := os.Lstat(executable)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0100 == 0 {
		return errors.New("Lima archive lacks executable bin/limactl")
	}
	if e = atomicFile(filepath.Join(tmp, ".verified-install"), []byte("hybridbox/lima/v1\n"), 0600); e != nil {
		return e
	}
	return os.Rename(tmp, dest)
}

func hostRelease(en SignedRelease, platform, arch string) (Release, error) {
	r, err := DecodeRelease(en)
	if err != nil {
		return r, err
	}
	if r.OS != platform || r.Arch != arch {
		return r, errors.New("signed release does not match this host")
	}
	if platform == "linux" && (LinuxKernelURL(r.Environment.Image, arch) == "" || LinuxKernelURL(r.Environment.Image, arch) != strings.TrimSuffix(r.Environment.Kernel, ".zst")) {
		return r, errors.New("invalid Linux rootfs and kernel release URLs")
	}
	return r, nil
}

const LinuxKernelPath = "/var/lib/hybridbox/images/vmlinux"

func linuxHostFile(name string) string {
	if name == "firecracker-helper" {
		return "/usr/local/libexec/sbx-firecracker-helper"
	}
	if name == "kernel" {
		return LinuxKernelPath
	}
	return "/var/lib/hybridbox/images/rootfs.ext4"
}

// LinuxKernelURL is the public sibling of the signed rootfs. It never uses
// a private filename from an arbitrary node report.
func LinuxKernelURL(image, arch string) string {
	u, err := url.Parse(image)
	if err != nil || !SupportedTarget("linux", arch) || !validDownloadURL(image) || u.RawQuery != "" || u.ForceQuery || strings.TrimSuffix(u.EscapedPath(), ".zst") != "/downloads/rootfs-linux-"+arch+".ext4" {
		return ""
	}
	u.Path = "/downloads/vmlinux-linux-" + arch
	return u.String()
}
