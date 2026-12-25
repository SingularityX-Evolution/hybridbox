//go:build !windows

package websso

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Public downloads are a closed set from a verified release. This is deliberately
// not a filesystem handler: configuration, private keys and neighboring files
// can never be addressed through a URL.
type onboardingFiles struct {
	writeIdleTimeout time.Duration
	bootstrap        []byte
	targets          map[string][]byte
	manifests        map[string][]byte
	directory        string
	files            map[string]downloadSpec
}

type downloadSpec struct {
	size   int64
	sha256 string // Verified manifest digest. The installer has only a size limit.
}

func privateRegularRead(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("onboarding metadata must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("onboarding metadata changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("onboarding metadata exceeds limit")
	}
	return b, nil
}

func loadOnboarding(c Config) (*onboardingFiles, error) {
	if c.OnboardingBootstrapFile == "" && c.OnboardingReleaseDir == "" {
		return nil, nil
	}
	if c.OnboardingBootstrapFile == "" || c.OnboardingReleaseDir == "" {
		return nil, errors.New("onboarding bootstrap and release directory must be configured together")
	}
	dir, err := filepath.Abs(c.OnboardingReleaseDir)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("onboarding release directory must not be a symlink")
	}
	b, err := privateRegularRead(c.OnboardingBootstrapFile, 1<<20)
	if err != nil {
		return nil, err
	}
	var boot onboarding.Bootstrap
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&boot) != nil || d.Decode(new(any)) != io.EOF || boot.Version != protocol.Version {
		return nil, errors.New("invalid public onboarding bootstrap")
	}
	if _, err := originURL(boot.ControlURL, "https"); err != nil {
		return nil, errors.New("onboarding control URL must be an HTTPS origin")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(boot.CA)) {
		return nil, errors.New("onboarding control CA is invalid")
	}
	for remaining := []byte(boot.CA); len(bytes.TrimSpace(remaining)) > 0; {
		remaining = bytes.TrimSpace(remaining)
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("onboarding CA may contain only certificates")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("onboarding CA may contain only certificates")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, errors.New("onboarding CA certificate is invalid")
		}
		remaining = rest
	}
	grant, err := base64.StdEncoding.DecodeString(boot.GrantPublicKey)
	if err != nil || len(grant) != ed25519.PublicKeySize {
		return nil, errors.New("onboarding grant key is invalid")
	}
	primary, err := onboarding.VerifyManifest(boot.Release)
	if err != nil {
		return nil, err
	}
	target := primary.OS + "/" + primary.Arch
	all := make(map[string]onboarding.SignedRelease, len(boot.Releases)+1)
	for k, v := range boot.Releases {
		all[k] = v
	}
	if other, ok := all[target]; ok && other != boot.Release {
		return nil, errors.New("primary release conflicts with target entry")
	}
	all[target] = boot.Release
	if len(boot.SupportedTargets) > 0 {
		seen := map[string]bool{}
		for _, k := range boot.SupportedTargets {
			if _, ok := all[k]; !ok || seen[k] {
				return nil, errors.New("invalid or repeated supported target")
			}
			seen[k] = true
		}
		if len(seen) != len(all) {
			return nil, errors.New("incomplete supported targets")
		}
	}
	out := &onboardingFiles{
		directory: dir,
		files:     map[string]downloadSpec{"install.sh": {size: 1 << 20}},
		targets:   map[string][]byte{},
		manifests: map[string][]byte{},
	}
	for k, v := range all {
		release := primary
		if k != target {
			release, err = onboarding.VerifyManifest(v)
			if err != nil {
				return nil, err
			}
		}
		if release.OS+"/"+release.Arch != k || len(v.Payload) > base64.StdEncoding.EncodedLen(512<<10) {
			return nil, errors.New("invalid onboarding release payload or target")
		}
		if err := out.registerDownloads(c.PublicOrigin, release); err != nil {
			return nil, err
		}
		// Selected responses retain the legacy shape, including strict JSON decoders.
		selected := boot
		selected.Release, selected.Releases, selected.SupportedTargets = v, nil, nil
		out.targets[k], err = json.Marshal(selected)
		if err != nil {
			return nil, err
		}
		// Sorted envelope keys match the bytes pinned in the packaged installer.
		data, err := v.CanonicalJSON()
		if err != nil {
			return nil, err
		}
		out.manifests["/downloads/release-"+release.OS+"-"+release.Arch+".json"] = data
		if k == target {
			out.manifests["/downloads/release.json"] = data
		}
	}
	if len(boot.Releases) > 0 || len(boot.SupportedTargets) > 0 {
		boot.Releases = all
		if len(boot.SupportedTargets) == 0 {
			for k := range all {
				boot.SupportedTargets = append(boot.SupportedTargets, k)
			}
			slices.Sort(boot.SupportedTargets)
		}
	}
	out.bootstrap, err = json.Marshal(boot)
	if len(out.bootstrap) > 1<<20 {
		return nil, errors.New("expanded bootstrap exceeds limit")
	}
	return out, err
}

func (out *onboardingFiles) registerDownloads(origin string, release onboarding.Release) error {
	for _, artifact := range release.Artifacts {
		u, err := url.Parse(artifact.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.ForceQuery || strings.Contains(artifact.URL, "#") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || artifact.Size <= 0 {
			return errors.New("invalid onboarding artifact URL or size")
		}
		// Upstream image URLs may be pinned in the release; only this origin's
		// exact /downloads/<basename> paths are served by this gateway.
		if u.Scheme+"://"+u.Host != origin {
			continue
		}
		name := strings.TrimPrefix(u.Path, "/downloads/")
		if !strings.HasPrefix(u.Path, "/downloads/") || !downloadName(name) || u.EscapedPath() != u.Path || name == "install.sh" || name == "release.json" || strings.HasPrefix(name, "release-") && strings.HasSuffix(name, ".json") {
			return errors.New("invalid onboarding download name")
		}
		if _, exists := out.files[name]; exists {
			return errors.New("duplicate onboarding download")
		}
		out.files[name] = downloadSpec{size: artifact.Size, sha256: artifact.SHA256}
	}
	return nil
}

func downloadName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.HasPrefix(name, ".") && len(name) <= 160 && !strings.ContainsAny(name, "/\\\x00\r\n") && filepath.Base(name) == name
}

func (s *Server) publicOnboarding(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/node-onboarding/") && !strings.HasPrefix(path, "/downloads/") {
		return false
	}
	var target string
	if path == onboarding.BootstrapPath && r.URL.RawQuery != "" {
		q, err := url.ParseQuery(r.URL.RawQuery)
		platform, arch := q.Get("os"), q.Get("arch")
		if err != nil || len(q) != 2 || strings.Count(r.URL.RawQuery, "&") != 1 || len(q["os"]) != 1 || len(q["arch"]) != 1 ||
			(platform != "darwin" && platform != "linux") || (arch != "arm64" && arch != "amd64") {
			fail(w, 400, "expected exactly one os and arch")
			return true
		}
		target = platform + "/" + arch
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" && target == "" || r.URL.EscapedPath() != path {
		fail(w, 400, "invalid onboarding path")
		return true
	}
	if s.onboarding == nil {
		fail(w, 503, "节点安装服务尚未配置，请联系部署管理员")
		return true
	}
	if path == onboarding.BootstrapPath || strings.HasPrefix(path, "/downloads/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fail(w, 405, "GET required")
			return true
		}
		body := s.onboarding.manifests[path]
		if path == onboarding.BootstrapPath {
			body = s.onboarding.bootstrap
			if target != "" {
				body = s.onboarding.targets[target]
				if body == nil {
					fail(w, 404, "release target not configured")
					return true
				}
			}
		}
		if body != nil {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				_, _ = w.Write(body)
			}
			return true
		}
		s.serveOnboardingDownload(w, r)
		return true
	}
	parts := strings.Split(strings.TrimPrefix(path, onboarding.PairPath), "/")
	if !strings.HasPrefix(path, onboarding.PairPath) || len(parts) != 2 || !protocol.ValidID(parts[0]) || (parts[1] != "claims" && parts[1] != "exchange") {
		fail(w, 404, "onboarding endpoint not found")
		return true
	}
	if r.Method != http.MethodPost {
		fail(w, 405, "POST required")
		return true
	}
	s.proxyControlJSON(w, r, "/v1/enrollment-sessions/"+parts[0]+"/"+parts[1], "", "")
	return true
}

func (s *Server) serveOnboardingDownload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/downloads/")
	spec, ok := s.onboarding.files[name]
	if !ok || !downloadName(name) {
		fail(w, 404, "release artifact not found")
		return
	}
	path := filepath.Join(s.onboarding.directory, name)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > spec.size || (name != "install.sh" && st.Size() != spec.size) {
		fail(w, 503, "release artifact is not available")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		fail(w, 503, "release artifact is not available")
		return
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		fail(w, 503, "release artifact changed while opening")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if name == "install.sh" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	idle := s.onboarding.writeIdleTimeout
	if idle <= 0 {
		idle = downloadWriteIdleTimeout
	}
	stream := &progressDeadlineWriter{ResponseWriter: w, rc: http.NewResponseController(w), idle: idle}
	if err := stream.refresh(); err != nil {
		fail(w, 503, "download stream unavailable")
		return
	}
	if spec.sha256 != "" {
		w.Header().Set("ETag", `"`+spec.sha256+`"`)
	}
	http.ServeContent(stream, r, name, st.ModTime(), f)
}

const downloadWriteIdleTimeout = 60 * time.Second

// Embed only ResponseWriter. Exposing ReaderFrom would let ServeContent's
// CopyN skip Write and leave the first deadline in force for the entire file.
type progressDeadlineWriter struct {
	http.ResponseWriter
	rc   *http.ResponseController
	idle time.Duration
}

func (w *progressDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *progressDeadlineWriter) refresh() error {
	err := w.rc.SetWriteDeadline(time.Now().Add(w.idle))
	if errors.Is(err, http.ErrNotSupported) {
		// Response recorders and transports without deadline support retain
		// their existing behavior.
		return nil
	}
	return err
}

func (w *progressDeadlineWriter) Write(p []byte) (int, error) {
	if err := w.refresh(); err != nil {
		return 0, err
	}
	return w.ResponseWriter.Write(p)
}
