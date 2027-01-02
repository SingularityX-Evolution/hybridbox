package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/dlprogress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/mod/semver"
)

const releasesURL = "https://api.github.com/repos/SingularityX-Evolution/hybridbox/releases/latest"

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func releaseTag(v string) bool { return semver.IsValid(v) && semver.Canonical(v) == v }
func releaseAsset(platform, arch string) string {
	switch platform + "-" + arch {
	case "darwin-arm64", "linux-arm64", "linux-amd64":
		return "hbx-" + platform + "-" + arch
	case "windows-amd64":
		return "hbx-windows-amd64.exe"
	}
	return ""
}
func safeDownload(u *url.URL) bool {
	if u.User != nil || u.Hostname() == "" || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	seam, err := url.Parse(os.Getenv("HBX_UPDATE_API_URL"))
	return err == nil && u.Scheme == "http" && seam.Scheme == "http" && seam.Host == u.Host && isLoopbackOrigin(u.String())
}
func downloadMetadata(ctx context.Context, raw string, maxBytes int64, dst io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return download(ctx, raw, maxBytes, dst, nil)
}

func download(ctx context.Context, raw string, maxBytes int64, dst, progress io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil || !safeDownload(req.URL) {
		return errors.New("update requires HTTPS")
	}
	req.Header.Set("User-Agent", "hbx")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 30 * time.Second
	defer tr.CloseIdleConnections()
	hc := http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !safeDownload(req.URL) || len(via) > 5 || via[0].URL.String() == releasesURL {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
		return errors.New("release download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return &client.Error{Status: resp.StatusCode, Code: "release_download", Message: "release download failed"}
	}
	meter := dlprogress.New(progress, dlprogress.Options{Label: "Downloading hbx", TotalBytes: resp.ContentLength})
	defer meter.Abort()
	body := dlprogress.NewIdleTimeoutReader(resp.Body, cancel, 0)
	n, err := io.Copy(io.MultiWriter(dst, meter), io.LimitReader(body, maxBytes+1))
	if err != nil {
		return err
	}
	if n == 0 || n > maxBytes {
		return errors.New("invalid release asset size")
	}
	meter.Finish()
	return nil
}
func fetchRelease(ctx context.Context, tag string) (release, error) {
	endpoint := os.Getenv("HBX_UPDATE_API_URL")
	if endpoint == "" {
		endpoint = releasesURL
	}
	if tag != "" {
		if !releaseTag(tag) {
			return release{}, usageError("use a release tag such as v1.2.3")
		}
		endpoint = strings.TrimSuffix(endpoint, "/latest") + "/tags/" + tag
	}
	var body strings.Builder
	if err := downloadMetadata(ctx, endpoint, 2<<20, &body); err != nil {
		return release{}, err
	}
	var rel release
	if json.Unmarshal([]byte(body.String()), &rel) != nil || !releaseTag(rel.Tag) || tag != "" && tag != rel.Tag {
		return release{}, errors.New("invalid release metadata")
	}
	return rel, nil
}
func (r release) asset(name string) (string, error) {
	raw := ""
	count := 0
	for _, a := range r.Assets {
		if a.Name == name {
			raw = a.URL
			count++
		}
	}
	if count != 1 || raw == "" {
		return "", fmt.Errorf("expected one release asset named %s", name)
	}
	return raw, nil
}
func checksum(sums, name string) (string, error) {
	var found string
	for _, line := range strings.Split(sums, "\n") {
		if len(line) != 66+len(name) || line[64:] != "  "+name {
			continue
		}
		if _, err := hex.DecodeString(line[:64]); err != nil || found != "" {
			return "", errors.New("invalid or duplicate checksum")
		}
		found = strings.ToLower(line[:64])
	}
	if found == "" {
		return "", errors.New("missing SHA256SUMS entry for " + name)
	}
	return found, nil
}

func checkInstallVersion(current string, r release) error {
	// This unscoped binary can serve both control and agent. Even --force
	// cannot prove which state directories the replacement would open.
	if supportsAgent && (!releaseTag(current) || !releaseTag(r.Tag) || semver.Compare(current, r.Tag) > 0) {
		var blocked protocol.RollbackReport
		blocked.Block("hbx", "unscoped_downgrade")
		return blocked.Err()
	}
	return nil
}

// Releases contain raw executables. Never use a remote filename as a path.
func installRelease(ctx context.Context, r release, dest string, progress io.Writer) error {
	name := releaseAsset(runtime.GOOS, runtime.GOARCH)
	if name == "" {
		return errors.New("no binary for this platform")
	}
	manifest, err := r.asset("SHA256SUMS")
	if err != nil {
		return err
	}
	asset, err := r.asset(name)
	if err != nil {
		return err
	}
	var sums strings.Builder
	if err = downloadMetadata(ctx, manifest, 1<<20, &sums); err != nil {
		return err
	}
	want, err := checksum(sums.String(), name)
	if err != nil {
		return err
	}
	if st, err := os.Lstat(dest); err != nil || !st.Mode().IsRegular() {
		return errors.New("expected regular hbx executable")
	}
	f, err := os.CreateTemp(filepath.Dir(dest), ".hbx-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	hash := sha256.New()
	err = download(ctx, asset, 256<<20, io.MultiWriter(f, hash), progress)
	if err == nil && progress != nil {
		fmt.Fprintln(progress, "Verifying SHA-256 checksum...")
	}
	if err == nil && hex.EncodeToString(hash.Sum(nil)) != want {
		err = errors.New("SHA-256 mismatch; executable unchanged")
	}
	if err == nil {
		err = f.Chmod(0755)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return replaceExecutable(dest, f.Name())
}

// A mapped Windows image may only become deletable after the previous
// updater exits. Retry cleanup before moving the current executable.
func replaceWindowsExecutable(dest, staged string, remove func(string) error) error {
	old := dest + ".old"
	if st, err := os.Lstat(old); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("refusing non-regular .old executable")
		}
		if err = remove(old); err != nil {
			return fmt.Errorf("cannot remove previous .old executable: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(dest, old); err != nil {
		return err
	}
	if err := os.Rename(staged, dest); err != nil {
		return errors.Join(err, os.Rename(old, dest))
	}
	// Best effort only. A running image is normally still locked here.
	_ = remove(old)
	return nil
}

func (a *app) updateProgress(daemon bool) io.Writer {
	if a.quiet || a.json || daemon && os.Getenv("HBX_PROGRESS") != "1" || dlprogress.DetectMode(a.errout) == dlprogress.ModeOff {
		return nil
	}
	return a.errout
}

func (a *app) update(ctx context.Context, args []string) error {
	fs := a.flags("update")
	opts := a.v2Flags(fs)
	check := fs.Bool("check", false, "show release without installing")
	tag := fs.String("version", "", "specific release tag")
	force := fs.Bool("force", false, "allow downgrade or overwrite development build")
	if err := parse(fs, args); err != nil {
		return err
	}
	if opts.enabled() {
		if *force || *check || *tag != "" {
			return usageError("v2 updates exclude --force, --check and --version")
		}
		return a.updateV2(ctx, *opts, fs.Args())
	}
	if fs.NArg() != 0 {
		return usageError("update takes no positional arguments")
	}
	progress := a.updateProgress(false)
	if progress != nil {
		if *tag == "" {
			fmt.Fprintln(progress, "Checking latest hbx release...")
		} else {
			fmt.Fprintln(progress, "Checking hbx release...")
		}
	}
	r, err := fetchRelease(ctx, *tag)
	if err != nil {
		return err
	}
	status := "available"
	switch {
	case r.Tag == version:
		status = "already up to date"
	case *check:
	case !*force && (!releaseTag(version) || semver.Compare(version, r.Tag) > 0):
		return usageError("refusing downgrade or replacement of untagged build without --force")
	default:
		dest, err := os.Executable()
		if err != nil {
			return err
		}
		if managedExecutable(dest) {
			return errors.New("this installation requires an offline-signed v2 update")
		}
		if err = checkInstallVersion(version, r); err != nil {
			return err
		}
		if err = installRelease(ctx, r, dest, progress); err != nil {
			return err
		}
		status = "installed"
	}
	if a.json {
		return a.print(map[string]string{"current": version, "latest": r.Tag, "status": status})
	}
	fmt.Fprintf(a.out, "Current %s, release %s (%s)\n", version, r.Tag, status)
	return nil
}

type notice struct {
	Checked time.Time `json:"checked"`
	Latest  string    `json:"latest"`
}

var enableNotices bool // Enabled only by main, never by library calls or tests.
func (a *app) updateNotice(ctx context.Context, command string) func() {
	noop := func() {}
	if !enableNotices || a.quiet || a.json || !releaseTag(version) || truth(os.Getenv("HBX_NO_UPDATE_CHECK")) || !isTerminal(a.errout) || !isTerminal(a.out) {
		return noop
	}
	switch command {
	case "self-test", "update", "completion", "__complete", "mcp", "terminal", "port-forward", "ssh", "ssh-config", "ssh-proxy",
		"daemon", "version", "help", "control", "node", "agent", "dev-idp":
		return noop
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return noop
	}
	path := filepath.Join(home, ".hbx", "update-check.json")
	if checkPath(path) != nil {
		return noop
	}
	show := func(latest string) {
		if releaseTag(latest) && semver.Compare(latest, version) > 0 {
			fmt.Fprintf(a.errout, "hbx %s available. Run hbx update.\n", latest)
		}
	}
	var cached notice
	if b, err := client.ReadPrivateFile(path, 4096); err == nil && json.Unmarshal(b, &cached) == nil && time.Since(cached.Checked) < 24*time.Hour {
		show(cached.Latest)
		return noop
	}
	ctx, cancel := context.WithTimeout(ctx, 260*time.Millisecond)
	done := make(chan string, 1)
	go func() {
		latest := ""
		fetchCtx, stop := context.WithTimeout(ctx, 220*time.Millisecond)
		defer stop()
		if r, err := fetchRelease(fetchCtx, ""); err == nil {
			latest = r.Tag
		}
		b, _ := json.Marshal(notice{time.Now(), latest})
		if client.EnsurePrivateDir(filepath.Dir(path)) == nil && checkPath(path) == nil {
			_ = client.WritePrivateFile(path, b)
		}
		done <- latest
	}()
	return func() {
		defer cancel()
		select {
		case latest := <-done:
			show(latest)
		case <-ctx.Done():
		}
	}
}
