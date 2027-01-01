package onboarding

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/klauspost/compress/zstd"
)

func compressedFixture(t *testing.T, raw []byte) (Artifact, []byte) {
	t.Helper()
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	data := enc.EncodeAll(raw, nil)
	a := testArtifact("", data)
	a.Format = "zst"
	a.UnpackedSize = int64(len(raw))
	a.UnpackedSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	return a, data
}

func TestZstdRangeSparseAndCache(t *testing.T) {
	// APFS may eagerly allocate small gaps even after a successful seek.
	// Exercise two 32 MiB gaps there, keeping the same allocation assertion.
	size := 4 << 20
	if runtime.GOOS == "darwin" {
		size = 64 << 20
	}
	raw := make([]byte, size)
	copy(raw, "start")
	copy(raw[size/2:], "middle")
	a, data := compressedFixture(t, raw)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pos := len(data) / 2
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			w.Write(data[:pos])
			return
		}
		if r.Header.Get("Range") != fmt.Sprintf("bytes=%d-", pos) {
			t.Error("range did not resume compressed data")
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", pos, len(data)-1, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(data[pos:])
	}))
	defer srv.Close()
	a.URL = srv.URL
	dir := t.TempDir()
	dest := filepath.Join(dir, "image")
	for range 2 {
		if err := (downloadOptions{}).download(t.Context(), srv.Client(), a, dest, 0); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 || !matchesFile(dest, a.installed()) {
		t.Fatal("wrong payload or downloaded twice")
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Sys().(*syscall.Stat_t).Blocks*512 >= info.Size()/2 {
		t.Fatal("zero regions allocated")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("staging files left behind")
	}
}

func TestZstdRejectsInvalidStreamAndReservesSpace(t *testing.T) {
	a, data := compressedFixture(t, bytes.Repeat([]byte("a"), 1<<20))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write(data) }))
	defer srv.Close()
	a.URL = srv.URL
	if a.reservation() != a.UnpackedSize+a.Size {
		t.Fatal("missing space for simultaneous files")
	}
	for name, change := range map[string]func(*Artifact){
		"wire":     func(a *Artifact) { a.SHA256 = strings.Repeat("0", 64) },
		"unpacked": func(a *Artifact) { a.UnpackedSHA256 = strings.Repeat("0", 64) },
		"bomb":     func(a *Artifact) { a.UnpackedSize-- },
		"short":    func(a *Artifact) { a.UnpackedSize++ },
		"reserve":  func(a *Artifact) {},
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			change(&b)
			dir := t.TempDir()
			dest := filepath.Join(dir, "image")
			if err := os.WriteFile(dest, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			reserve := 0
			if name == "reserve" {
				reserve = 1 << 20
			}
			before := hits.Load()
			err := (downloadOptions{}).download(t.Context(), srv.Client(), b, dest, reserve)
			if err == nil {
				t.Fatal("accepted invalid input")
			}
			if name == "reserve" && (before != hits.Load() || !strings.Contains(err.Error(), "GiB")) {
				t.Fatal("started download before reservation")
			}
			if name == "bomb" && !strings.Contains(err.Error(), "exceeds") {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(dest); err != nil || string(got) != "original" {
				t.Fatal("replaced prior image")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("leaked temporary file")
			}
		})
	}
}

func TestZstdManifest(t *testing.T) {
	r, sign := linuxFixture(t, "https://example.test", "amd64")
	for _, i := range []int{1, 4} {
		a := &r.Artifacts[i]
		a.Format = "zst"
		a.URL += ".zst"
		a.UnpackedSize = 4
		a.UnpackedSHA256 = a.SHA256
		a.SHA256 = strings.Repeat("a", 64)
	}
	r.Environment.Image += ".zst"
	r.Environment.Kernel += ".zst"
	layer := r.Artifacts[4]
	layer.Name = "toolchains"
	layer.UnpackedSize = maxReleaseBytes - layer.Size
	r.Artifacts = append(r.Artifacts, layer)
	if _, err := hostRelease(sign(), "linux", "amd64"); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Artifact){
		func(a *Artifact) { a.UnpackedSize = 0 }, func(a *Artifact) { a.UnpackedSize = maxReleaseBytes },
		func(a *Artifact) { a.UnpackedSHA256 = "" }, func(a *Artifact) { a.UnpackedSHA256 = strings.Repeat("F", 64) },
		func(a *Artifact) { a.Format = "file" },
	} {
		r.Artifacts[4] = layer
		r.Artifacts[4].Name = "image"
		change(&r.Artifacts[4])
		if _, err := VerifyManifest(sign()); err == nil {
			t.Fatal("invalid zstd bounds accepted")
		}
	}
	r.Artifacts[4] = layer
	r.Artifacts[4].Name = "image"
	r.Artifacts[4].UnpackedSize = 4
	r.Artifacts[0] = r.Artifacts[4]
	r.Artifacts[0].Name = "hbx"
	if _, err := VerifyManifest(sign()); err == nil {
		t.Fatal("compressed CLI accepted")
	}
}

func TestStaleTempAndModeSelfHealToolchainCache(t *testing.T) {
	raw := []byte("verified ext4")
	a, data := compressedFixture(t, raw)
	state := t.TempDir()
	root := filepath.Join(state, "toolchains")
	dir := filepath.Join(root, a.UnpackedSHA256)
	path := filepath.Join(dir, "layer.ext4")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(".download-old.zst", data[:1])
	write(".unpack-old", raw[:1])
	write("layer.ext4", raw)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("download visible in share: %v %v", entries, err)
		}
		w.Write(data)
	}))
	defer srv.Close()
	a.Name, a.URL = "toolchains", srv.URL
	r := Release{Arch: "arm64", Artifacts: []Artifact{a}, Environment: protocol.Environment{Arch: "arm64"}}
	cache := func() error {
		_, err := cacheToolchains(t.Context(), srv.Client(), state, r, r.Environment, 0)
		return err
	}
	for want := range 2 {
		if want == 1 {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if err := cache(); err != nil {
				t.Fatal(err)
			}
			if file, err := ToolchainFile(state, a.UnpackedSHA256); err != nil || file != path || !matchesFile(file, a.installed()) || int(calls.Load()) != want {
				t.Fatalf("cache recovery: %v, requests=%d want=%d", err, calls.Load(), want)
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
				t.Fatal("staging directory left behind", entries, err)
			}
		}
	}
	link := filepath.Join(dir, ".unpack-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if cache() == nil {
		t.Fatal("accepted stale symlink")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	write("unexpected", raw)
	if cache() == nil || calls.Load() != 1 {
		t.Fatal("accepted unexpected share contents or retried download")
	}
}

func TestToolchainsLazyPrivateCache(t *testing.T) {
	var calls atomic.Int32
	a, data := compressedFixture(t, []byte("ext4 fixture"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.Write(data) }))
	defer srv.Close()
	a.Name, a.URL = "toolchains", srv.URL
	dir := t.TempDir()
	r := Release{Arch: "arm64", Artifacts: []Artifact{a}, Environment: protocol.Environment{Arch: "arm64"}}
	if err := prepareComponents(t.Context(), Options{StateDir: dir, HTTPClient: srv.Client()}, r, dir, knownArtifactFiles("darwin", "arm64"), protocol.NodeLimits{}, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("node connect fetched the optional layer")
	}
	for range 2 {
		if _, err := cacheToolchains(t.Context(), srv.Client(), dir, r, r.Environment, 0); err != nil {
			t.Fatal(err)
		}
	}
	path, err := ToolchainFile(dir, a.UnpackedSHA256)
	if err != nil || calls.Load() != 1 {
		t.Fatalf("cache requests=%d err=%v", calls.Load(), err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = ToolchainFile(dir, a.UnpackedSHA256); err == nil {
		t.Fatal("writable layer accepted")
	}
	if _, err = ToolchainFile(dir, "../escape"); err == nil {
		t.Fatal("traversal accepted")
	}
	bad := t.TempDir()
	if err = os.Symlink(dir, filepath.Join(bad, "toolchains")); err != nil {
		t.Fatal(err)
	}
	if _, err = cacheToolchains(t.Context(), srv.Client(), bad, r, r.Environment, 0); err == nil || calls.Load() != 1 {
		t.Fatal("followed cache symlink")
	}
}
