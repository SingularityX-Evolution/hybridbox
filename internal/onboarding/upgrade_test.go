package onboarding

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestConnectSignedInPlaceUpgrade(t *testing.T) {
	for _, scenario := range []string{"success", "start-failure", "cleanup-failure"} {
		t.Run(scenario, func(t *testing.T) { testSignedUpgrade(t, scenario) })
	}
}

func testSignedUpgrade(t *testing.T, scenario string) {
	state, err := os.MkdirTemp("/tmp", "hbx-upgrade-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(state)
	t.Setenv("HOME", state)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	path := func(name string) string { return filepath.Join(state, name) }
	read := func(file string) []byte { t.Helper(); data, err := os.ReadFile(file); check(err); return data }
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	issue := func(cert *x509.Certificate, key any) []byte {
		raw, err := x509.CreateCertificate(rand.Reader, cert, ca, key, caKey)
		check(err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	}
	caPEM := issue(ca, caPub)
	serverPub, serverKey, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	serverCert := issue(&x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, serverPub)
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	check(err)
	serverPair, err := tls.X509KeyPair(serverCert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	check(err)
	const id = "node-ubuntu"
	var bootstrap atomic.Pointer[Bootstrap]
	var wrongID, corrupt atomic.Bool
	var downloads atomic.Int32
	files := map[string][]byte{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case BootstrapPath:
			if r.URL.Query().Get("os") != "darwin" || r.URL.Query().Get("arch") != "arm64" {
				t.Error("wrong target")
			}
			json.NewEncoder(w).Encode(bootstrap.Load())
		case "/v1/nodes/self":
			if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != id {
				t.Error("missing enrolled identity")
			}
			node := protocol.Node{ID: id, Project: "test"}
			if wrongID.Load() {
				node.ID = "other"
			}
			json.NewEncoder(w).Encode(node)
		case "/v1/nodes/self/setup":
			w.WriteHeader(http.StatusNoContent)
		default:
			data, ok := files[r.URL.Path]
			if !ok {
				t.Errorf("unexpected request %s", r.URL.Path)
				http.NotFound(w, r)
				return
			}
			downloads.Add(1)
			if corrupt.Load() && r.URL.Path == "/base.zst" {
				data = bytes.Repeat([]byte("!"), len(data))
			}
			w.Write(data)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverPair}, ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	_, old := signedFixture(t, srv.URL)
	old.Environment.ID = "ubuntu-2404-arm64"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	sign := func(r Release) SignedRelease {
		raw, err := json.Marshal(r)
		check(err)
		return SignedRelease{PublicKey: base64.StdEncoding.EncodeToString(pub), Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))}
	}
	boot := Bootstrap{Version: "v1", ControlURL: srv.URL, CA: string(caPEM), GrantPublicKey: "test-grant", Release: sign(old)}
	a, err := newAttempt(srv.URL, "pair", "mac", "mac", boot, old)
	check(err)
	keypair, err := keyFromAttempt(a)
	check(err)
	device := issue(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: id}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, keypair.Public())
	local := old.Environment
	local.Image = path("releases/test-v1/image.img")
	check(privateDir(filepath.Dir(local.Image)))
	check(os.WriteFile(local.Image, []byte("test"), 0600))
	check(savePrivate(path("environments.json"), []protocol.Environment{local}))
	check(savePrivate(path("source-environments.json"), []protocol.Environment{old.Environment}))
	orphan := path(generationPrefix + "orphan")
	check(privateDir(orphan))
	check(os.WriteFile(filepath.Join(orphan, "leftover"), []byte("orphan"), 0600))
	check(privateDir(path("runtime/vm")))
	check(os.WriteFile(path("runtime/vm/disk"), []byte("vm"), 0600))
	check(os.Symlink(path("runtime"), filepath.Join(orphan, "link")))
	check(os.Symlink(path("runtime"), path("releases/link")))
	check(os.Symlink(path("runtime"), path(generationPrefix+"link")))
	check(savePrivate(path("bootstrap.json"), boot))
	check(savePrivate(path("enrollment-attempt.json"), a))
	limits := protocol.DefaultNodeLimits()
	limits.MinFreeDiskGiB = 1
	check(savePrivate(path("limits.json"), limits))
	check(savePrivate(path("approved-limits.json"), limits))
	label := "sh.hybridbox." + id
	oldDir := filepath.Dir(local.Image)
	prior := Installation{NodeID: id, Server: srv.URL, Version: old.Version, ReleaseDir: oldDir, Program: filepath.Join(oldDir, "hbx"),
		Arguments: targetArguments(state, oldDir, old), ServiceLabel: label, ServicePath: path("Library/LaunchAgents/" + label + ".plist"), Limits: limits}
	check(savePrivate(path("installation.json"), prior))
	check(privateDir(filepath.Dir(prior.ServicePath)))
	service, err := ServicePlist(prior, state)
	check(err)
	check(os.WriteFile(prior.ServicePath, []byte("custom"), 0600))
	newRelease := old
	newRelease.Version = "test-v2"
	newRelease.Artifacts = nil
	newRelease.Environment.ID = "debian-slim-arm64"
	image, wire := compressedFixture(t, []byte("debian slim"))
	image.URL = srv.URL + "/base.zst"
	files["/base.zst"] = wire
	newRelease.Environment.Image, newRelease.Environment.ImageSHA256 = image.URL, image.UnpackedSHA256
	layer, _ := compressedFixture(t, []byte("lazy"))
	layer.Name, layer.URL = "toolchains", srv.URL+"/tools.zst"
	newRelease.Artifacts = []Artifact{image, layer}
	files["/lima"] = read(writeArchive(t, []*tar.Header{{Name: "bin/limactl", Mode: 0700, Size: 4}}, []string{"lima"}))
	for _, name := range []string{"hbx", "guest-helper", "lima"} {
		url := "/" + name
		if name != "lima" {
			files[url] = []byte("new-" + name)
		}
		item := testArtifact(srv.URL+url, files[url])
		item.Name = name
		if name == "lima" {
			item.Format, item.UnpackedSize = "tar.gz", 1000
		}
		newRelease.Artifacts = append(newRelease.Artifacts, item)
	}
	next := boot
	next.Release = sign(newRelease)
	bootstrap.Store(&next)
	envelope, err := next.Release.CanonicalJSON()
	check(err)
	var output bytes.Buffer
	opts := Options{Progress: &output, Upgrade: true, StateDir: state, HTTPClient: srv.Client(), ReleaseSHA256: fmt.Sprintf("%x", sha256.Sum256(envelope))}
	starts, stops := 0, 0
	host := nodeHost{platform: "darwin", arch: "arm64",
		verify: func(_ context.Context, file string) error {
			if string(read(file)) != "lima" {
				t.Fatal("wrong Lima")
			}
			return nil
		},
		stop: func(_ context.Context, inst Installation) error {
			stops++
			if inst.Version != old.Version || inst.NodeID != id {
				t.Fatal("wrong service stopped")
			}
			return nil
		},
		start: func(_ context.Context, inst Installation) error {
			starts++
			if string(read(local.Image)) != "test" || string(read(filepath.Join(orphan, "leftover"))) != "orphan" {
				t.Fatal("cleanup before service start")
			}
			if unlock, err := Lock(state); err == nil {
				unlock()
				t.Fatal("connect lock released early")
			}
			if inst.NodeID != id || inst.Version != "test-v2" || string(read(inst.Program)) != "new-hbx" || string(read(filepath.Join(inst.ReleaseDir, "sbx-guest-helper-linux-arm64"))) != "new-guest-helper" {
				t.Fatal("wrong service release")
			}
			if _, err := os.Lstat(inst.ServicePath); !os.IsNotExist(err) {
				t.Fatal("stale service file")
			}
			switch scenario {
			case "start-failure":
				return fmt.Errorf("service failed")
			case "cleanup-failure":
				check(os.Chmod(path("releases"), 0755))
			}
			return nil
		},
	}
	if scenario == "success" {
		fresh := privateTempDir(t)
		_, err := host.install(t.Context(), Options{StateDir: fresh, HTTPClient: srv.Client()}, a, newRelease, id, limits, func(string, string, string) {}, fresh)
		check(err)
		for _, name := range []string{"environments.json", "source-environments.json"} {
			var entries []protocol.Environment
			check(readPrivate(filepath.Join(fresh, name), &entries))
			if len(entries) != 1 || entries[0].ID != "debian-slim-arm64" {
				t.Fatalf("fresh %s: %v", name, entries)
			}
		}
		downloads.Store(0)
	}
	run := func(o Options) (Result, error) { return host.connect(t.Context(), o) }
	reject := func(o Options, reason string) {
		t.Helper()
		if _, err := run(o); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("expected %q, got %v", reason, err)
		}
		if starts != 0 || stops != 0 || bytes.Contains(read(path("environments.json")), []byte("debian-slim")) || bytes.Contains(read(path("source-environments.json")), []byte("debian-slim")) {
			t.Fatal("failed upgrade published new state")
		}
		var pinned Attempt
		check(readPrivate(path("enrollment-attempt.json"), &pinned))
		if pinned != a {
			t.Fatal("changed attempted enrollment")
		}
	}
	reject(opts, "completed enrollment")
	resume := opts
	resume.Upgrade = false
	reject(resume, "SHA256")
	resume.ReleaseSHA256 = ""
	check(savePrivate(path("bootstrap.json"), next))
	reject(resume, "release changed during enrollment")
	check(savePrivate(path("bootstrap.json"), boot))
	check(saveIdentity(state, a, boot, protocol.EnrollmentResponse{Node: protocol.Node{ID: id, Project: "test"}, Certificate: string(device), CA: boot.CA, GrantPublicKey: boot.GrantPublicKey}))
	reject(opts, "original approved")
	a.NeedsApproval = false
	check(savePrivate(path("enrollment-attempt.json"), a))
	before := read(path("node.json"))
	bad := opts
	bad.ReleaseSHA256 = strings.Repeat("0", 64)
	reject(bad, "SHA256")
	bad.ReleaseSHA256 = ""
	tampered := next
	tampered.Release.Signature = boot.Release.Signature
	bootstrap.Store(&tampered)
	reject(bad, "signature")
	for _, change := range []func(*Bootstrap){
		func(b *Bootstrap) { b.CA += "changed" },
		func(b *Bootstrap) { b.ControlURL = "https://elsewhere.test" },
		func(b *Bootstrap) { b.Release, _ = signedFixture(t, srv.URL) },
	} {
		modified := next
		change(&modified)
		bootstrap.Store(&modified)
		reject(bad, "trust configuration")
	}
	obsolete := next
	rollback := newRelease
	rollback.Environment.ID = old.Environment.ID
	obsolete.Release = sign(rollback)
	bootstrap.Store(&obsolete)
	reject(bad, "Debian Slim")
	bootstrap.Store(&next)
	wrongID.Store(true)
	reject(opts, "node identity")
	wrongID.Store(false)
	if downloads.Load() != 0 {
		t.Fatal("unapproved download")
	}
	corrupt.Store(true)
	reject(opts, "SHA256")
	corrupt.Store(false)
	reject(opts, "customized")
	if string(read(prior.ServicePath)) != "custom" {
		t.Fatal("overwrote customized service")
	}
	check(os.WriteFile(prior.ServicePath, service, 0600))
	policy := read(path("egress-policy.json"))
	oldLimits := read(path("limits.json"))
	result, err := run(opts)
	if scenario == "start-failure" {
		if err == nil || !strings.Contains(err.Error(), "service failed") || string(read(local.Image)) != "test" || string(read(filepath.Join(orphan, "leftover"))) != "orphan" {
			t.Fatal("failed start must preserve previous files")
		}
		return
	}
	check(err)
	cfg, err := client.Load(path("node.json"))
	check(err)
	if starts != 1 || stops != 1 || result.NodeID != id || cfg.NodeID != id || !bytes.Equal(before, read(path("node.json"))) ||
		!bytes.Equal(policy, read(path("egress-policy.json"))) || !bytes.Equal(oldLimits, read(path("limits.json"))) || string(read(path("runtime/vm/disk"))) != "vm" {
		t.Fatal("node identity, policy, limits or VM changed")
	}
	dir, err := activeGeneration(state)
	check(err)
	if scenario == "cleanup-failure" {
		if !strings.Contains(output.String(), "未清理") || string(read(local.Image)) != "test" || string(read(path("releases/test-v2/debian-slim.img"))) != "debian slim" {
			t.Fatal("cleanup failure should warn and leave upgrade running")
		}
		return
	}
	for _, removed := range []string{oldDir, orphan} {
		if _, err := os.Lstat(removed); !os.IsNotExist(err) {
			t.Fatalf("not pruned %s: %v", removed, err)
		}
	}
	for _, link := range []string{"releases/link", generationPrefix + "link"} {
		if _, err := os.Readlink(path(link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"environments.json", "source-environments.json"} {
		var entries []protocol.Environment
		check(readPrivate(path(name), &entries))
		resolved, err := metadataPath(path(name))
		check(err)
		if filepath.Dir(resolved) != dir || len(entries) != 1 || entries[0].ID != newRelease.Environment.ID {
			t.Fatalf("wrong generation or catalog: %v", entries)
		}
		if name == "environments.json" && string(read(entries[0].Image)) != "debian slim" {
			t.Fatal("unverified base")
		}
	}
	// Seed a verified cache hit to exercise the actual lazy resolver offline.
	cache, err := layerDir(state, layer.UnpackedSHA256)
	check(err)
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("upgrade fetched toolchains eagerly")
	}
	check(privateDir(cache))
	check(os.WriteFile(filepath.Join(cache, "layer.ext4"), []byte("lazy"), 0444))
	got, err := EnrolledToolchains(t.Context(), state, newRelease.Environment, 0)
	check(err)
	if got != layer.UnpackedSHA256 {
		t.Fatal("wrong toolchain approval")
	}
}

func TestUpgradeStagesLinuxComponentsBeforeActivation(t *testing.T) {
	state := privateTempDir(t)
	dir := filepath.Join(state, "release")
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	image, imageData := compressedFixture(t, []byte("new rootfs"))
	kernel, kernelData := compressedFixture(t, []byte("new kernel"))
	helper := []byte("new host helper")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/base.zst":
			w.Write(imageData)
		case "/kernel.zst":
			w.Write(kernelData)
		case "/helper":
			w.Write(helper)
		default:
			t.Errorf("unexpected download %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	image.URL = srv.URL + "/base.zst"
	kernel.URL, kernel.Name = srv.URL+"/kernel.zst", "kernel"
	driver := testArtifact(srv.URL+"/helper", helper)
	driver.Name = "firecracker-helper"
	r := Release{OS: "linux", Arch: "amd64", Environment: protocol.Environment{ID: "debian-slim-amd64"}, Artifacts: []Artifact{image, kernel, driver}}
	files := knownArtifactFiles(r.OS, r.Arch)
	err := prepareComponents(t.Context(), Options{HTTPClient: srv.Client(), StateDir: state, Upgrade: true}, r, dir, files, protocol.NodeLimits{}, nil)
	if err == nil || !strings.Contains(err.Error(), "node connect --upgrade") {
		t.Fatalf("expected staging failure, got %v", err)
	}
	for _, item := range r.Artifacts {
		if !matchesFile(filepath.Join(dir, files[item.Name]), item.installed()) || !strings.Contains(err.Error(), linuxHostFile(item.Name)) {
			t.Fatalf("missing staging or instructions for %s", item.Name)
		}
	}
}

func TestReleaseMetadataRefusesLinkEscapes(t *testing.T) {
	state := privateTempDir(t)
	outside := privateTempDir(t)
	path := filepath.Join(state, "bootstrap.json")
	if err := os.Symlink(filepath.Join(currentRelease, "bootstrap.json"), path); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{outside, "../.release-metadata-outside", ".release-metadata-link"} {
		active := filepath.Join(state, currentRelease)
		if err := os.Symlink(target, active); err != nil {
			t.Fatal(err)
		}
		if target == ".release-metadata-link" {
			if err := os.Symlink(outside, filepath.Join(state, target)); err != nil {
				t.Fatal(err)
			}
		}
		if savePrivate(path, Bootstrap{}) == nil || readPrivate(path, &Bootstrap{}) == nil {
			t.Fatal("followed release metadata escape")
		}
		if err := os.Remove(active); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpgradeDoesNotPublishUnderRunningAgent(t *testing.T) {
	state := privateTempDir(t)
	stage, err := os.MkdirTemp(state, generationPrefix)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockStateFile(filepath.Join(state, "agent.lock"), "busy")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := activateRelease(state, stage); err == nil || !strings.Contains(err.Error(), "active node Agent") {
		t.Fatalf("unexpected result: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, currentRelease)); !os.IsNotExist(err) {
		t.Fatal("changed active release")
	}
}

func TestPruneRefusesRedirectedReleaseRoot(t *testing.T) {
	state, outside := privateTempDir(t), privateTempDir(t)
	active := generationPrefix + "active"
	for _, dir := range []string{filepath.Join(state, active), filepath.Join(outside, "old"), filepath.Join(outside, "new")} {
		if err := privateDir(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(active, filepath.Join(state, currentRelease)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(state, "releases")); err != nil {
		t.Fatal(err)
	}
	if pruneReleases(state, active, "new") == nil {
		t.Fatal("followed redirected releases")
	}
	if _, err := os.Stat(filepath.Join(outside, "old")); err != nil {
		t.Fatal(err)
	}
}
