package onboarding

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func privateTempDir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if err := os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func signedFixture(t *testing.T, origin string) (SignedRelease, Release) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	b := []byte("test")
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	r := Release{Version: "test-v1", OS: "darwin", Arch: "arm64", Environment: protocol.Environment{ID: "debian-slim-arm64", Arch: "arm64", Image: origin + "/image", ImageSHA256: digest}, RelayRegion: json.RawMessage(`{"RegionID":901,"Nodes":[{"Name":"test","HostName":"relay.example.test","RegionID":901}]}`)}
	for _, name := range []string{"hbx", "lima", "guest-helper", "juicefs", "image"} {
		a := Artifact{Name: name, URL: origin + "/" + name, SHA256: digest, Size: 4, Format: "file"}
		if name == "lima" {
			a.Format = "tar.gz"
			a.UnpackedSize = 1024
		}
		r.Artifacts = append(r.Artifacts, a)
	}
	raw, _ := json.Marshal(r)
	return SignedRelease{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)), PublicKey: base64.StdEncoding.EncodeToString(pub)}, r
}
func TestReleaseRequiresSignedCompleteBoundedComponents(t *testing.T) {
	env, r := signedFixture(t, "https://example.test")
	if _, e := DecodeRelease(env); e != nil {
		t.Fatal(e)
	}
	changed := env
	changed.Payload = base64.StdEncoding.EncodeToString([]byte(`{}`))
	if _, e := DecodeRelease(changed); e == nil {
		t.Fatal("accepted tampered manifest")
	}
	for name, mutate := range map[string]func(*Release){
		"duplicate":      func(r *Release) { r.Artifacts[1] = r.Artifacts[0] },
		"http":           func(r *Release) { r.Artifacts[0].URL = "http://example.test/file" },
		"unknown":        func(r *Release) { r.Artifacts[3].Name = "unexpected" },
		"traversal-url":  func(r *Release) { r.Artifacts[3].URL = "https://example.test/downloads/%2e%2e/file" },
		"traversal-name": func(r *Release) { r.Artifacts[0].Name = "../hbx" },
		"unbounded":      func(r *Release) { r.Artifacts[1].UnpackedSize = 0 },
		"image":          func(r *Release) { r.Environment.Image = "https://other.test/image" },
		"partial":        func(r *Release) { r.Artifacts = r.Artifacts[:4] },
	} {
		t.Run(name, func(t *testing.T) {
			copy := r
			copy.Artifacts = append([]Artifact(nil), r.Artifacts...)
			mutate(&copy)
			pub, key, _ := ed25519.GenerateKey(rand.Reader)
			raw, _ := json.Marshal(copy)
			bad := SignedRelease{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)), PublicKey: base64.StdEncoding.EncodeToString(pub)}
			if _, e := DecodeRelease(bad); e == nil {
				t.Fatal("invalid release accepted")
			}
		})
	}
}
func TestStatePinsTrustAndPreservesKey(t *testing.T) {
	d := privateTempDir(t)
	env, r := signedFixture(t, "https://example.test")
	b := Bootstrap{Version: "v1", ControlURL: "https://nodes.example.test", CA: "ca-a", GrantPublicKey: "grant", Release: env}
	a, e := newAttempt("https://example.test", "pair-test", "my-mac", "My Mac", b, r)
	if e != nil {
		t.Fatal(e)
	}
	if e = savePrivate(filepath.Join(d, "attempt.json"), a); e != nil {
		t.Fatal(e)
	}
	var recovered Attempt
	if e = readPrivate(filepath.Join(d, "attempt.json"), &recovered); e != nil {
		t.Fatal(e)
	}
	k, _ := keyFromAttempt(a)
	recoveredKey, _ := keyFromAttempt(recovered)
	if !bytes.Equal(k, recoveredKey) {
		t.Fatal("key changed")
	}
	if e = checkPinned(recovered, b, r); e != nil {
		t.Fatal(e)
	}
	b.CA = "ca-b"
	if checkPinned(recovered, b, r) == nil {
		t.Fatal("accepted changed CA")
	}
	link := filepath.Join(d, "symlink.json")
	if e = os.Symlink(filepath.Join(d, "attempt.json"), link); e != nil {
		t.Fatal(e)
	}
	if readPrivate(link, &recovered) == nil {
		t.Fatal("read symlink state")
	}
	if atomicFile(link, []byte("no"), 0600) == nil {
		t.Fatal("overwrote symlink")
	}
	if e = os.Chmod(filepath.Join(d, "attempt.json"), 0644); e != nil {
		t.Fatal(e)
	}
	if readPrivate(filepath.Join(d, "attempt.json"), &recovered) == nil {
		t.Fatal("read public private key")
	}
}
func TestInstallationLockExcludesSecondWriter(t *testing.T) {
	d := privateTempDir(t)
	unlock, e := Lock(d)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	if second, e := Lock(d); e == nil {
		second()
		t.Fatal("two installers acquired same lock")
	}
}
func TestEffectiveLimitsCannotExceedLocalConsent(t *testing.T) {
	a := protocol.NodeLimits{MaxVCPU: 100, MaxMemoryMiB: 100000, MaxDiskGiB: 999, MinFreeDiskGiB: 1, MaxVMs: 100}
	b := protocol.DefaultNodeLimits()
	if got := lowerLimits(a, b); got != b {
		t.Fatalf("limits exceeded local consent: %+v", got)
	}
}
func writeArchive(t *testing.T, entries []*tar.Header, bodies []string) string {
	t.Helper()
	file := filepath.Join(privateTempDir(t), "lima.tar.gz")
	f, e := os.Create(file)
	if e != nil {
		t.Fatal(e)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for i, h := range entries {
		if e = tw.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
		if i < len(bodies) && bodies[i] != "" {
			if _, e = io.WriteString(tw, bodies[i]); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e = tw.Close(); e != nil {
		t.Fatal(e)
	}
	if e = gz.Close(); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	return file
}
func TestExtractLimaConfinesArchiveAndAcceptsInternalLink(t *testing.T) {
	valid := []*tar.Header{{Name: "bin/limactl", Typeflag: tar.TypeReg, Mode: 0755, Size: 4}, {Name: "bin/lima", Typeflag: tar.TypeSymlink, Linkname: "limactl"}}
	archive := writeArchive(t, valid, []string{"test", ""})
	dest := filepath.Join(privateTempDir(t), "lima")
	if e := extractLima(archive, dest, 4); e != nil {
		t.Fatal(e)
	}
	if e := extractLima(archive, dest, 4); e == nil {
		t.Fatal("overwrote existing runtime")
	}
	for _, h := range []*tar.Header{
		{Name: "../outside", Typeflag: tar.TypeReg, Size: 4},
		{Name: "/outside", Typeflag: tar.TypeReg, Size: 4},
		{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "../../outside"},
		{Name: "device", Typeflag: tar.TypeChar},
		{Name: "hardlink", Typeflag: tar.TypeLink, Linkname: "/outside"},
	} {
		t.Run(h.Name, func(t *testing.T) {
			body := ""
			if h.Typeflag == tar.TypeReg {
				body = "test"
			}
			bad := writeArchive(t, []*tar.Header{h}, []string{body})
			if e := extractLima(bad, filepath.Join(privateTempDir(t), "lima"), 32); e == nil {
				t.Fatal("accepted unsafe archive")
			}
		})
	}
	archive = writeArchive(t, []*tar.Header{{Name: "bin/limactl", Typeflag: tar.TypeReg, Mode: 0755, Size: 4}}, []string{"test"})
	if extractLima(archive, filepath.Join(privateTempDir(t), "lima"), 3) == nil {
		t.Fatal("ignored unpacked limit")
	}
	pivot := writeArchive(t, []*tar.Header{{Name: "pivot", Typeflag: tar.TypeSymlink, Linkname: "inside"}, {Name: "pivot/file", Typeflag: tar.TypeReg, Size: 4}}, []string{"", "test"})
	if extractLima(pivot, filepath.Join(privateTempDir(t), "lima"), 4) == nil {
		t.Fatal("wrote through symlink parent")
	}
}
func TestServicePlistUsesLiteralArgvAndOwnedLabel(t *testing.T) {
	h, _ := os.UserHomeDir()
	state := filepath.Join(h, ".sbx-node & test")
	dir := filepath.Join(state, "releases", "test-v1")
	inst := Installation{Version: "test-v1", NodeID: "node-test", ReleaseDir: dir, Program: filepath.Join(dir, "hbx"), ServiceLabel: "sh.hybridbox.node-test", ServicePath: filepath.Join(h, "Library", "LaunchAgents", "sh.hybridbox.node-test.plist")}
	inst.Arguments = []string{inst.Program, "agent", "--config", filepath.Join(state, "node.json"), "--limits-file", filepath.Join(state, "limits.json")}
	data, e := ServicePlist(inst, state)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(data), "&amp; test") || !strings.Contains(string(data), "<key>AbandonProcessGroup</key><true/>") || strings.Contains(string(data), "/bin/sh") {
		t.Fatal("service lost literal argv or VM preservation behavior")
	}
	inst.Arguments = append(inst.Arguments, "bad\nargument")
	if _, e = ServicePlist(inst, state); e == nil {
		t.Fatal("accepted newline arg")
	}
}
func TestDownloadDigestFailureNeverReplacesExistingFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("evil")) }))
	defer srv.Close()
	d := privateTempDir(t)
	dest := filepath.Join(d, "hbx")
	if e := os.WriteFile(dest, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256([]byte("good"))
	a := Artifact{Name: "hbx", URL: srv.URL, SHA256: hex.EncodeToString(hash[:]), Size: 4, Format: "file"}
	if e := (downloadOptions{backoff: time.Second}).download(context.Background(), srv.Client(), a, dest, 0); e == nil {
		t.Fatal("accepted bad digest")
	}
	b, _ := os.ReadFile(dest)
	if string(b) != "original" {
		t.Fatal("changed original executable")
	}
}
func TestEnrollmentProofIsBoundToSessionAndAttempt(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(key, protocol.EnrollmentProof("pair-one", "attempt-one", "random"))
	if !ed25519.Verify(pub, protocol.EnrollmentProof("pair-one", "attempt-one", "random"), sig) {
		t.Fatal("valid proof failed")
	}
	if ed25519.Verify(pub, protocol.EnrollmentProof("pair-other", "attempt-one", "random"), sig) {
		t.Fatal("cross-session proof accepted")
	}
}

func TestConnectRecoversCommittedEnrollmentAndNeverAllocatesVM(t *testing.T) {
	if !SupportedTarget(runtime.GOOS, runtime.GOARCH) {
		t.Skip("unsupported node platform")
	}
	state, e := os.MkdirTemp("/tmp", "sbx-onboard-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(state)
	caPub, caKey, _ := ed25519.GenerateKey(rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caKey)
	if e != nil {
		t.Fatal(e)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	var boot Bootstrap
	var claim protocol.EnrollmentClaimRequest
	var en protocol.EnrollmentResponse
	claimCalls, exchangeCalls, enrollments := 0, 0, 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case BootstrapPath:
			if r.URL.Query().Get("os") != runtime.GOOS || r.URL.Query().Get("arch") != runtime.GOARCH {
				t.Error("wrong bootstrap target")
			}
			_ = json.NewEncoder(w).Encode(boot)
		case PairPath + "pair-test/claims", PairPath + "pair-repair/claims", PairPath + "pair-wrong/claims":
			sessionID := strings.Split(r.URL.Path, "/")[4]
			var next protocol.EnrollmentClaimRequest
			if e := json.NewDecoder(r.Body).Decode(&next); e != nil {
				t.Error(e)
			}
			if claim.AttemptID != "" && ((sessionID == "pair-test" && claim.AttemptID != next.AttemptID) || claim.CSR != next.CSR) {
				t.Error("retry changed persisted identity")
			}
			if next.OS != runtime.GOOS || next.Arch != runtime.GOARCH {
				t.Error("wrong claim target")
			}
			claim = next
			claimCalls++
			_ = json.NewEncoder(w).Encode(protocol.EnrollmentChallenge{SessionID: sessionID, AttemptID: claim.AttemptID, Challenge: "random-challenge", Fingerprint: "fingerprint", VerificationCode: "123456", State: "waiting_approval", ExpiresAt: time.Now().Add(time.Minute)})
		case PairPath + "pair-test/exchange", PairPath + "pair-repair/exchange", PairPath + "pair-wrong/exchange":
			sessionID := strings.Split(r.URL.Path, "/")[4]
			exchangeCalls++
			var req protocol.EnrollmentExchangeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			p, _ := pem.Decode([]byte(claim.CSR))
			csr, e := x509.ParseCertificateRequest(p.Bytes)
			if e != nil {
				t.Fatal(e)
			}
			sig, _ := base64.StdEncoding.DecodeString(req.Signature)
			if !ed25519.Verify(csr.PublicKey.(ed25519.PublicKey), protocol.EnrollmentProof(sessionID, claim.AttemptID, req.Challenge), sig) {
				t.Error("invalid proof")
			}
			if enrollments == 0 {
				enrollments++
				leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "node-test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
				raw, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, caKey)
				en = protocol.EnrollmentResponse{Node: protocol.Node{ID: "node-test", Name: claim.Name, Project: "test"}, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), CA: caPEM, GrantPublicKey: "test-grant"}
			}
			if exchangeCalls == 1 {
				h := w.(http.Hijacker)
				conn, _, err := h.Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
				return
			}
			replyEnrollment := en
			if sessionID == "pair-wrong" {
				replyEnrollment.Node.ID = "node-unexpected"
			}
			_ = json.NewEncoder(w).Encode(protocol.EnrollmentExchangeResponse{State: "enrolled", Enrollment: &replyEnrollment, Limits: protocol.DefaultNodeLimits()})
		case "/v1/nodes/self":
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				t.Error("device mTLS missing")
			}
			_ = json.NewEncoder(w).Encode(en.Node)
		case "/v1/nodes/self/setup":
			w.WriteHeader(http.StatusNoContent)
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				t.Errorf("unexpected control action %s", r.URL.Path)
			}
			http.Error(w, "intentional permanent component failure", http.StatusNotFound)
		}
	})
	srv := httptest.NewUnstartedServer(handler)
	serverPub, serverKey, _ := ed25519.GenerateKey(rand.Reader)
	// Reuse httptest's server certificate for web TLS; separate signed control
	// CA below is added to its trust roots by using a server certificate for IP.
	serverCert := &x509.Certificate{SerialNumber: big.NewInt(4), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	serverDER, _ := x509.CreateCertificate(rand.Reader, serverCert, caCert, serverPub, caKey)
	serverPK, _ := x509.MarshalPKCS8PrivateKey(serverKey)
	tlsCert, _ := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverPK}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	release, _ := signedFixture(t, srv.URL)
	if runtime.GOOS == "linux" {
		_, sign := linuxFixture(t, srv.URL, runtime.GOARCH)
		release = sign()
	}
	boot = Bootstrap{Version: "v1", ControlURL: srv.URL, CA: caPEM, GrantPublicKey: "test-grant", Release: release}
	opts := Options{Server: srv.URL, PairID: "pair-test", Name: "test-mac", StateDir: state, HTTPClient: srv.Client(), ApprovalTimeout: time.Second}
	opts.ReleaseSHA256 = strings.Repeat("0", 64)
	if _, err := Connect(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "SHA256") || claimCalls != 0 {
		t.Fatal("installer mismatch reached enrollment")
	}
	envelope, _ := release.CanonicalJSON()
	digest := sha256.Sum256(envelope)
	opts.ReleaseSHA256 = hex.EncodeToString(digest[:])
	if _, e = Connect(context.Background(), opts); e == nil {
		t.Fatal("lost enrollment response appeared successful")
	}
	if _, e = os.Stat(filepath.Join(state, "node.json")); !os.IsNotExist(e) {
		t.Fatal("identity commit marker written before result arrived")
	}
	if _, e = Connect(context.Background(), opts); e == nil {
		t.Fatal("component download should fail before runtime or service execution")
	}
	cfg, e := client.Load(filepath.Join(state, "node.json"))
	if e != nil {
		t.Fatal(e)
	}
	if cfg.NodeID != "node-test" || cfg.Token != "" {
		t.Fatal("identity recovery failed")
	}
	if enrollments != 1 || claimCalls != 2 || exchangeCalls != 2 {
		t.Fatalf("unexpected recovery counts %d %d %d", enrollments, claimCalls, exchangeCalls)
	}
	if _, e = Connect(context.Background(), opts); e == nil {
		t.Fatal("expected component failure on installation retry")
	}
	if exchangeCalls != 2 {
		t.Fatal("installation retry unnecessarily re-enrolled device")
	}
	before, err := os.ReadFile(filepath.Join(state, "device-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	opts.PairID = "pair-repair"
	if _, e = Connect(context.Background(), opts); e == nil {
		t.Fatal("expected component failure after reapproval")
	}
	after, err := os.ReadFile(filepath.Join(state, "device-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || enrollments != 1 || exchangeCalls != 3 {
		t.Fatal("fresh approval replaced the original identity")
	}
	opts.PairID = "pair-wrong"
	if _, e = Connect(context.Background(), opts); e == nil || !strings.Contains(e.Error(), "NodeID") {
		t.Fatalf("unexpected NodeID replacement was not rejected: %v", e)
	}
	preserved, err := client.Load(filepath.Join(state, "node.json"))
	if err != nil || preserved.NodeID != "node-test" {
		t.Fatal("existing NodeID was overwritten")
	}
}

func linuxFixture(t *testing.T, origin, arch string) (*Release, func() SignedRelease) {
	t.Helper()
	_, r := signedFixture(t, origin)
	r.OS, r.Arch, r.Environment.Arch = "linux", arch, arch
	r.Environment.ID = "debian-slim-" + arch
	r.Environment.Image = origin + "/downloads/rootfs-linux-" + arch + ".ext4"
	r.Environment.Kernel = LinuxKernelURL(r.Environment.Image, arch)
	r.Environment.KernelSHA256 = r.Environment.ImageSHA256
	r.Artifacts[4].URL = r.Environment.Image
	r.Artifacts = append(r.Artifacts, Artifact{Name: "firecracker-helper", URL: origin + "/downloads/sbx-firecracker-helper-linux-" + arch, SHA256: r.Environment.ImageSHA256, Size: 4, Format: "file"})
	r.Artifacts[1] = Artifact{Name: "kernel", URL: r.Environment.Kernel, SHA256: r.Environment.KernelSHA256, Size: 4, Format: "file"}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sign := func() SignedRelease {
		raw, _ := json.Marshal(r)
		return SignedRelease{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)), PublicKey: base64.StdEncoding.EncodeToString(pub)}
	}
	return &r, sign
}

func TestLinuxReleasesMatchHostAndService(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			r, sign := linuxFixture(t, "https://example.test", arch)
			if _, err := hostRelease(sign(), "linux", arch); err != nil {
				t.Fatal(err)
			}
			if _, err := hostRelease(sign(), "darwin", "arm64"); err == nil {
				t.Fatal("wrong host")
			}
			r.Environment.KernelSHA256 = strings.Repeat("a", 64)
			if _, err := DecodeRelease(sign()); err == nil {
				t.Fatal("accepted mismatched kernel")
			}
			r.Artifacts[1].Name = "lima"
			if _, err := DecodeRelease(sign()); err == nil {
				t.Fatal("accepted Lima on Linux")
			}
			home, _ := os.UserHomeDir()
			state := filepath.Join(home, "test %i $HOME")
			dir := filepath.Join(state, "releases", "test-v1")
			args := targetArguments(state, dir, Release{OS: "linux", Arch: arch})
			inst := Installation{Version: "test-v1", NodeID: "node-test", ReleaseDir: dir, Program: args[0], ServiceLabel: "sh.hybridbox.node-test", ServicePath: linuxUnitPath(home, "sh.hybridbox.node-test"), Arguments: args}
			data, err := serviceUnit(inst, state)
			if err != nil {
				t.Fatal(err)
			}
			unit := string(data)
			if strings.Count(unit, "\nKillMode=process\n") != 1 || !strings.Contains(unit, "--host-helper") || !strings.Contains(unit, "linux-"+arch) || !strings.Contains(unit, "ExecStart=:") || !strings.Contains(unit, "%%i $HOME") || strings.Contains(unit, "lima") || strings.Contains(unit, "launch") {
				t.Fatal(unit)
			}
			for _, path := range []string{state + "\\", state + "\\dir", state + " ", state + "\t", " " + state} {
				if _, err := serviceUnit(inst, path); err == nil {
					t.Fatalf("accepted working directory %q", path)
				}
				bad := inst
				bad.Arguments = append(inst.Arguments, path)
				if _, err := serviceUnit(bad, state); err == nil {
					t.Fatalf("accepted service argument %q", path)
				}
			}
			inst.Arguments = append(inst.Arguments, "\nExecStart=bad")
			if _, err := serviceUnit(inst, state); err == nil {
				t.Fatal("accepted service directive injection")
			}
		})
	}
}

func TestDefaultStateDirOnlyReusesInstalledLegacyNode(t *testing.T) {
	for _, marker := range []string{"", "attempt.json", "installation.json", "node.json"} {
		t.Run("legacy-"+marker, func(t *testing.T) {
			h := t.TempDir()
			t.Setenv("HOME", h)
			current, legacy := filepath.Join(h, ".hbx-node"), filepath.Join(h, ".sbx-node")
			check := func(want string) {
				t.Helper()
				if got, err := DefaultStateDir(); err != nil || got != want {
					t.Fatalf("got %q, %v, want %q", got, err, want)
				}
			}
			check(current)
			if err := os.Mkdir(legacy, 0700); err != nil {
				t.Fatal(err)
			}
			if marker != "" {
				if err := os.WriteFile(filepath.Join(legacy, marker), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if marker == "installation.json" || marker == "node.json" {
				check(legacy)
			} else {
				check(current)
			}
			if err := os.Mkdir(current, 0700); err != nil {
				t.Fatal(err)
			}
			check(current)
			if _, err := os.Lstat(legacy); err != nil {
				t.Fatal("legacy directory changed")
			}
		})
	}
}

func TestSignedReleasePreparesOnlyListedStoragePlugins(t *testing.T) {
	archive := writeArchive(t, []*tar.Header{{Name: "bin/limactl", Typeflag: tar.TypeReg, Mode: 0755, Size: 4}}, []string{"test"})
	lima, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	for _, include := range []bool{false, true} {
		t.Run(map[bool]string{false: "core", true: "legacy"}[include], func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/lima":
					w.Write(lima)
				case "/juicefs":
					if !include {
						t.Error("unexpected plugin download")
					}
					w.Write([]byte("test"))
				default:
					w.Write([]byte("test"))
				}
			}))
			defer srv.Close()
			_, r := signedFixture(t, srv.URL)
			r.Artifacts[1].Size = int64(len(lima))
			sum := sha256.Sum256(lima)
			r.Artifacts[1].SHA256 = hex.EncodeToString(sum[:])
			if !include {
				r.Artifacts = append(r.Artifacts[:3], r.Artifacts[4:]...)
			}
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(r)
			en := SignedRelease{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)), PublicKey: base64.StdEncoding.EncodeToString(pub)}
			release, err := DecodeRelease(en)
			if err != nil {
				t.Fatal(err)
			}
			state := privateTempDir(t)
			t.Setenv("HOME", state)
			dir := filepath.Join(state, "releases", r.Version)
			if err := privateDir(dir); err != nil {
				t.Fatal(err)
			}
			files := knownArtifactFiles(r.OS, r.Arch)
			plugin := filepath.Join(dir, files["juicefs"])
			if !include {
				// A leftover matching archive must never opt a clean release in.
				if err := os.WriteFile(plugin, []byte("test"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(strings.Join(targetArguments(state, dir, release), " "), "--juicefs") {
				t.Fatal("plugin enabled without manifest and file")
			}
			var out bytes.Buffer
			t.Setenv("HBX_PROGRESS", "0")
			opts := Options{StateDir: state, Progress: &out, HTTPClient: srv.Client()}
			if err := prepareComponents(t.Context(), opts, release, dir, files, protocol.NodeLimits{}, nil); err != nil {
				t.Fatal(err)
			}
			want := "准备组件：guest-helper\n准备组件：hbx\n准备组件：image\n"
			if include {
				want += "准备组件：juicefs\n"
			}
			if out.String() != want+"准备组件：lima\n" {
				t.Fatal(out.String())
			}
			args := targetArguments(state, dir, release)
			if strings.Contains(strings.Join(args, " "), "--juicefs "+plugin) != include {
				t.Fatalf("plugin argv: %v", args)
			}
			inst := Installation{Version: r.Version, NodeID: "node-test", Program: args[0], ReleaseDir: dir, Arguments: args, ServiceLabel: "sh.hybridbox.node-test", ServicePath: filepath.Join(state, "Library", "LaunchAgents", "sh.hybridbox.node-test.plist")}
			plist, err := ServicePlist(inst, state)
			if err != nil || bytes.Contains(plist, []byte("--juicefs")) != include {
				t.Fatalf("service plist: %v", err)
			}
		})
	}
}
