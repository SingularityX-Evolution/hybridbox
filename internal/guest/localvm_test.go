//go:build localvm

package guest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// This test only contacts an explicitly supplied, owned Linux guest. It never
// provisions or starts a VM. Fixture provisioning requires guest sudo during
// the test and creates only /workspace/sbx-fuse-fixture and /data/sbx-fuse.
func TestLocalVMRealFUSEAndPTY(t *testing.T) {
	raw := os.Getenv("SBX_TEST_GUEST_ENDPOINT")
	if raw == "" {
		t.Skip("SBX_TEST_GUEST_ENDPOINT is required for explicit real guest test")
	}
	var ep protocol.GuestEndpoint
	if err := json.Unmarshal([]byte(raw), &ep); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	s := NewSSH(ep)
	boot, err := s.Ready(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("real guest boot=%s", boot)
	run := func(argv ...string) protocol.ExecResult {
		t.Helper()
		r, err := s.Run(ctx, protocol.ExecRequest{Argv: argv, TimeoutSeconds: 30})
		if err != nil || r.State != "completed" || r.ExitCode != 0 {
			t.Fatalf("guest command %q: %+v %v", argv[0], r, err)
		}
		return r
	}
	r, err := s.Run(ctx, protocol.ExecRequest{Argv: []string{"/bin/sh", "-c", "test -t 0 && test -t 1 && printf 'real-pty\\n'"}, PTY: true, TimeoutSeconds: 10})
	if err != nil || r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "real-pty") {
		t.Fatalf("real PTY %+v %v", r, err)
	}
	prepareLocalVolume(t, ctx, s)
	m := MountRequest{ID: "fixture-data", MetaURL: "sqlite3:///workspace/sbx-fuse-fixture/meta.db", Target: "/data/sbx-fuse"}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if _, err := s.Call(cleanup, Request{Action: "unmount", Mount: &m}); err != nil {
			t.Errorf("fixture unmount: %v", err)
		}
	}()
	reply, err := s.Call(ctx, Request{Action: "mount", Mount: &m})
	if err != nil || !reply.Mounted || reply.ReadOnly {
		t.Fatalf("real FUSE mount: %+v %v", reply, err)
	}
	run("sudo", "-n", "/usr/bin/chmod", "0777", "/data/sbx-fuse")
	script := "printf 'durable-fuse-proof\\n' > /data/sbx-fuse/proof.txt && sync && sha256sum /data/sbx-fuse/proof.txt"
	first := run("/bin/sh", "-c", script)
	if _, err := s.Call(ctx, Request{Action: "unmount", Mount: &m}); err != nil {
		t.Fatal(err)
	}
	reply, err = s.Call(ctx, Request{Action: "mount", Mount: &m})
	if err != nil || !reply.Mounted {
		t.Fatalf("remount %+v %v", reply, err)
	}
	second := run("/usr/bin/sha256sum", "/data/sbx-fuse/proof.txt")
	if string(first.Stdout) != string(second.Stdout) {
		t.Fatal("data changed across unmount/remount")
	}
	t.Logf("real FUSE persistence checksum=%s", strings.TrimSpace(string(second.Stdout)))
	if _, err = s.Call(ctx, Request{Action: "unmount", Mount: &m}); err != nil {
		t.Fatal(err)
	}
	m.ReadOnly = true
	reply, err = s.Call(ctx, Request{Action: "mount", Mount: &m})
	if err != nil || !reply.Mounted || !reply.ReadOnly {
		t.Fatalf("read-only FUSE: %+v %v", reply, err)
	}
	failed, err := s.Run(ctx, protocol.ExecRequest{Argv: []string{"/bin/sh", "-c", "printf 'forbidden' > /data/sbx-fuse/new.txt"}, TimeoutSeconds: 5})
	if err != nil || failed.State != "completed" || failed.ExitCode == 0 {
		t.Fatalf("read-only write was not denied: %+v %v", failed, err)
	}
	t.Log("read-only kernel mount denied guest write")
}

func TestLocalVMStorageNetworkPreservesTLS(t *testing.T) {
	raw := os.Getenv("SBX_TEST_GUEST_ENDPOINT")
	if raw == "" {
		t.Skip("explicit guest endpoint required")
	}
	var ep protocol.GuestEndpoint
	if err := json.Unmarshal([]byte(raw), &ep); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s := NewSSH(ep)
	prepareLocalVolume(t, ctx, s)
	// This fixture's origin exists only at a private host Unix socket. The
	// strict VM can reach it solely through the explicit reverse SSH channel.
	dir, err := os.MkdirTemp("/tmp", "sbx-storage-tls-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "origin.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "storage.fixture.test"}, DNSNames: []string{"storage.fixture.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "approved-tls-origin") }), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = origin.Serve(tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}))
	}()
	defer origin.Close()
	tunnel, err := s.ReverseForwardDynamic(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	port := tunnel.Addr().(*net.TCPAddr).Port
	m := MountRequest{ID: "fixture-data", MetaURL: "sqlite3:///workspace/sbx-fuse-fixture/meta.db", Target: "/data/sbx-fuse",
		Network: []EndpointMapping{{Hostname: "storage.fixture.test", LoopbackIP: "127.80.10.1", Port: 8443, ReversePort: port}}}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := s.Call(cleanup, Request{Action: "unmount", Mount: &m}); err != nil {
			t.Errorf("cleanup %v", err)
		}
	}()
	reply, err := s.Call(ctx, Request{Action: "mount", Mount: &m})
	if err != nil || !reply.Mounted {
		t.Fatalf("network mount %+v %v", reply, err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	r, err := s.Run(ctx, protocol.ExecRequest{Argv: []string{"/usr/bin/tee", "/tmp/sbx-storage-fixture-ca.pem"}, Stdin: ca, TimeoutSeconds: 5})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("CA staging: %+v %v", r, err)
	}
	defer s.Run(context.Background(), protocol.ExecRequest{Argv: []string{"/bin/rm", "-f", "/tmp/sbx-storage-fixture-ca.pem"}, TimeoutSeconds: 5})
	r, err = s.Run(ctx, protocol.ExecRequest{Argv: []string{
		"sudo", "-n", "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect",
		"--property=BindReadOnlyPaths=" + filepath.Join(mountDir(m), "hosts") + ":/etc/hosts",
		"/usr/bin/curl", "--noproxy", "*", "--max-time", "10", "--fail", "--silent", "--show-error",
		"--cacert", "/tmp/sbx-storage-fixture-ca.pem", "https://storage.fixture.test:8443",
	}, TimeoutSeconds: 15})
	if err != nil || r.ExitCode != 0 || string(r.Stdout) != "approved-tls-origin" {
		t.Fatalf("TLS forward %+v %v", r, err)
	}
	t.Log("real guest scoped DNS + reverse SSH + host Unix socket preserved HTTPS hostname verification")
	// An incorrect hostname must still fail TLS validation through the same
	// fixed byte transport; the proxy does not terminate or weaken TLS.
	r, err = s.Run(ctx, protocol.ExecRequest{Argv: []string{"/usr/bin/curl", "--noproxy", "*", "--max-time", "5", "--silent", "--cacert", "/tmp/sbx-storage-fixture-ca.pem", "--resolve", "wrong.fixture.test:8443:127.80.10.1", "https://wrong.fixture.test:8443"}, TimeoutSeconds: 10})
	if err != nil || r.ExitCode != 60 {
		t.Fatalf("TLS wrong-host rejection %+v %v", r, err)
	}
}

func prepareLocalVolume(t *testing.T, ctx context.Context, s *SSH) {
	t.Helper()
	for _, argv := range [][]string{
		{"sudo", "-n", "/usr/bin/mkdir", "-p", "/workspace/sbx-fuse-fixture/objects"},
		{"sudo", "-n", "/usr/local/bin/juicefs", "format", "--no-update", "--storage", "file", "--bucket", "/workspace/sbx-fuse-fixture/objects/", "sqlite3:///workspace/sbx-fuse-fixture/meta.db", "sbx-local-fixture"},
	} {
		r, err := s.Run(ctx, protocol.ExecRequest{Argv: argv, TimeoutSeconds: 30})
		if err != nil || r.State != "completed" || r.ExitCode != 0 {
			t.Fatalf("fixture setup: %+v %v", r, err)
		}
	}
}

func TestLocalVMVerifiedJuiceFSInstall(t *testing.T) {
	endpoint := os.Getenv("SBX_TEST_GUEST_ENDPOINT")
	path := os.Getenv("SBX_TEST_JUICEFS_ARCHIVE")
	if endpoint == "" || path == "" {
		t.Skip("explicit guest endpoint and staged official JuiceFS archive required")
	}
	var ep protocol.GuestEndpoint
	if err := json.Unmarshal([]byte(endpoint), &ep); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	arch := os.Getenv("SBX_TEST_JUICEFS_ARCH")
	if arch == "" {
		arch = "arm64"
	}
	_, digest, err := VerifyJuiceFSArchive(raw, arch)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := NewSSH(ep)
	reply, err := s.InstallJuiceFS(ctx, raw)
	if err != nil || reply.ArtifactSHA256 != digest {
		t.Fatalf("verified install digest mismatch: %v", err)
	}
	ready, err := s.Call(ctx, Request{Action: "juicefs-ready"})
	if err != nil || ready.ArtifactSHA256 != digest {
		t.Fatalf("installed executable verification failed: %v", err)
	}
	raw[len(raw)/2] ^= 1
	if _, err = s.InstallJuiceFS(ctx, raw); err == nil {
		t.Fatal("guest accepted modified archive")
	}
	ready, err = s.Call(ctx, Request{Action: "juicefs-ready"})
	if err != nil || ready.ArtifactSHA256 != digest {
		t.Fatal("rejected archive changed installed executable")
	}
	t.Logf("guest independently verified official JuiceFS archive; executable SHA256 %s", digest)
}

func TestLocalVMFailedMountCleansOwnedCredentials(t *testing.T) {
	raw := os.Getenv("SBX_TEST_GUEST_ENDPOINT")
	if raw == "" {
		t.Skip("explicit guest endpoint required")
	}
	var ep protocol.GuestEndpoint
	if err := json.Unmarshal([]byte(raw), &ep); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s := NewSSH(ep)
	m := MountRequest{
		ID: "fixture-failed", Target: "/data/sbx-failed-fuse",
		MetaURL: "sqlite3:///workspace/sbx-fuse-fixture/nonexistent-parent/not-a-volume.db",
		Secrets: map[string]string{"SECRET_KEY": "isolated-test-value"},
	}
	defer s.Call(context.Background(), Request{Action: "unmount", Mount: &m})
	if reply, err := s.Call(ctx, Request{Action: "mount", Mount: &m}); err == nil || reply.Mounted {
		t.Fatal("invalid metadata mount was reported ready")
	}
	r, err := s.Run(ctx, protocol.ExecRequest{
		Argv: []string{"sudo", "-n", "/usr/bin/test", "!", "-e", mountDir(m)}, TimeoutSeconds: 5,
	})
	if err != nil || r.State != "completed" || r.ExitCode != 0 {
		t.Fatal("failed mount retained its private credential directory")
	}
	health, err := s.Call(ctx, Request{Action: "mount-health", Mount: &m})
	if err == nil || health.Mounted {
		t.Fatal("failed mount health passed")
	}
	t.Log("failed real mount rejected readiness and removed owned transient credentials")
}
