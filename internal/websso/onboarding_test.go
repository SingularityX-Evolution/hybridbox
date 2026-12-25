//go:build !windows

package websso

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func prepareOnboarding(t *testing.T, s *Server) onboarding.Bootstrap {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("test artifact")
	sum := sha256.Sum256(artifact)
	release := onboarding.Release{Version: "test-v1", OS: "darwin", Arch: "arm64", Artifacts: []onboarding.Artifact{{Name: "hbx", URL: s.cfg.PublicOrigin + "/downloads/hbx-darwin-arm64", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(artifact)), Format: "file"}}}
	payload, _ := json.Marshal(release)
	ca, err := os.ReadFile(s.cfg.ControlCAFile)
	if err != nil {
		t.Fatal(err)
	}
	boot := onboarding.Bootstrap{Version: protocol.Version, ControlURL: "https://nodes.example:9443", CA: string(ca), GrantPublicKey: base64.StdEncoding.EncodeToString(pub), Release: onboarding.SignedRelease{Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)), PublicKey: base64.StdEncoding.EncodeToString(pub)}}
	raw, _ := json.Marshal(boot)
	s.cfg.OnboardingBootstrapFile = filepath.Join(dir, "bootstrap.json")
	s.cfg.OnboardingReleaseDir = dir
	for name, data := range map[string][]byte{"bootstrap.json": raw, "install.sh": []byte("#!/bin/sh\nexit 0\n"), "hbx-darwin-arm64": artifact, "private-key.pem": []byte("must not be public")} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s.onboarding, err = loadOnboarding(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return boot
}

func TestOnboardingPublicDownloadsAreClosedAndVerified(t *testing.T) {
	f := setup(t)
	boot := prepareOnboarding(t, f.s)
	for _, path := range []string{onboarding.BootstrapPath, "/downloads/release.json", "/downloads/install.sh", "/downloads/hbx-darwin-arm64"} {
		w := onboardingRequest(f.s, "GET", path, "", nil, "")
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if path == "/downloads/hbx-darwin-arm64" && w.Header().Get("ETag") != fmt.Sprintf(`"%x"`, sha256.Sum256(w.Body.Bytes())) {
			t.Fatal("missing signed artifact ETag")
		}
		if path == "/downloads/install.sh" && w.Header().Get("ETag") != "" {
			t.Fatal("unexpected installer ETag")
		}
	}
	for _, path := range []string{"/downloads/private-key.pem", "/downloads/bootstrap.json", "/downloads/../private-key.pem", "/downloads/%2e%2e/private-key.pem", "/downloads/install.sh?path=private-key.pem", "/api/node-onboarding/identity"} {
		w := onboardingRequest(f.s, "GET", path, "", nil, "")
		if w.Code < 400 || strings.Contains(w.Body.String(), "must not be public") {
			t.Fatalf("unsafe path %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	path := filepath.Join(f.s.cfg.OnboardingReleaseDir, "hbx-darwin-arm64")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.s.cfg.OnboardingReleaseDir, "private-key.pem"), path); err != nil {
		t.Fatal(err)
	}
	if w := onboardingRequest(f.s, "GET", "/downloads/hbx-darwin-arm64", "", nil, ""); w.Code != 503 {
		t.Fatal(w.Code)
	}
	boot.Release.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
	raw, _ := json.Marshal(boot)
	if err := os.WriteFile(f.s.cfg.OnboardingBootstrapFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOnboarding(f.s.cfg); err == nil {
		t.Fatal("accepted unsigned release")
	}
}

func TestOnboardingBootstrapCannotExposeUnexpectedConfiguration(t *testing.T) {
	f := setup(t)
	boot := prepareOnboarding(t, f.s)
	for name, transform := range map[string]func(map[string]any){
		"unknown secret field": func(v map[string]any) { v["client_secret"] = "private" },
		"private material in CA": func(v map[string]any) {
			v["ca"] = boot.CA + "-----BEGIN PRIVATE KEY-----\naGVsbG8=\n-----END PRIVATE KEY-----\n"
		},
		"preamble in CA":    func(v map[string]any) { v["ca"] = "password=private\n" + boot.CA },
		"non HTTPS control": func(v map[string]any) { v["control_url"] = "http://nodes.example" },
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(boot)
			var value map[string]any
			_ = json.Unmarshal(raw, &value)
			transform(value)
			raw, _ = json.Marshal(value)
			if err := os.WriteFile(f.s.cfg.OnboardingBootstrapFile, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadOnboarding(f.s.cfg); err == nil {
				t.Fatal("accepted unsafe bootstrap")
			}
		})
	}
}

func TestPublicPairingProxyNeverForwardsBrowserCredentials(t *testing.T) {
	f := setup(t)
	prepareOnboarding(t, f.s)
	calls := 0
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Sbx-Bridge-Key") != "" {
			t.Error("public pairing forwarded credentials")
		}
		if r.URL.Path != "/v1/enrollment-sessions/pair-test/claims" && r.URL.Path != "/v1/enrollment-sessions/pair-test/exchange" {
			t.Errorf("wrong path: %s", r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != `{"attempt_id":"attempt-test"}` {
			t.Errorf("body: %s", raw)
		}
		respond(w, 202, map[string]string{"state": "pending"})
	}))
	defer control.Close()
	f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
	for _, action := range []string{"claims", "exchange"} {
		w := onboardingRequest(f.s, "POST", "/api/node-onboarding/sessions/pair-test/"+action, `{"attempt_id":"attempt-test"}`, &http.Cookie{Name: sessionCookie, Value: "untrusted"}, "")
		if w.Code != 202 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/api/node-onboarding/sessions/pair-test/approve", "/api/node-onboarding/sessions/pair-test/cancel", "/api/node-onboarding/sessions/pair-test/claims/extra"} {
		if w := onboardingRequest(f.s, "POST", path, `{}`, nil, ""); w.Code != 404 {
			t.Fatal(path, w.Code)
		}
	}
	if w := onboardingRequest(f.s, "POST", "/api/node-onboarding/sessions/pair-test/claims", `{"large":"`+strings.Repeat("x", 65536)+`"}`, nil, ""); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if calls != 2 {
		t.Fatalf("unexpected upstream calls: %d", calls)
	}
}

func TestPrivatePairingRequiresCurrentOwnerAndCSRF(t *testing.T) {
	f := setup(t)
	f.controlRole = "owner"
	cookie, csrf := f.login("admin")
	prepareOnboarding(t, f.s)
	token := f.s.sessions[cookie.Value].token
	role := "owner"
	mutations := 0
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("did not use current session token")
		}
		if r.URL.Path == "/v1/identity" {
			respond(w, 200, Identity{Subject: "admin", Role: role, Project: "test-project"})
			return
		}
		mutations++
		respond(w, 201, map[string]string{"id": "pair-test", "state": "waiting"})
	}))
	defer control.Close()
	f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
	if w := onboardingRequest(f.s, "POST", "/api/enrollment-sessions", `{}`, nil, ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := onboardingRequest(f.s, "POST", "/api/enrollment-sessions", `{}`, cookie, ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := onboardingRequest(f.s, "POST", "/api/enrollment-sessions", `{}`, cookie, csrf); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	role = "operator"
	if w := onboardingRequest(f.s, "POST", "/api/enrollment-sessions/pair-test/approve", `{}`, cookie, csrf); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if mutations != 1 {
		t.Fatal("unauthorized mutation reached control", mutations)
	}
}

type testNodePeer struct {
	key, nonce, version string
	fail                bool
	closed              bool
	calls               int
}

func (p *testNodePeer) PeerKey() string { return p.key }
func (p *testNodePeer) SetAddress(value string) {
	if value != "test-address" {
		panic("unexpected target")
	}
}
func (p *testNodePeer) Close() error { p.closed = true; return nil }
func (p *testNodePeer) Probe(ctx context.Context, signed protocol.SignedGrant) (transport.NodeProbeResult, error) {
	p.calls++
	if p.fail {
		return transport.NodeProbeResult{}, errors.New("network failed")
	}
	return transport.NodeProbeResult{Nonce: p.nonce, Version: p.version}, nil
}

func TestNodeProbeRecordsOnlyVerifiedBoundChallenge(t *testing.T) {
	for _, mode := range []string{"success", "wrong_nonce", "network_failure", "wrong_target", "bad_version"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			f.controlRole = "owner"
			cookie, csrf := f.login("admin")
			peer := &testNodePeer{key: "nodekey:test", version: protocol.Version, fail: mode == "network_failure"}
			f.s.newNodeProbe = func() nodeProbeClient { return peer }
			recorded := 0
			control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/identity":
					respond(w, 200, Identity{Subject: "admin", Role: "owner", Project: "test-project"})
				case "/v1/nodes/node-test/probe-grants":
					var request protocol.NodeProbeRequest
					if json.NewDecoder(r.Body).Decode(&request) != nil {
						t.Error("invalid request")
					}
					peer.nonce = request.Nonce
					if mode == "wrong_nonce" {
						peer.nonce = "probe-wrong"
					}
					if mode == "bad_version" {
						peer.version = "v2"
					}
					now := f.s.now()
					g := protocol.Grant{ID: "grant-test", Actor: "admin", Project: "test-project", Action: "node-probe", TargetNodeID: "node-test", SourcePeerKey: peer.key, TargetLeaseEpoch: 1, ProbeNonce: request.Nonce, PolicyRevision: 1, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}
					if mode == "wrong_target" {
						g.TargetNodeID = "node-other"
					}
					raw, _ := json.Marshal(g)
					respond(w, 201, protocol.Connection{Address: "test-address", Grant: protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(raw), Signature: "test"}})
				case "/v1/nodes/node-test/probe-results":
					var result protocol.NodeProbeResultRequest
					_ = json.NewDecoder(r.Body).Decode(&result)
					if result.GrantID != "grant-test" || result.Nonce != peer.nonce {
						t.Error("invalid recorded result")
					}
					recorded++
					respond(w, 200, map[string]bool{"ok": true})
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer control.Close()
			f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
			w := onboardingRequest(f.s, "POST", "/api/nodes/node-test/probe", `{}`, cookie, csrf)
			if mode == "success" {
				if w.Code != 200 || recorded != 1 {
					t.Fatal(w.Code, recorded, w.Body.String())
				}
			} else if w.Code != 503 || recorded != 0 {
				t.Fatal(mode, w.Code, recorded)
			}
			if !peer.closed {
				t.Error("probe leaked peer")
			}
		})
	}
}

func TestPersonalProjectPairingAndSharingUseLiveBinding(t *testing.T) {
	f := setup(t)
	prepareOnboarding(t, f.s)
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		sub := f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		project := "prj-" + sub
		if r.URL.Path == "/v1/identity" {
			respond(w, 200, Identity{Subject: sub, Role: "owner", Project: project})
			return
		}
		if sub == "" || r.Header.Get("X-HBX-Project") != project {
			t.Error("missing verified project")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/v1/enrollment-sessions" {
			var req protocol.EnrollmentSessionRequest
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Project != project {
				t.Error("wrong project in creation request")
			}
		}
		respond(w, 200, map[string]string{"project": project})
	}))
	defer control.Close()
	f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
	for _, name := range []string{"alice", "bob"} {
		c, csrf := f.login(name)
		for _, path := range []string{"/api/members", "/api/enrollment-sessions/pair-id"} {
			if w := f.request("GET", path, c, map[string]string{"X-HBX-Project": "other"}); w.Code != 409 {
				t.Fatal("stale workspace header accepted", w.Code)
			}
			w := f.request("GET", path, c, map[string]string{"X-HBX-Project": "prj-" + name})
			if w.Code != 200 || !strings.Contains(w.Body.String(), "prj-"+name) {
				t.Fatal(w.Code, w.Body.String())
			}
		}
		if w := onboardingRequest(f.s, "POST", "/api/enrollment-sessions", "{}", c, csrf); w.Code != 200 {
			t.Fatal(w.Code)
		}
		if w := onboardingRequest(f.s, "POST", "/api/enrollment-sessions", `{"project":"foreign"}`, c, csrf); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
}

func TestTargetedBootstrapAndDownloads(t *testing.T) {
	f := setup(t)
	boot := prepareOnboarding(t, f.s)
	get := func(path string, want int) []byte {
		t.Helper()
		w := onboardingRequest(f.s, "GET", path, "", nil, "")
		if w.Code != want {
			t.Fatalf("%s status %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	path := onboarding.BootstrapPath
	get(path+"?os=darwin&arch=arm64", 200)
	get(path+"?os=linux&arch=amd64", 404)
	for _, q := range []string{"?os=linux", "?arch=arm64", "?os=linux&os=linux&arch=amd64", "?os=linux&arch=arm64&arch=arm64", "?os=linux&arch=arm64&x=1", "?os=linux&arch=arm64&", "?os=linux&arch=386", "?os=win&arch=amd64", "?os=%zz&arch=amd64", "?os=linux;arch=arm64"} {
		get(path+q, 400)
	}
	get(path+"?os=darwin&arch=amd64", 404)
	get("/downloads/release.json?os=linux&arch=amd64", 400)
	get("/api/node-onboarding/sessions/pair-x/claims?os=linux&arch=amd64", 400)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(arch, name string, size int64) onboarding.SignedRelease {
		sum := sha256.Sum256([]byte("test"))
		release := onboarding.Release{Version: "test-v1", OS: "linux", Arch: arch, Artifacts: []onboarding.Artifact{{Name: "hbx", Size: size, Format: "file", URL: f.s.cfg.PublicOrigin + "/downloads/" + name, SHA256: hex.EncodeToString(sum[:])}}}
		payload, _ := json.Marshal(release)
		return onboarding.SignedRelease{Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)), PublicKey: base64.StdEncoding.EncodeToString(pub)}
	}
	boot.Releases = map[string]onboarding.SignedRelease{"darwin/arm64": boot.Release}
	boot.SupportedTargets = []string{"darwin/arm64", "linux/amd64", "linux/arm64"}
	for _, arch := range []string{"amd64", "arm64"} {
		name := "hbx-linux-" + arch
		boot.Releases["linux/"+arch] = sign(arch, name, 4)
		if err := os.WriteFile(filepath.Join(f.s.cfg.OnboardingReleaseDir, name), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	load := func() error {
		data, _ := json.Marshal(boot)
		if err := os.WriteFile(f.s.cfg.OnboardingBootstrapFile, data, 0600); err != nil {
			t.Fatal(err)
		}
		var err error
		f.s.onboarding, err = loadOnboarding(f.s.cfg)
		return err
	}
	if err := load(); err != nil {
		t.Fatal(err)
	}
	var full onboarding.Bootstrap
	if json.Unmarshal(get(path, 200), &full) != nil || full.Release != boot.Release || len(full.Releases) != 3 || len(full.SupportedTargets) != 3 {
		t.Fatal("incomplete bootstrap")
	}
	for target, en := range boot.Releases {
		osName, arch, _ := strings.Cut(target, "/")
		var selected onboarding.Bootstrap
		if json.Unmarshal(get(path+"?arch="+arch+"&os="+osName, 200), &selected) != nil || selected.Release != en || selected.Releases != nil {
			t.Fatal("wrong selected release")
		}
		suffix := osName + "-" + arch
		get("/downloads/hbx-"+suffix, 200)
		raw, _ := json.Marshal(map[string]string{"payload": en.Payload, "public_key": en.PublicKey, "signature": en.Signature})
		if string(get("/downloads/release-"+suffix+".json", 200)) != string(raw) {
			t.Fatal("installer pin drift")
		}
	}
	broken := boot.Releases["linux/amd64"]
	broken.Signature = boot.Release.Signature
	for _, bad := range []onboarding.SignedRelease{broken, sign("arm64", "other", 4), sign("amd64", "hbx-darwin-arm64", 4), sign("amd64", "../secret", 4), sign("amd64", "install.sh", 4), sign("amd64", "other", 0), sign("amd64", "other", (8<<30)+1)} {
		boot.Releases["linux/amd64"] = bad
		if load() == nil {
			t.Fatal("accepted invalid target")
		}
	}
}

func downloadServer(t *testing.T, body []byte, idle, absolute time.Duration) (*httptest.Server, <-chan time.Duration) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "image"), body, 0600); err != nil {
		t.Fatal(err)
	}
	image := downloadSpec{size: int64(len(body)), sha256: fmt.Sprintf("%x", sha256.Sum256(body))}
	s := &Server{onboarding: &onboardingFiles{directory: dir, files: map[string]downloadSpec{"image": image}, writeIdleTimeout: idle}}
	done := make(chan time.Duration, 4)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		s.serveOnboardingDownload(w, r)
		done <- time.Since(start)
	}))
	ts.Config.WriteTimeout = absolute
	ts.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			if err := c.(*net.TCPConn).SetWriteBuffer(32 << 10); err != nil {
				t.Error(err)
			}
		}
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return ts, done
}

func TestDownloadProgressOutlivesServerWriteTimeout(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefgh"), 1<<20)
	ts, done := downloadServer(t, body, 250*time.Millisecond, 120*time.Millisecond)
	resp, err := ts.Client().Get(ts.URL + "/downloads/image")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength != int64(len(body)) {
		t.Fatal(resp.Status)
	}
	var got bytes.Buffer
	for {
		_, err := io.CopyN(&got, resp.Body, 64<<10)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(6 * time.Millisecond)
	}
	// Measure the handler itself so socket buffering cannot hide a regression.
	if elapsed := <-done; elapsed <= 400*time.Millisecond || !bytes.Equal(got.Bytes(), body) {
		t.Fatalf("server took %s, received %d/%d", elapsed, got.Len(), len(body))
	}
}

func TestDownloadRangeAndValidators(t *testing.T) {
	body := bytes.Repeat([]byte("abcdef"), 100)
	ts, _ := downloadServer(t, body, downloadWriteIdleTimeout, 120*time.Millisecond)
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(body))
	for _, tc := range []struct {
		offset, status int
		ifRange        string
	}{{100, 206, etag}, {600, 416, etag}, {100, 200, `"stale"`}} {
		req, _ := http.NewRequest("GET", ts.URL+"/downloads/image", nil)
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", tc.offset))
		req.Header.Set("If-Range", tc.ifRange)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.status {
			t.Fatalf("%v %v", resp.Status, err)
		}
		if tc.status == 200 && (!bytes.Equal(data, body) || resp.Header.Get("ETag") != etag || resp.Header.Get("Content-Range") != "") {
			t.Fatalf("stale If-Range did not return a full response: %v", resp.Header)
		}
		if tc.status == 206 && (!bytes.Equal(data, body[100:]) || resp.ContentLength != 500 || resp.Header.Get("Content-Range") != "bytes 100-599/600" || resp.Header.Get("ETag") != etag) {
			t.Fatalf("incorrect partial response: %v", resp.Header)
		}
		if tc.status == 416 && resp.Header.Get("Content-Range") != "bytes */600" {
			t.Fatal(resp.Header)
		}
	}
}

func TestDownloadStalledReaderTimesOut(t *testing.T) {
	const idle = 80 * time.Millisecond
	ts, done := downloadServer(t, make([]byte, 8<<20), idle, 5*time.Second)
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(*net.TCPConn).SetReadBuffer(8 << 10); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(conn, "GET /downloads/image HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case elapsed := <-done:
		if elapsed < idle || elapsed > time.Second {
			t.Fatalf("handler returned after %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled reader kept the handler alive")
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, conn)
	if err != nil || n == 0 || n >= 8<<20 {
		t.Fatalf("expected a closed, incomplete response: %d, %v", n, err)
	}
}
