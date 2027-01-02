//go:build darwin && !hbx_client_only

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

// Two real full hbx images stamped v1.0.1 and v1.0.2, built from the clean
// revision in the adjacent revision file. Only limactl is a stub. No VM,
// production device state, upstream relay or privileged helper is involved.
func TestAgentProcessHandover(t *testing.T) {
	dir := os.Getenv("HBX_TEST_AGENT_IMAGES")
	if dir == "" {
		t.Skip("set HBX_TEST_AGENT_IMAGES for the two-image acceptance test")
	}
	mode := os.Getenv("HBX_TEST_AGENT_FAILURE")
	timeout := 150 * time.Second
	if mode == "expired" {
		timeout += 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	first, interrupt := context.WithCancel(ctx)
	defer interrupt()
	home, e := filepath.EvalSymlinks(t.TempDir())
	checkUpdate(t, e)
	t.Setenv("HOME", home)
	t.Setenv("IN_TS_TEST", "true")
	t.Setenv("HBX_UPDATE_MODE", "")
	t.Setenv("HBX_CONFIG", "")
	read := func(name string) []byte {
		data, e := os.ReadFile(filepath.Join(dir, name))
		checkUpdate(t, e)
		return data
	}
	old, next := read("v1"), read("v2")
	target := updateOptions{agent: true}.target()
	path := filepath.Join(home, ".hbx", "upgrader", "agent")
	checkUpdate(t, os.MkdirAll(path, 0700))
	s, e := upgrader.Open(path)
	checkUpdate(t, e)
	defer s.Close()
	f := &updateFixture{t: t, dir: path, store: s, target: target, issued: time.Now().UTC().Add(-time.Minute), revision: strings.TrimSpace(string(read("revision")))}
	f.rotate()
	checkUpdate(t, os.WriteFile(s.Path(), old, 0700))
	doc := updateJSON(t, upgrader.Enrollment{Root: f.root, Target: target, Origin: "https://example.invalid", Initial: updateJSON(t, f.bundle(1, old))})
	f.write("enroll.json", doc)
	checkUpdate(t, run(ctx, []string{"update", "--agent", "--enroll-sha256", updateDigest(doc)}, nil, io.Discard, io.Discard))
	f.write("release.json", updateJSON(t, f.bundle(2, next)))
	f.cache(next)
	relay, e := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	checkUpdate(t, e)
	defer relay.Close()
	idp := httptest.NewUnstartedServer(nil)
	dev, e := devidp.New("http://"+idp.Listener.Addr().String(), "hybridbox-cli")
	checkUpdate(t, e)
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	srv, e := control.New(control.Config{StateDir: filepath.Join(home, "control"), Issuer: idp.URL, ClientID: "hybridbox-cli", Project: "poc", Members: map[string]string{"alice": "owner"}})
	checkUpdate(t, e)
	defer srv.Close()
	var released, probes, ready, cycles, initial, checks, opens, verified atomic.Int32
	var online atomic.Pointer[protocol.ReportReceipt]
	interrupted := make(chan struct{}, 1)
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/self/ephemeral-rollback/preflight", "/v1/nodes/self/ephemeral-rollback/verify":
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, r)
			var result protocol.RollbackReport
			if json.Unmarshal(rec.Body.Bytes(), &result) == nil {
				if rec.Code == 200 && result.Verified && result.Frozen && result.BlockingCount == 0 {
					verified.Add(1)
				}
				if rec.Code == 409 {
					t.Log("handover refused", result.Error())
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		case "/v1/nodes/self/lease/release":
			n := released.Add(1)
			if n == 1 && (mode == "before" || mode == "expired") {
				// FenceAgent is durable but no release receipt has reached the
				// supervisor. Model both sides of the transaction commit.
				if mode == "expired" {
					rec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(rec, r)
					if rec.Code != 200 {
						t.Errorf("release status %d", rec.Code)
					}
				}
				interrupted <- struct{}{}
				<-first.Done()
				return
			}
			if mode == "release" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if mode == "timeout" {
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, r)
				if rec.Code != 200 {
					t.Errorf("release status %d", rec.Code)
				}
				<-r.Context().Done()
				return
			}
		case "/v1/nodes/self/lease/probe":
			n := probes.Add(1)
			if mode == "retry" && n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(429)
				return
			}
			if mode == "double" || mode == "probe" && n == 1 {
				w.WriteHeader(409)
				return
			}
		case "/v1/nodes/self/lease/ready":
			check := r.URL.Query().Get("check") == "1"
			if check && checks.Add(1) == 1 && mode == "retry" {
				w.WriteHeader(429)
				return
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, r)
			if !check && rec.Code == 200 {
				if opens.Add(1) == 1 && mode == "retry" {
					w.WriteHeader(502)
					return
				}
				ready.Add(1)
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		case "/v1/nodes/self/reports":
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, r)
			if rec.Code == 200 {
				initial.Add(1)
				if released.Load() > 0 {
					cycles.Add(1)
				}
				if ready.Load() > 0 {
					var receipt protocol.ReportReceipt
					if json.Unmarshal(rec.Body.Bytes(), &receipt) == nil && receipt.Accepted {
						online.Store(&receipt)
					}
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	hs.TLS, e = srv.TLSConfig()
	checkUpdate(t, e)
	hs.StartTLS()
	defer hs.Close()
	_, _, ca, _ := srv.TLSFiles()
	config := filepath.Join(home, "client.json")
	checkUpdate(t, run(ctx, []string{"--config", config, "login", "--url", hs.URL, "--ca", ca, "--issuer", idp.URL, "--dev", "--subject", "alice"}, nil, io.Discard, io.Discard))
	ownerCfg, e := client.Load(config)
	checkUpdate(t, e)
	owner, e := client.New(ownerCfg)
	checkUpdate(t, e)
	defer owner.Close()
	var freeze protocol.RollbackReport
	checkUpdate(t, owner.Do(ctx, "POST", "/v1/admin/ephemeral-rollback/freeze", protocol.RollbackRequest{}, &freeze, ""))
	if !freeze.Frozen || freeze.Epoch == 0 {
		t.Fatal("admission remains open")
	}
	var session protocol.EnrollmentSession
	checkUpdate(t, owner.Do(ctx, "POST", "/v1/enrollment-sessions", protocol.EnrollmentSessionRequest{}, &session, ""))
	base := "/v1/enrollment-sessions/" + session.ID
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	checkUpdate(t, e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, priv)
	checkUpdate(t, e)
	claim := protocol.EnrollmentClaimRequest{OS: "darwin", Arch: runtime.GOARCH, Name: "fixture", Hostname: "fixture", AttemptID: protocol.NewID("attempt"), CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}
	var proof protocol.EnrollmentChallenge
	checkUpdate(t, owner.Do(ctx, "POST", base+"/claims", claim, &proof, ""))
	// The test starts no VMs or disks. Reserve only the minimum for its fixture.
	limits := protocol.DefaultNodeLimits()
	limits.MinFreeDiskGiB = 1
	checkUpdate(t, owner.Do(ctx, "POST", base+"/approve", protocol.EnrollmentApproveRequest{AttemptID: claim.AttemptID, Fingerprint: proof.Fingerprint, Limits: limits}, nil, ""))
	sig := ed25519.Sign(priv, protocol.EnrollmentProof(session.ID, claim.AttemptID, proof.Challenge))
	var ex protocol.EnrollmentExchangeResponse
	checkUpdate(t, owner.Do(ctx, "POST", base+"/exchange", protocol.EnrollmentExchangeRequest{AttemptID: claim.AttemptID, Challenge: proof.Challenge, Signature: base64.StdEncoding.EncodeToString(sig)}, &ex, ""))
	state := filepath.Join(home, "node")
	checkUpdate(t, os.MkdirAll(state, 0700))
	write := func(name string, b []byte) string {
		path := filepath.Join(state, name)
		checkUpdate(t, os.WriteFile(path, b, 0600))
		return path
	}
	der, e := x509.MarshalPKCS8PrivateKey(priv)
	checkUpdate(t, e)
	en := ex.Enrollment
	write("grant-public-key", []byte(en.GrantPublicKey))
	node := client.Config{URL: hs.URL, CAFile: ca, Project: en.Node.Project, NodeID: en.Node.ID, CertFile: write("device.pem", []byte(en.Certificate)), KeyFile: write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
	env := write("env", updateJSON(t, []protocol.Environment{{ID: "fixture", Arch: runtime.GOARCH, Image: "https://example.invalid/image", ImageSHA256: strings.Repeat("a", 64)}}))
	mac := filepath.Join(state, "runtime", "mac")
	checkUpdate(t, runtimeutil.InitRoot(mac, "hybridbox/mac-vz/v1"))
	unlock, e := runtimeutil.Lock(mac)
	checkUpdate(t, e)
	unlock()
	for _, p := range []string{"instances", "lima/_disks"} {
		checkUpdate(t, os.MkdirAll(filepath.Join(mac, p), 0700))
	}
	lima := write("lima", []byte("#!/bin/sh\ncase \"$2\" in --version) echo 'limactl version 2.2.1';; list) exit 0;; disk) test \"$3\" = ls;; *) exit 1;; esac\n"))
	checkUpdate(t, os.Chmod(lima, 0700))
	args := []string{"agent", "--supervise", "--config", write("node.json", updateJSON(t, node)), "--delegate-updates", "--lima", lima, "--helper", write("guest", []byte("fixture")), "--source-environments", env, "--environments", env, "--limits-file", write("limits", updateJSON(t, ex.Limits)), "--relay-json", write("region", updateJSON(t, relay.Region)), "--poll", "1s"}
	done := make(chan error, 1)
	start := func(runCtx context.Context) { go func() { done <- run(runCtx, args, nil, io.Discard, io.Discard) }() }
	start(first)
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			t.Error("supervisor did not stop")
		}
	}()
	want := upgrader.Committed
	if mode != "" && mode != "double" && mode != "retry" {
		want = upgrader.RolledBack
	} else if mode == "double" {
		want = upgrader.ManualRecovery
	}
	restarted := false
	var prev upgrader.Phase
	for {
		st := f.load()
		j := st.Journal
		if prev != j.Phase {
			t.Log("phase", j.Phase)
			prev = j.Phase
		}
		if j.Phase == upgrader.Idle && initial.Load() > 0 {
			checkUpdate(t, run(ctx, []string{"update", "--agent"}, nil, io.Discard, io.Discard))
		}
		if j.Phase == want && (mode == "double" || online.Load() != nil) {
			expectedReleases := int32(1)
			if mode == "release" || mode == "timeout" {
				expectedReleases = 2
			}
			if (mode == "before" || mode == "expired") && !restarted {
				t.Fatal("missing restart")
			}
			if mode == "retry" && (probes.Load() != 2 || checks.Load() != 2 || opens.Load() != 2) {
				t.Fatal("missing bounded retry")
			}
			if verified.Load() < 2 {
				t.Fatal("missing guarded moves", verified.Load())
			}
			if released.Load() != expectedReleases || probes.Load() < 1 || cycles.Load() < 2 || j.Agent == nil || j.Deadline-j.Start.Uptime != upgrader.Window {
				t.Fatal("missing lifecycle evidence")
			}
			if mode != "double" {
				r := online.Load()
				if r.InstanceID != j.Agent.LastInstance || r.LeaseEpoch != j.Agent.LastEpoch || r.AccessLeaseEpoch != r.LeaseEpoch || r.LeaseEpoch <= j.Agent.Old.LeaseEpoch || r.InstanceID == j.Agent.Old.InstanceID {
					t.Fatal("no verified live new holder")
				}
			}
			if want == upgrader.Committed && (st.RollbackFloor != 2 || j.Agent.LastEpoch <= j.Agent.Old.LeaseEpoch || j.RollbackUsed) {
				t.Fatal("premature or stale commit")
			}
			if want != upgrader.Committed && (!j.RollbackUsed || st.RollbackFloor != 1 || len(st.Frozen) != 1 || st.Frozen[0] != updateDigest(next) || st.Current.Digest != updateDigest(old)) {
				t.Fatal("lost previous or quarantine")
			}
			if mode == "probe" && j.Agent.LastEpoch < j.Agent.Old.LeaseEpoch+2 {
				t.Fatal("rollback reused epoch")
			}
			t.Log("verified", verified.Load(), "releases", released.Load(), "reports", cycles.Load(), "probes", probes.Load(), "opened", ready.Load(), "epochs", j.Agent.Old.LeaseEpoch, j.Agent.LastEpoch)
			return
		}
		select {
		case <-interrupted:
			interrupt()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("old supervisor blocked")
			}
			pending := f.load().Journal
			if pending.Phase != upgrader.Draining || pending.Agent == nil || pending.RollbackUsed {
				t.Fatal("missing durable pre-swap intent")
			}
			if mode == "expired" {
				// Exercise actual downtime beyond handoverTTL. The control unit
				// tests also cover this boundary without a wall-clock delay.
				select {
				case <-time.After(3*time.Minute + time.Second):
				case <-ctx.Done():
					t.Fatal("test expired during downtime")
				}
			}
			restarted = true
			start(ctx)
		case err := <-done:
			done <- err
			if mode == "expired" && restarted {
				var report *protocol.RollbackReport
				pending := f.load().Journal
				if !errors.As(err, &report) || !strings.Contains(report.Error(), "node_report_stale") || pending.Phase != upgrader.Draining || pending.RollbackUsed {
					t.Fatal("stale report authorized recovery", err, pending.Phase)
				}
				return
			}
			if f.load().Journal.Phase != want || mode != "double" {
				t.Fatal("supervisor exited", err)
			}
		case <-ctx.Done():
			t.Fatal("handover timeout", prev, "initial", initial.Load(), "verified", verified.Load(), "released", released.Load(), "probes", probes.Load())
		case <-time.After(250 * time.Millisecond):
		}
	}
}
