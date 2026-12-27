package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestParsePortForwardSpecs(t *testing.T) {
	specs, err := parsePortForwardSpecs("127.0.0.1", []string{"3000", "8080:5173", "0:5432"})
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 3 ||
		specs[0] != (portForwardSpec{LocalPort: 3000, RemotePort: 3000}) ||
		specs[1] != (portForwardSpec{LocalPort: 8080, RemotePort: 5173}) ||
		specs[2] != (portForwardSpec{LocalPort: 0, RemotePort: 5432}) {
		t.Fatalf("unexpected parsed specs: %+v", specs)
	}

	// IPv6 loopback bind is allowed.
	if _, err := parsePortForwardSpecs("::1", []string{"3000"}); err != nil {
		t.Fatalf("ipv6 loopback bind rejected: %v", err)
	}

	// Non-loopback bind addresses must be rejected before contacting control plane.
	for _, badBind := range []string{"0.0.0.0", "::", "192.168.1.10", "localhost", ""} {
		if _, err := parsePortForwardSpecs(badBind, []string{"3000"}); err == nil {
			t.Errorf("non-loopback bind %q accepted", badBind)
		}
	}

	// Reserved guest ports, invalid ranges, and duplicates must be rejected.
	for _, bad := range [][]string{
		{},
		{"22"},
		{"8022:22"},
		{"53"},
		{"3128"},
		{"9999:3128"},
		{"0"},
		{"65536"},
		{"8080:0"},
		{"1:2:3"},
		{"abc"},
		{"3000", "3000"},
		{"8080:3000", "8080:5173"},
		{"8080:3000", "9090:3000"},
	} {
		if _, err := parsePortForwardSpecs("127.0.0.1", bad); err == nil {
			t.Errorf("invalid specs %v accepted", bad)
		}
	}
}

func TestPortForwardHelpAndEarlyValidation(t *testing.T) {
	var out, errout bytes.Buffer
	err := run(context.Background(), []string{"port-forward", "--help"}, strings.NewReader(""), &out, &errout)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(out.String(), "hbx port-forward") || !strings.Contains(out.String(), "--bind") {
		t.Fatalf("unexpected help: err=%v out=%q", err, out.String())
	}

	// Unsafe non-loopback bind must fail before opening config/control plane.
	out.Reset()
	errout.Reset()
	if err := run(context.Background(), []string{"port-forward", "my-sbx", "--bind", "0.0.0.0", "3000"}, strings.NewReader(""), &out, &errout); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback bind did not fail early: %v", err)
	}

	// Reserved port must fail before opening config/control plane.
	if err := run(context.Background(), []string{"port-forward", "my-sbx", "3128"}, strings.NewReader(""), &out, &errout); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved port did not fail early: %v", err)
	}
}

func TestPortForwardInitialGrantAndRenewalClassification(t *testing.T) {
	now := time.Now()
	grant := protocol.Grant{
		ID:               "grant-pf",
		Actor:            "alice",
		Project:          "project",
		SourcePeerKey:    "peer",
		TargetNodeID:     "node-test",
		TargetSandboxID:  "sbx-test",
		TargetGeneration: 1,
		Action:           "port-forward",
		TargetPort:       3000,
		PolicyRevision:   1,
		IssuedAt:         now.Add(-time.Second),
		ExpiresAt:        now.Add(time.Minute),
	}
	for _, change := range []func(*protocol.Grant){
		nil,
		func(g *protocol.Grant) { g.Action = "exec" },
		func(g *protocol.Grant) { g.TargetPort = 8080 },
		func(g *protocol.Grant) { g.TargetPort = 3128 },
		func(g *protocol.Grant) { g.ServiceID = "svc-a" },
		func(g *protocol.Grant) { g.TargetSandboxID = "sbx-other" },
		func(g *protocol.Grant) { g.SourcePeerKey = "other-peer" },
		func(g *protocol.Grant) { g.IssuedAt = now.Add(5*time.Second + time.Millisecond) },
		func(g *protocol.Grant) { g.ExpiresAt = now },
		func(g *protocol.Grant) { g.ExpiresAt = now.Add(6 * time.Minute) },
	} {
		g := grant
		if change != nil {
			change(&g)
		}
		raw, _ := json.Marshal(g)
		signed := protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(raw), Signature: strings.Repeat("s", 86)}
		_, err := initialPortForwardGrant(signed, "sbx-test", "peer", "project", 3000, now)
		if (err != nil) != (change != nil) {
			t.Fatalf("unexpected grant validation result: %+v err=%v", g, err)
		}
	}

	for _, status := range []int{200, 401, 403, 404, 409, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/connections/grant-pf/renew" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(protocol.SignedGrant{Payload: "renewed", Signature: "sig"})
			}))
			defer srv.Close()
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := client.New(client.Config{URL: srv.URL, CAFile: ca, Token: "token"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = renewPortForwardGrant(context.Background(), c, protocol.Grant{ID: "grant-pf", SourcePeerKey: "peer"})
			permanent := status == 401 || status == 403 || status == 404 || status == 409
			if errors.Is(err, transport.ErrPortForwardAuthorizationDenied) != permanent || (status == 200) != (err == nil) {
				t.Fatalf("status=%d err=%v permanent=%v", status, err, permanent)
			}
		})
	}
}

func TestPortForwardIsolatesSinglePortFailureFromHealthySiblings(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	siblingAliveAfterFail := make(chan struct{})
	failDone := make(chan struct{})
	var errout bytes.Buffer

	runners := []portForwardRunner{
		{
			remotePort: 3000,
			closeFn:    func() {},
			maintainFn: func(pctx context.Context) error {
				defer close(failDone)
				return transport.ErrPortForwardAuthorizationDenied
			},
			forwardFn: func(pctx context.Context) error {
				<-pctx.Done()
				return nil
			},
		},
		{
			remotePort: 5173,
			closeFn:    func() {},
			maintainFn: func(pctx context.Context) error {
				<-failDone
				time.Sleep(50 * time.Millisecond)
				if pctx.Err() != nil {
					return errors.New("healthy sibling cancelled by failing port")
				}
				close(siblingAliveAfterFail)
				<-pctx.Done()
				return nil
			},
			forwardFn: func(pctx context.Context) error {
				<-pctx.Done()
				return nil
			},
		},
	}

	done := make(chan error, 1)
	go func() {
		done <- runPortForwards(ctx, &errout, runners)
	}()

	select {
	case <-siblingAliveAfterFail:
	case <-time.After(time.Second):
		t.Fatal("healthy sibling port 5173 did not remain alive after port 3000 failed")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("unexpected error on parent signal shutdown: %v", err)
	}
	if !strings.Contains(errout.String(), "port-forward :3000 stopped") {
		t.Fatalf("missing isolated failure log: %q", errout.String())
	}
}

func TestPortForwardUnexpectedListenerCloseWithSilentStreamIsolatesPort(t *testing.T) {
	lnFail, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnFail.Close()
	lnHealthy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnHealthy.Close()

	silentDialed := make(chan struct{})
	failStopped := make(chan struct{})
	var errout bytes.Buffer

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runners := []portForwardRunner{
		{
			remotePort: 3000,
			closeFn:    func() { _ = lnFail.Close() },
			maintainFn: func(pctx context.Context) error {
				<-pctx.Done()
				close(failStopped)
				return nil
			},
			forwardFn: func(pctx context.Context) error {
				return transport.Forward(pctx, lnFail, func(dctx context.Context) (net.Conn, error) {
					a, b := net.Pipe()
					close(silentDialed)
					go func() {
						defer b.Close()
						<-dctx.Done()
					}()
					return a, nil
				})
			},
		},
		{
			remotePort: 5173,
			closeFn:    func() { _ = lnHealthy.Close() },
			maintainFn: func(pctx context.Context) error {
				<-pctx.Done()
				return nil
			},
			forwardFn: func(pctx context.Context) error {
				return transport.Forward(pctx, lnHealthy, func(dctx context.Context) (net.Conn, error) {
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						_, _ = io.Copy(b, b)
					}()
					return a, nil
				})
			},
		},
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- runPortForwards(ctx, &errout, runners)
	}()

	// Establish a completely silent TCP stream on port 3000.
	silentCli, err := net.Dial("tcp", lnFail.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer silentCli.Close()
	<-silentDialed

	// Unexpectedly close lnFail while parent ctx is still active.
	_ = lnFail.Close()
	select {
	case <-failStopped:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("port 3000 did not stop promptly on unexpected listener close with silent stream")
	}

	// Healthy sibling port 5173 must continue forwarding traffic undisturbed.
	okCli, err := net.Dial("tcp", lnHealthy.Addr().String())
	if err != nil {
		t.Fatalf("healthy sibling port 5173 unreachable after port 3000 listener closed: %v", err)
	}
	defer okCli.Close()
	_ = okCli.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := okCli.Write([]byte("ping-5173")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 9)
	if _, err := io.ReadFull(okCli, got); err != nil || string(got) != "ping-5173" {
		t.Fatalf("healthy sibling echo failed: %q %v", got, err)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("unexpected shutdown error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runPortForwards did not exit on cancel")
	}
	if !strings.Contains(errout.String(), "port-forward :3000 stopped") {
		t.Fatalf("unexpected listener close on :3000 was silently swallowed: %q", errout.String())
	}

	// Single-port unexpected listener close with uncancelled parent must return non-nil error.
	lnSingle, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	singleErr := make(chan error, 1)
	go func() {
		singleErr <- runPortForwards(context.Background(), &errout, []portForwardRunner{{
			remotePort: 4000,
			closeFn:    func() { _ = lnSingle.Close() },
			maintainFn: func(pctx context.Context) error { <-pctx.Done(); return nil },
			forwardFn: func(pctx context.Context) error {
				return transport.Forward(pctx, lnSingle, func(context.Context) (net.Conn, error) {
					return nil, errors.New("unused")
				})
			},
		}})
	}()
	time.Sleep(20 * time.Millisecond)
	_ = lnSingle.Close()
	select {
	case err := <-singleErr:
		if err == nil {
			t.Fatal("unexpected listener close returned nil error when parent context was active")
		}
	case <-time.After(time.Second):
		t.Fatal("single-port unexpected listener close hung")
	}
}
