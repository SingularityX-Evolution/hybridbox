package egress

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

func TestTransientAllowlist(t *testing.T) {
	for _, err := range []error{
		context.Canceled, x509.UnknownAuthorityError{}, errors.New("unknown"),
		&client.Error{Status: 401, Code: "unavailable"}, &client.Error{Status: 403, Code: "unavailable"}, &client.Error{Status: 409, Code: "timeout"},
		&client.Error{Status: 503, Code: "grant_revoked"}, &client.Error{Status: 503, Code: "lease_conflict"}, &client.Error{Status: 502, Code: "invalid_response"},
		errors.Join(context.DeadlineExceeded, &client.Error{Status: 503, Code: "egress_denied"}),
	} {
		if _, ok := failureClass(fmt.Errorf("wrapped: %w", err)); ok {
			t.Fatal("hard failure treated as transient")
		}
	}
	for _, err := range []error{context.DeadlineExceeded, syscall.ECONNRESET, syscall.ENETUNREACH, &client.Error{Status: 408, Code: "request_timeout"}, &client.Error{Status: 429, Code: "rate_limited"}, &client.Error{Status: 503, Code: "database_unavailable"}} {
		if _, ok := failureClass(err); !ok {
			t.Fatal("transient rejected")
		}
	}
}
func TestOldGenerationCannotAttachOrDrain(t *testing.T) {
	now := time.Now()
	d, c := newDrainDaemon(&now)
	first := d.newGeneration(t.Context())
	if _, e := d.admit(first.ctx, c.grant); e == nil || d.IdleFor(0) {
		t.Fatal("served during boot")
	}
	if !first.accept(time.Now(), 1, true) {
		t.Fatal("not ready")
	}
	c.entered, c.done = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := d.admit(first.ctx, c.grant); done <- e }()
	<-c.entered
	first.stop()
	if <-done == nil || d.DrainIfIdle(0) || !d.DrainStats().LastIdleAt.IsZero() {
		t.Fatal("offline counted as idle")
	}
	now = now.Add(time.Hour)
	next := d.newGeneration(t.Context())
	defer next.stop()
	if !next.accept(time.Now(), 2, true) {
		t.Fatal("recovery failed")
	}
	first.stop()
	if d.IdleFor(time.Second) || !next.current() {
		t.Fatal("stale callback or old idle clock")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, e := d.drain.attach(first.ctx, a); e == nil {
		t.Fatal("stale stream attached")
	}
	if _, e := d.admit(next.ctx, c.grant); e == nil {
		t.Fatal("old epoch accepted")
	}
	now = now.Add(30 * time.Second)
	if !d.DrainIfIdle(30 * time.Second) {
		t.Fatal("idle drain failed after recovery")
	}
}

type recoveryControl struct {
	d           *Daemon
	mode        string
	posts, gets int
	first       Registration
	start       time.Time
	cancel      context.CancelFunc
	t           *testing.T
}

func (c *recoveryControl) Do(ctx context.Context, method, path string, in, out any, _ string) error {
	status := NodeStatus{NodeID: "creator", Role: protocol.NodeRoleEgressOnly, Status: protocol.EgressTunnelStatus{State: "connected", Mode: protocol.EgressModeCreator, ProxyKind: "direct"}}
	if path == "/v1/nodes/self/lease" {
		*out.(*protocol.NodeLease) = protocol.NodeLease{InstanceID: in.(protocol.NodeLeaseRequest).InstanceID, Epoch: 1, ExpiresAt: time.Now().Add(time.Minute)}
		return nil
	}
	if c.d.Managed {
		status.Status.Mode, status.Status.ProxyKind = protocol.EgressModeRelay, "managed"
	}
	if method == "GET" {
		c.gets++
		if c.mode == "reauth" && c.gets == 2 {
			return &client.Error{Status: 401, Code: "unauthorized"}
		}
		if c.d.IdleFor(0) || c.d.DrainStats().PendingHandshakes != 0 || c.d.DrainStats().ActiveStreams != 0 {
			c.t.Error("unsafe idle recovery")
		}
		dir := out.(*Directory)
		dir.GrantPublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		if c.gets > 1 {
			if c.gets > 2 {
				status.Status.State = "disconnected"
			}
			switch c.mode {
			case "revoked":
				status.Status.State = "revoked"
			case "role":
				status.Role = protocol.NodeRoleCompute
			case "key":
				dir.GrantPublicKey = "different"
			case "missing":
				return nil
			case "cancel":
				c.cancel()
				return ctx.Err()
			}
			dir.Nodes = []NodeStatus{status}
		}
		return nil
	}
	req := in.(Registration)
	c.posts++
	status.epoch = 1
	*out.(*NodeStatus) = status
	switch c.posts {
	case 1:
		c.first = req
		deadline, _ := ctx.Deadline()
		c.start = deadline.Add(-checkTimeout)
		switch c.mode {
		case "slow_loss", "slow_late":
			time.Sleep(310 * time.Millisecond)
		}
		if c.mode == "boot" {
			return syscall.ECONNRESET
		}
		return nil
	case 2:
		if req.InstanceID != c.first.InstanceID {
			c.t.Error("changed live identity")
		}
		switch c.mode {
		case "slow_loss", "slow_late":
			c.checkStreamExpiry(ctx)
			if c.mode == "slow_loss" {
				return fmt.Errorf("heartbeat: %w", context.Canceled)
			}
			time.Sleep(15 * time.Millisecond)
			return nil
		case "reauth":
			return &client.Error{Status: 401, Code: "unauthorized"}
		case "parent":
			c.cancel()
			return ctx.Err()
		case "canceled":
			return context.Canceled
		case "draining":
			c.d.StartDrain()
			fallthrough
		case "managed":
			<-ctx.Done()
			return ctx.Err()
		case "expired_deny", "expired_cert":
			<-ctx.Done()
			if c.mode == "expired_cert" {
				return errors.Join(context.Canceled, x509.UnknownAuthorityError{})
			}
			return errors.Join(context.Canceled, &client.Error{Status: 403, Code: "denied"})
		case "late":
			<-ctx.Done()
			time.Sleep(15 * time.Millisecond)
			if c.d.IdleFor(0) {
				c.t.Error("watchdog waited for late success")
			}
			return nil
		case "deny":
			return &client.Error{Status: 503, Code: "egress_denied"}
		case "bad":
			out.(*NodeStatus).Status.Reason = "bad"
			return nil
		case "cert":
			return x509.UnknownAuthorityError{}
		}
		return syscall.ECONNRESET
	case 3:
		if c.gets < 3 || req.InstanceID == c.first.InstanceID || req.PeerKey != c.first.PeerKey {
			c.t.Error("unsafe registration replay")
		}
		if c.mode == "uncertain" {
			return syscall.ECONNRESET
		}
		if c.mode != "epoch" {
			out.(*NodeStatus).epoch = 2
		}
		return nil
	}
	c.t.Error("unexpected registration")
	c.cancel()
	return ctx.Err()
}

// Keep both ends pulsing while the control request is stalled. The old
// generation must close the stream before the request even returns.
func (c *recoveryControl) checkStreamExpiry(ctx context.Context) {
	t := c.t
	t.Helper()
	until := c.start.Add(NodeTimeout)
	if deadline, _ := ctx.Deadline(); !deadline.Equal(until) {
		t.Error("heartbeat deadline did not respect the previous lease")
	}
	gen := ctx.Value(generationKey{}).(*serviceGeneration)
	wire, peer := net.Pipe()
	local, guest := net.Pipe()
	defer guest.Close()
	defer peer.Close()
	release, err := c.d.drain.attach(gen.ctx, wire)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	go bridgeStream(gen.ctx, wire, local)
	go io.Copy(peer, peer) // echo every pulse
	guest.SetReadDeadline(c.start.Add(900 * time.Millisecond))
	if _, err := guest.Read(make([]byte, 1)); err != io.EOF || time.Now().Before(until) ||
		gen.current() || !errors.Is(context.Cause(gen.ctx), context.DeadlineExceeded) {
		t.Fatalf("stream not fenced at lease expiry: %v", err)
	}
	t.Logf("stream closed %v after first request", time.Since(c.start))
	<-ctx.Done()
}

func TestRecoveryBoundaries(t *testing.T) {
	t.Setenv("IN_TS_TEST", "true")
	t.Cleanup(netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	}))
	relay, err := transport.NewLocalRelay(t.Context(), "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	for _, tc := range []struct {
		mode               string
		posts, gets, ready int
		normal             bool
	}{
		{"boot", 1, 1, 0, false}, {"deny", 2, 1, 1, false}, {"cert", 2, 1, 1, false}, {"bad", 2, 1, 1, false},
		{"cancel", 2, 2, 1, true}, {"role", 2, 2, 1, false}, {"revoked", 2, 2, 1, false}, {"key", 2, 2, 1, false}, {"missing", 2, 2, 1, false},
		{"uncertain", 3, 3, 1, false}, {"epoch", 3, 3, 1, false}, {"late", 3, 3, 2, true}, {"reset", 3, 3, 2, true}, {"reauth", 3, 3, 2, true},
		{"slow_loss", 3, 3, 2, true}, {"slow_late", 3, 3, 2, true},
		{"expired_deny", 2, 1, 1, false}, {"expired_cert", 2, 1, 1, false},
		{"parent", 2, 1, 1, true}, {"canceled", 2, 1, 1, false}, {"managed", 2, 1, 1, false}, {"draining", 2, 1, 1, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ready, accepted := 0, 0
			d := Daemon{NodeID: "creator", Region: relay.Region, KeyPath: filepath.Join(t.TempDir(), "key")}
			if tc.mode == "managed" {
				d.Managed, d.Endpoints = true, []string{"local"}
			}
			c := &recoveryControl{d: &d, mode: tc.mode, cancel: cancel, t: t}
			d.Control = c
			refreshed := false
			d.RefreshLogin = func(context.Context) {
				if tc.mode != "reauth" || d.IdleFor(0) || d.DrainStats().ActiveStreams != 0 {
					t.Error("unexpected live refresh")
				}
				refreshed = true
			}
			t.Cleanup(func() {
				if refreshed != (tc.mode == "reauth") {
					t.Error("wrong authentication recovery")
				}
			})
			d.Accepted = func(string) { accepted++ }
			d.Ready = func(NodeStatus) {
				ready++
				if ready == 2 {
					cancel()
				}
			}
			err := d.Run(ctx)
			if (err == nil) != tc.normal || c.posts != tc.posts || c.gets != tc.gets || ready != tc.ready || accepted != ready || d.IdleFor(0) {
				t.Fatalf("posts=%d gets=%d ready=%d accepted=%d err=%v", c.posts, c.gets, ready, accepted, err)
			}
		})
	}
}

// The old stream never sends a FIN. No transport may start until the
// directory reports that its lease expired.
type occupiedDirectory struct {
	*client.Client
	reads int
}

func (c *occupiedDirectory) Do(_ context.Context, _, _ string, _, out any, _ string) error {
	c.reads++
	*out.(*Directory) = Directory{CreatorSession: true, GrantPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Nodes: []NodeStatus{{NodeID: "creator", Role: protocol.NodeRoleEgressOnly, Status: protocol.EgressTunnelStatus{
			State: "connected", Mode: protocol.EgressModeCreator,
		}}}}
	return nil
}

func TestCreatorHandoffDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, supervised := range []bool{false, true} {
			c := &occupiedDirectory{}
			d := Daemon{Control: c, NodeID: "creator", Supervised: supervised, Region: &tailcfg.DERPRegion{}, KeyPath: "unused"}
			if supervised {
				d.StartDrain()
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			err := d.Run(ctx)
			cancel()
			if err != errUnavailable {
				t.Fatalf("occupied directory: %v", err)
			}
			if supervised {
				if time.Since(start) != protocol.CreatorSessionTimeout+2*time.Second || c.reads < 2 {
					t.Fatalf("handoff waited %v over %d reads", time.Since(start), c.reads)
				}
			} else if c.reads != 1 || time.Since(start) != 0 {
				t.Fatal("unmanaged daemon competed with another instance")
			}
		}
	})
}

type loginDirectory struct{ calls int }

func (c *loginDirectory) Do(_ context.Context, method, path string, _, _ any, _ string) error {
	if method != "GET" || path != "/v1/egress/nodes" {
		return errors.New("unexpected registration")
	}
	c.calls++
	if c.calls <= 3 {
		return &client.Error{Status: 401}
	}
	return &client.Error{Status: 403}
}

func TestCreatorColdLoginBackoffAndDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		control := new(loginDirectory)
		refreshes := 0
		d := Daemon{Control: control, NodeID: "creator", Region: &tailcfg.DERPRegion{}, KeyPath: "unused", RefreshLogin: func(context.Context) { refreshes++ }}
		start := time.Now()
		err := d.Run(t.Context())
		if err != errUnavailable || control.calls != 4 || refreshes != 3 || time.Since(start) < 1400*time.Millisecond || d.IdleFor(0) {
			t.Fatal("login retries bypassed backoff or continued after denial")
		}
	})
}
