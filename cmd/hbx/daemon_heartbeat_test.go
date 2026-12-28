//go:build !windows

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

// Run the real transport and heartbeat loop against a local relay and
// deterministic control stub. Registration six is a rejected response.
type heartbeatControl struct {
	public   string
	posts    int
	instance string
}

func (c *heartbeatControl) Do(ctx context.Context, method, path string, in, out any, _ string) error {
	if path != "/v1/egress/nodes" {
		return errors.New("invalid control request")
	}
	if method == "GET" {
		out.(*egress.Directory).GrantPublicKey = c.public
		return nil
	}
	req := in.(egress.Registration)
	if method != "POST" || req.InstanceID == "" || c.instance != "" && req.InstanceID != c.instance {
		return errors.New("invalid control request")
	}
	c.instance = req.InstanceID
	c.posts++
	result := out.(*egress.NodeStatus)
	result.NodeID, result.Role = req.NodeID, req.Role
	result.Status = protocol.EgressTunnelStatus{State: "connected", Mode: protocol.EgressModeCreator, ProxyKind: req.ProxyKind}
	if c.posts == 6 && os.Getenv(childNonce) == "" {
		result.Status.Reason = "denied"
	}
	return ctx.Err()
}
func TestOnlyAcceptedHeartbeatReported(t *testing.T) {
	nonce := os.Getenv(childNonce)
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	relay, e := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer relay.Close()
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &heartbeatControl{public: base64.StdEncoding.EncodeToString(pub)}
	dir := t.TempDir()
	accepted := 0
	d := egress.Daemon{Control: c, NodeID: "creator", Region: relay.Region, KeyPath: filepath.Join(dir, "key")}
	if nonce != "" {
		if e := connectSupervisor(ctx, cancel, &d, nonce, os.Stdin, os.Stdout); e != nil {
			t.Fatal(e)
		}
		if e := d.Run(ctx); e != nil {
			t.Fatal(e)
		}
		return
	}
	d.Accepted = func(id string) {
		accepted++
		if id != c.instance || accepted != c.posts {
			t.Error("receipt not bound to current POST")
		}
	}
	d.StartDrain()
	if err := d.Run(ctx); err == nil || accepted != 5 || c.posts != 6 {
		t.Fatalf("accepted=%d posts=%d err=%v", accepted, c.posts, err)
	}
}

// Replace only the control endpoint with the local stub above. Each child
// runs the normal daemon, relay, admission gate and private IPC path.
func TestForcedSupervisorReconnect(t *testing.T) {
	digest, e := runningDigest()
	if e != nil {
		t.Fatal(e)
	}
	var previous daemonBeat
	for i := 0; i < 2; i++ {
		child, e := launchDaemon(os.Args[0], []string{"-test.run=^TestOnlyAcceptedHeartbeatReported$"}, digest, nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = child.stop() })
		if e = child.send("open"); e != nil {
			t.Fatal(e)
		}
		timeout := time.After(15 * time.Second)
		var last daemonBeat
		for !last.Drained {
			select {
			case <-timeout:
				t.Fatal("no drain confirmation")
			case b, ok := <-child.beats:
				if !ok || b.Sequence != last.Sequence+1 || b.Identity.Start == previous.Identity.Start || b.Identity.Instance == previous.Identity.Instance {
					t.Fatal("missing or stale receipt")
				}
				if b.Sequence == 5 {
					if e = child.send("force"); e != nil {
						t.Fatal(e)
					}
				}
				last = b
			}
		}
		if last.Sequence < 6 {
			t.Fatal("premature drain")
		}
		previous = last
		if e = child.stop(); e != nil {
			t.Fatal(e)
		}
	}
}
