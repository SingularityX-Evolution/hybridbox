//go:build integration

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

// This is an actual encrypted tailcat connection over loopback DERP, without a
// sandbox or VM. It proves the narrow enrollment diagnostic, not cross-NAT access.
func TestRealTailcatNodeProbeIdentityScopeAndLease(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var lookupCalls atomic.Int32
	var epoch atomic.Int64
	epoch.Store(7)
	server, err := NewServer(ctx, Config{NodeID: "node-probe-target", KeyPath: filepath.Join(t.TempDir(), "peer.json"), Region: relay.Region, GrantPublicKey: public,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			lookupCalls.Add(1)
			return protocol.Sandbox{}, protocol.Service{}, errors.New("no sandbox exists")
		},
		Authorize: func(_ context.Context, g protocol.Grant) error {
			if g.Project != "probe-project" || g.TargetLeaseEpoch != epoch.Load() {
				return errors.New("policy denied")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Run(ctx) }()
	client := NewClient(server.Address())
	defer client.Close()
	grant := protocol.Grant{ID: "probe-grant", Actor: "admin", Project: "probe-project", Action: "node-probe", SourcePeerKey: client.PeerKey(), TargetNodeID: "node-probe-target", TargetLeaseEpoch: 7, ProbeNonce: protocol.NewID("nonce")}
	sign := func(g protocol.Grant) protocol.SignedGrant {
		t.Helper()
		g.IssuedAt = time.Now().UTC()
		g.ExpiresAt = g.IssuedAt.Add(15 * time.Second)
		signed, e := authz.Sign(private, g)
		if e != nil {
			t.Fatal(e)
		}
		return signed
	}
	signed := sign(grant)
	if reply, err := client.Probe(ctx, signed); err != nil || reply.Nonce != grant.ProbeNonce || reply.Version != protocol.Version {
		t.Fatalf("real probe failed: %+v %v", reply, err)
	}
	wrong := NewClient(server.Address())
	defer wrong.Close()
	if _, err := wrong.Probe(ctx, signed); err == nil {
		t.Fatal("grant accepted for a different real peer")
	}
	for name, change := range map[string]func(*protocol.Grant){
		"node":    func(g *protocol.Grant) { g.TargetNodeID = "other-node" },
		"project": func(g *protocol.Grant) { g.Project = "other-project" },
		"lease":   func(g *protocol.Grant) { g.TargetLeaseEpoch-- },
	} {
		t.Run(name, func(t *testing.T) {
			bad := grant
			bad.ID = "probe-" + name
			change(&bad)
			if _, err := client.Probe(ctx, sign(bad)); err == nil {
				t.Fatal("mismatched node probe authorized")
			}
		})
	}
	// A valid signed diagnostic cannot smuggle a host or guest exec payload.
	for name, header := range map[string]protocol.ConnectHeader{
		"exec":     {Grant: signed, Exec: &protocol.ExecRequest{Argv: []string{"true"}}},
		"terminal": {Grant: signed, Terminal: &protocol.TerminalRequest{Cols: 80, Rows: 24}},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := client.open(ctx, header)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var reply response
			if err := readFrame(conn, &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Error == "" {
				t.Fatal("probe accepted execution payload")
			}
		})
	}
	// Sign malformed scope directly so receiver validation, not just Sign(), is exercised.
	bad := grant
	bad.ServiceID = "unexpected-service"
	bad.IssuedAt = time.Now()
	bad.ExpiresAt = bad.IssuedAt.Add(10 * time.Second)
	raw, _ := json.Marshal(bad)
	malformed := protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(raw), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, raw))}
	if _, err := client.Probe(ctx, malformed); err == nil {
		t.Fatal("signed service scope accepted as probe")
	}
	expired := grant
	expired.IssuedAt = time.Now().Add(-20 * time.Second)
	expired.ExpiresAt = expired.IssuedAt.Add(10 * time.Second)
	old, err := authz.Sign(private, expired)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Probe(ctx, old); err == nil {
		t.Fatal("expired diagnostic accepted")
	}
	epoch.Store(8)
	if _, err := client.Probe(ctx, signed); err == nil {
		t.Fatal("old lease probe survived epoch change")
	}
	epoch.Store(7)
	server.Revoke(grant.ID)
	if _, err := client.Probe(ctx, signed); err == nil {
		t.Fatal("revoked diagnostic readmitted")
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("node probe touched sandbox lookup %d times", lookupCalls.Load())
	}
}
