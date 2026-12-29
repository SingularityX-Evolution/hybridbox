//go:build integration

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestDirectUpgradeAndStableHome(t *testing.T) {
	disableExternalChecks(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	node := relay.Region.Nodes[0]
	if _, err := ProbeSTUN(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(node.STUNPort))); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := func(id string) *Server {
		sb := testState()
		sb.NodeID = id
		cfg := policyServer(sb).cfg
		cfg.NodeID, cfg.KeyPath, cfg.GrantPublicKey, cfg.Region = id, filepath.Join(t.TempDir(), id), pub, relay.Region
		cfg.Dial = func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return echoPipe{a}, nil
		}
		s, err := NewServer(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = s.Run(ctx) }()
		return s
	}
	a, b := start("node-source"), start("node-target")
	defer a.Close()
	defer b.Close()
	c := a.Client(b.Address())
	defer c.Close()
	g := testGrant()
	g.IssuedAt = time.Now()
	g.SourcePeerKey = c.PeerKey()
	grant, err := authz.Sign(priv, g)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.Connect(ctx, grant)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	direct := 0
	for i := 0; i < 60 && direct < 5; i++ {
		checkEcho(t, stream)
		path, err := c.ObservePath(ctx)
		if err != nil {
			t.Fatal(err)
		}
		left, right := a.PathStatus(), b.PathStatus()
		t.Logf("sample=%d path=%s home=%d/%d/%d changes=%d switches=%d", i, path.Kind, path.HomeDERP, left.HomeDERP, right.HomeDERP, path.HomeDERPChanges, path.PathSwitches)
		for _, s := range []protocol.TransportPathStatus{path, left, right} {
			if !s.STUNEnabled || s.HomeDERP != 1 || s.HomeDERPChanges != 0 {
				t.Fatal("home relay drift or missing evidence")
			}
		}
		if path.Kind == protocol.TransportPathP2PDirect {
			direct++
			checkEcho(t, stream)
		} else {
			direct = 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	if direct != 5 {
		t.Fatal("no stable direct data path")
	}
	// A disco result alone is not proof of the data plane. Remove the
	// only relay and exchange fresh bytes on the existing TCP stream.
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	checkEcho(t, stream)
	t.Log("encrypted echo succeeded after DERP shutdown")
}
