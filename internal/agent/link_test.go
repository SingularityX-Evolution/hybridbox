//go:build !windows

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestLinkRotateVerifiedLease(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := transport.NewLocalRelay(t.Context(), "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	server, err := transport.NewServer(t.Context(), transport.Config{
		NodeID: "source", KeyPath: filepath.Join(t.TempDir(), "key"), GrantPublicKey: pub, Region: relay.Region, DisableSTUN: true,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	m := LinkManager{cfg: LinkConfig{Server: server, GrantPublicKey: pub, NodeID: "source"}}
	l := protocol.Link{ID: "link-a", Project: "project-a", Owner: "alice", SourceSandboxID: "sbx-a", TargetSandboxID: "sbx-b", ServiceID: "svc"}
	h := &linkHandle{ctx: t.Context(), spec: l}
	defer func() {
		if h.client != nil {
			h.client.Close()
		}
	}()
	issue := func(epoch int64, id string) protocol.Connection {
		t.Helper()
		now := time.Now()
		g := protocol.Grant{Action: "connect", ID: protocol.NewID("grant"), LinkID: id, Project: l.Project, Actor: l.Owner, SourcePeerKey: server.PeerKey(),
			SourceNodeID: "source", SourceSandboxID: l.SourceSandboxID, SourceGeneration: 1, ServiceID: l.ServiceID, TargetSandboxID: l.TargetSandboxID,
			TargetNodeID: "target", TargetGeneration: 2, TargetLeaseEpoch: epoch, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		signed, err := authz.Sign(priv, g)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.Connection{Address: server.Address(), Grant: signed}
	}
	for _, epoch := range []int64{0, 1, 2} {
		old := h.client
		if err := m.installConnection(h, issue(epoch, l.ID)); err != nil {
			t.Fatal(err)
		}
		if h.client == old || h.epoch != epoch {
			t.Fatalf("did not rotate for epoch %d", epoch)
		}
		current := h.client
		renewal := issue(epoch, l.ID)
		if err := m.installConnection(h, renewal); err != nil || h.client != current || h.connection.Grant.Payload != renewal.Grant.Payload {
			t.Fatalf("renewal: %v", err)
		}
	}
	current := h.client
	bad := issue(3, l.ID)
	bad.Grant.Signature = ""
	for _, conn := range []protocol.Connection{issue(1, l.ID), issue(3, "other-link"), bad} {
		if err := m.installConnection(h, conn); err == nil || h.client != current || h.epoch != 2 {
			t.Fatal("untrusted lease displaced current link")
		}
	}
}
