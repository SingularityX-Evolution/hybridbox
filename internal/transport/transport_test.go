package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

func testState() protocol.Sandbox {
	return protocol.Sandbox{ID: "sbx-target", NodeID: "node-target", Project: "research", Generation: 2, Desired: "running", Observed: "running", Readiness: "ready"}
}

func TestAdmissionRejectsContradictoryObservedState(t *testing.T) {
	g := testGrant()
	for _, state := range []string{"stopped", "unknown", "deleted", ""} {
		sb := testState()
		sb.Observed = state
		if _, _, err := policyServer(sb).validate(context.Background(), g, g.SourcePeerKey); err == nil {
			t.Errorf("ready label bypassed observed state %q", state)
		}
	}
}

func TestAdmissionRejectsRevokedAccessDespiteCachedReadiness(t *testing.T) {
	g := testGrant()
	sb := testState()
	sb.AccessRevoked = true
	if _, _, err := policyServer(sb).validate(context.Background(), g, g.SourcePeerKey); err == nil {
		t.Fatal("cached ready state bypassed revoked access")
	}
}
func testGrant() protocol.Grant {
	return protocol.Grant{ID: "grant-a", Actor: "user-a", Project: "research", SourcePeerKey: key.NewNode().Public().String(), TargetNodeID: "node-target", TargetSandboxID: "sbx-target", TargetGeneration: 2, Action: "connect", ServiceID: "service-a", ExpiresAt: time.Now().Add(time.Minute)}
}
func policyServer(sb protocol.Sandbox) *Server {
	return &Server{cfg: Config{NodeID: "node-target", Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
		return sb, protocol.Service{ID: "service-a", SandboxID: sb.ID, Project: sb.Project, Port: 8000}, nil
	}, Authorize: func(context.Context, protocol.Grant) error { return nil }}, active: map[net.Conn]protocol.Grant{}, revoked: map[string]bool{}}
}
func TestEgressTransportScope(t *testing.T) {
	if !validOperationPayload("egress", protocol.ConnectHeader{}) || validOperationPayload("egress", protocol.ConnectHeader{Exec: &protocol.ExecRequest{}}) || validOperationPayload("egress", protocol.ConnectHeader{Terminal: &protocol.TerminalRequest{}}) {
		t.Fatal("incorrect egress payload boundary")
	}
	g := testGrant()
	g.Action, g.ServiceID, g.SourceNodeID = "egress", "", "compute"
	sb := testState()
	sb.NodeID, sb.Observed, sb.Readiness = "compute", "starting", "notready"
	sb.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: g.TargetNodeID}
	check := func(b protocol.Sandbox, grant protocol.Grant, enabled, want bool) {
		t.Helper()
		s := policyServer(b)
		if enabled {
			s.cfg.Egress = func(context.Context, protocol.Sandbox, protocol.Grant, net.Conn) error { return nil }
		}
		_, _, err := s.validate(context.Background(), grant, g.SourcePeerKey)
		if (err == nil) != want {
			t.Fatalf("admission want %t, got %v", want, err)
		}
	}
	check(sb, g, false, false)
	check(sb, g, true, true)
	sb.Readiness = "degraded"
	check(sb, g, true, true)
	bad := g
	bad.SourceNodeID = "other"
	check(sb, bad, true, false)
	bad = g
	bad.TargetGeneration++
	check(sb, bad, true, false)
	sb.NetworkPolicy = nil
	check(sb, g, true, false)
	sb.NodeID = g.TargetNodeID
	check(sb, g, true, true)
	sb.AccessRevoked = true
	check(sb, g, true, false)
	sb.AccessRevoked = false
	sb.Desired = "stopped"
	check(sb, g, true, false)
}

func TestAdmissionBindsPeerTargetGenerationAndService(t *testing.T) {
	g := testGrant()
	s := policyServer(testState())
	if _, _, err := s.validate(context.Background(), g, g.SourcePeerKey); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*protocol.Grant)
	}{{"wrong peer", func(g *protocol.Grant) { g.SourcePeerKey = "other" }}, {"wrong node", func(g *protocol.Grant) { g.TargetNodeID = "node-other" }}, {"wrong sandbox", func(g *protocol.Grant) { g.TargetSandboxID = "sbx-other" }}, {"wrong generation", func(g *protocol.Grant) { g.TargetGeneration++ }}, {"wrong project", func(g *protocol.Grant) { g.Project = "other" }}, {"wrong service", func(g *protocol.Grant) { g.ServiceID = "service-other" }}, {"expired", func(g *protocol.Grant) { g.ExpiresAt = time.Now().Add(-time.Second) }}} {
		t.Run(tc.name, func(t *testing.T) {
			bad := g
			tc.change(&bad)
			if _, _, err := s.validate(context.Background(), bad, g.SourcePeerKey); err == nil {
				t.Fatal("invalid capability accepted")
			}
		})
	}
	s.cfg.Authorize = func(context.Context, protocol.Grant) error { return errors.New("source generation revoked") }
	if _, _, err := s.validate(context.Background(), g, g.SourcePeerKey); err == nil {
		t.Fatal("policy denial ignored")
	}
}
func TestRevokeClosesExistingFlowOnly(t *testing.T) {
	s := policyServer(testState())
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	g := testGrant()
	other := g
	other.ID = "grant-other"
	s.active[a] = g
	s.active[c] = other
	s.Revoke(g.ID)
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked stream stayed open")
	}
	_ = d.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, err := d.Read(make([]byte, 1))
	if nerr, ok := err.(net.Error); !ok || !nerr.Timeout() {
		t.Fatalf("unrelated flow closed: %v", err)
	}
	if _, _, err := s.validate(context.Background(), g, g.SourcePeerKey); err == nil {
		t.Fatal("revoked grant readmitted")
	}
}
func TestFramesPreserveFollowingRawBytesAndBoundMemory(t *testing.T) {
	var b bytes.Buffer
	if err := writeFrame(&b, response{OK: true}); err != nil {
		t.Fatal(err)
	}
	b.WriteString("service bytes")
	var got response
	if err := readFrame(&b, &got); err != nil || !got.OK || b.String() != "service bytes" {
		t.Fatal("framing consumed service bytes")
	}
	b.Reset()
	binary.Write(&b, binary.BigEndian, uint32(maxFrame+1))
	if err := readFrame(&b, &got); err == nil {
		t.Fatal("unbounded frame accepted")
	}
}
func TestAddressKeyBinding(t *testing.T) {
	k := tailcat.NewPrivateKey()
	addr := string(k.Public.Addr())
	peer := k.Private.Public().String()
	if err := ValidateAddress(addr, peer); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAddress(addr, key.NewNode().Public().String()); err == nil {
		t.Fatal("different node claimed address")
	}
	if ValidPeerKey("nodekey:bad") {
		t.Fatal("bad peer accepted")
	}
}
