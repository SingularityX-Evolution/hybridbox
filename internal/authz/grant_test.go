package authz

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"strings"
	"testing"
	"time"
)

func validGrant(now time.Time) protocol.Grant {
	return protocol.Grant{ID: "grant-test", Actor: "user-a", Project: "research", SourcePeerKey: "nodekey:" + strings.Repeat("1", 64), TargetNodeID: "node-target", TargetSandboxID: "sbx-target", TargetGeneration: 1, Action: "exec", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
}
func TestSignatureAuthenticatesExactPayload(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	g := validGrant(now)
	signed, err := Sign(priv, g)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(pub, signed, now)
	if err != nil || got.TargetSandboxID != g.TargetSandboxID {
		t.Fatalf("verify: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(signed.Payload)
	raw[5] ^= 1
	signed.Payload = base64.RawURLEncoding.EncodeToString(raw)
	if _, err = Verify(pub, signed, now); err == nil {
		t.Fatal("tampering accepted")
	}
}
func TestGrantTimeAndIdentityBounds(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.Grant)
	}{
		{"oversized TTL", func(g *protocol.Grant) { g.ExpiresAt = now.Add(6 * time.Minute) }}, {"no target", func(g *protocol.Grant) { g.TargetSandboxID = "" }}, {"zero generation", func(g *protocol.Grant) { g.TargetGeneration = 0 }}, {"connect missing service", func(g *protocol.Grant) { g.Action = "connect" }}, {"partial source", func(g *protocol.Grant) { g.SourceSandboxID = "sbx-source" }}, {"exec carrying service", func(g *protocol.Grant) { g.ServiceID = "service-a" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := validGrant(now)
			tc.mutate(&g)
			if _, err := Sign(priv, g); err == nil {
				t.Fatal("invalid grant signed")
			}
		})
	}
	g := validGrant(now)
	signed, _ := Sign(priv, g)
	for _, when := range []time.Time{now.Add(-time.Nanosecond), g.ExpiresAt, g.ExpiresAt.Add(time.Second)} {
		if _, err := Verify(pub, signed, when); err == nil {
			t.Fatal("invalid time accepted")
		}
	}
}
func TestLinkGrantRequiresCompleteSource(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := validGrant(time.Now().UTC())
	g.Action = "connect"
	g.ServiceID = "service-a"
	g.LinkID = "link-a"
	if _, err := Sign(priv, g); err == nil {
		t.Fatal("source-less link accepted")
	}
	g.SourceNodeID = "node-source"
	g.SourceSandboxID = "sbx-source"
	g.SourceGeneration = 2
	if _, err := Sign(priv, g); err != nil {
		t.Fatal(err)
	}
}

func TestEgressGrantScope(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	g := validGrant(now)
	g.Action = "egress"
	g.SourceNodeID = "compute-one"
	g.ExpiresAt = now.Add(MaxGrantTTL)
	signed, err := Sign(priv, g)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Verify(pub, signed, now); err != nil || got != g {
		t.Fatalf("verify: %v", err)
	}
	if _, err := Verify(pub, signed, g.ExpiresAt); err == nil {
		t.Fatal("expired tunnel grant accepted")
	}
	for _, change := range []func(*protocol.Grant){
		func(v *protocol.Grant) { v.TargetNodeID = "bad/id" },
		func(v *protocol.Grant) { v.SourceNodeID = "bad/id" },
		func(v *protocol.Grant) { v.SourceSandboxID = "sbx-source" },
		func(v *protocol.Grant) { v.SourceGeneration = 1 },
		func(v *protocol.Grant) { v.Actor = " " },
		func(v *protocol.Grant) { v.Actor = "a\nb" },
		func(v *protocol.Grant) { v.Project = "a/b" },
		func(v *protocol.Grant) { v.ExpiresAt = v.ExpiresAt.Add(time.Nanosecond) },
		func(v *protocol.Grant) { v.ServiceID = "svc" },
		func(v *protocol.Grant) { v.LinkID = "link" },
		func(v *protocol.Grant) { v.ProbeNonce = "probe" },
	} {
		bad := g
		change(&bad)
		if _, err := Sign(priv, bad); err == nil {
			t.Fatal("invalid tunnel grant accepted")
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(signed.Payload)
	for _, payload := range []string{" " + string(raw), `{"extra":0,` + string(raw[1:])} {
		signed.Payload = base64.RawURLEncoding.EncodeToString([]byte(payload))
		signed.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
		if _, err := Verify(pub, signed, now); err == nil {
			t.Fatal("noncanonical tunnel grant accepted")
		}
	}
}
