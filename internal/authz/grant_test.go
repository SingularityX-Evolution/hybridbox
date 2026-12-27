package authz

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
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
	for _, when := range []time.Time{now.Add(-MaxGrantClockSkew - time.Nanosecond), g.ExpiresAt, g.ExpiresAt.Add(time.Second)} {
		if _, err := Verify(pub, signed, when); err == nil {
			t.Fatal("invalid time accepted")
		}
	}
}

func TestGrantClockSkew(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	for _, delta := range []time.Duration{85 * time.Millisecond, 154 * time.Millisecond, 5 * time.Second, 5001 * time.Millisecond, 30 * time.Second} {
		t.Run(delta.String(), func(t *testing.T) {
			g := validGrant(now.Add(delta))
			g.ExpiresAt = g.IssuedAt.Add(5 * time.Minute)
			signed, err := Sign(priv, g)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Verify(pub, signed, now)
			if delta > 5*time.Second {
				if !errors.Is(err, ErrGrantClockSkew) {
					t.Fatalf("expected a clock error, got %v", err)
				}
			} else if err != nil || got != g {
				t.Fatalf("grant rejected or modified: %v", err)
			}
			if _, err := Verify(pub, signed, g.ExpiresAt.Add(-time.Nanosecond)); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(pub, signed, g.ExpiresAt); !errors.Is(err, ErrGrantExpired) {
				t.Fatalf("expiry must be exclusive: %v", err)
			}
		})
	}
	g := validGrant(now.Add(85 * time.Millisecond))
	for _, ttl := range []time.Duration{-time.Nanosecond, 0, 5*time.Minute + time.Nanosecond} {
		g.ExpiresAt = g.IssuedAt.Add(ttl)
		if _, err := Sign(priv, g); err == nil {
			t.Errorf("signed grant with TTL %v", ttl)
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

func TestPortForwardGrantScopeAndReservedPorts(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	g := validGrant(now)
	g.Action = "port-forward"
	g.TargetPort = 3000
	signed, err := Sign(priv, g)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(pub, signed, now)
	if err != nil || got != g {
		t.Fatalf("verify port-forward grant: %+v %v", got, err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.Grant)
	}{
		{"zero port", func(v *protocol.Grant) { v.TargetPort = 0 }},
		{"negative port", func(v *protocol.Grant) { v.TargetPort = -1 }},
		{"oversized port", func(v *protocol.Grant) { v.TargetPort = 65536 }},
		{"reserved ssh 22", func(v *protocol.Grant) { v.TargetPort = 22 }},
		{"reserved dns 53", func(v *protocol.Grant) { v.TargetPort = 53 }},
		{"reserved egress proxy 3128", func(v *protocol.Grant) { v.TargetPort = 3128 }},
		{"service id set", func(v *protocol.Grant) { v.ServiceID = "svc-a" }},
		{"link id set", func(v *protocol.Grant) {
			v.LinkID = "link-a"
			v.SourceNodeID = "node-a"
			v.SourceSandboxID = "sbx-a"
			v.SourceGeneration = 1
		}},
		{"exec with target port", func(v *protocol.Grant) { v.Action = "exec"; v.TargetPort = 3000 }},
		{"connect with target port", func(v *protocol.Grant) { v.Action = "connect"; v.ServiceID = "svc-a"; v.TargetPort = 3000 }},
		{"oversized ttl", func(v *protocol.Grant) { v.ExpiresAt = now.Add(MaxGrantTTL + time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := g
			tc.mutate(&bad)
			if _, err := Sign(priv, bad); err == nil {
				t.Fatalf("invalid grant accepted: %+v", bad)
			}
		})
	}
}

func TestSSHGrantScope(t *testing.T) {
	now := time.Now()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := validGrant(now)
	g.Action = protocol.ActionSSHTunnel
	g.TargetBootID = "boot"
	g.SSHHostKeySHA256 = "SHA256:" + strings.Repeat("A", 43)
	g.SSHKeyRevision = 1
	g.SSHProfile = protocol.SSHShell
	g.PolicyRevision = 1
	if _, e := Sign(priv, g); e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*protocol.Grant){
		func(g *protocol.Grant) { g.TargetPort = 22 }, func(g *protocol.Grant) { g.TargetBootID = "" }, func(g *protocol.Grant) { g.SSHProfile = "ide" }, func(g *protocol.Grant) { g.SSHKeyRevision = 0 }, func(g *protocol.Grant) { g.SSHHostKeySHA256 = "SHA256:bad" }, func(g *protocol.Grant) { g.Action = "exec" }, func(g *protocol.Grant) { g.SourceNodeID = "node" }, func(g *protocol.Grant) { g.Action = "port-forward"; g.TargetPort = 3000 },
	} {
		bad := g
		edit(&bad)
		if _, e := Sign(priv, bad); e == nil {
			t.Fatal("invalid SSH scope signed")
		}
	}
}
