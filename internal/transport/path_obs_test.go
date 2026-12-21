package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestPathObserverTransitionsAndTruthfulReporting(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	obs := NewPathObserver(true, 901)
	obs.now = func() time.Time { return now }

	if st := obs.Status(); st.Kind != protocol.TransportPathUnknown || !st.STUNEnabled || st.DERPRegionID != 901 {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// Self.Relay alone with no active peers must report unknown (not derp_relay).
	st := obs.ObserveIPNStatus(&ipnstate.Status{
		Self: &ipnstate.PeerStatus{Relay: "sbx-edge"},
	})
	if st.Kind != protocol.TransportPathUnknown {
		t.Fatalf("expected unknown with no active peers, got %+v", st)
	}

	// Direct P2P via IPN status clears fallback reason and never leaks endpoint.
	pKey := key.NewNode().Public()
	tDirect := now.Add(10 * time.Second)
	now = tDirect
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Self: &ipnstate.PeerStatus{Relay: "sbx-edge"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {CurAddr: "192.168.10.20:51820", Relay: "sbx-edge"},
		},
	})
	if st.Kind != protocol.TransportPathP2PDirect || st.FallbackReason != "" || !st.ObservedAt.Equal(tDirect) {
		t.Fatalf("expected p2p_direct at %v, got %+v", tDirect, st)
	}

	// Failed ping sets Kind=unknown with ping-specific reason and MUST NOT refresh
	// the stale direct observation timestamp.
	now = tDirect.Add(30 * time.Second)
	st = obs.ObservePingResult(nil, context.DeadlineExceeded)
	if st.Kind != protocol.TransportPathUnknown || st.FallbackReason != FallbackReasonPingTimeout || !st.ObservedAt.Equal(tDirect) {
		t.Fatalf("failed ping should set unknown/ping_timeout and preserve direct timestamp %v, got %+v", tDirect, st)
	}

	// Active peer using DERP relay (no CurAddr) transitions to derp_relay.
	now = tDirect.Add(40 * time.Second)
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {Relay: "sbx-edge", RxBytes: 512},
		},
	})
	if st.Kind != protocol.TransportPathDERPRelay {
		t.Fatalf("expected derp_relay for active relayed peer, got %+v", st)
	}

	// Ping reporting DERP relay updates RTT.
	st = obs.ObservePingResult(&ipnstate.PingResult{
		DERPRegionID:   901,
		DERPRegionCode: "sbx-edge",
		LatencySeconds: 0.042,
	}, nil)
	if st.Kind != protocol.TransportPathDERPRelay || st.RTTMillis != 42 {
		t.Fatalf("expected derp_relay with 42ms RTT, got %+v", st)
	}

	// STUN timeout records stun_timeout (distinct from ping_timeout).
	obs.RecordSTUNProbe(0, context.DeadlineExceeded)
	st = obs.ObservePingResult(&ipnstate.PingResult{
		DERPRegionID:   901,
		LatencySeconds: 0.035,
	}, nil)
	if st.Kind != protocol.TransportPathDERPRelay || st.FallbackReason != FallbackReasonSTUNTimeout || st.RTTMillis != 35 {
		t.Fatalf("expected stun_timeout fallback, got %+v", st)
	}

	// ForceDERP must NEVER fabricate derp_relay when direct evidence is actually observed.
	obs.SetForceDERP(true)
	st = obs.ObservePingResult(&ipnstate.PingResult{
		Endpoint:       "203.0.113.5:41641",
		LatencySeconds: 0.011,
	}, nil)
	if st.Kind != protocol.TransportPathP2PDirect || st.FallbackReason != "" || st.RTTMillis != 11 {
		t.Fatalf("ForceDERP must report direct evidence truthfully, got %+v", st)
	}
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {CurAddr: "192.168.10.20:51820", Relay: "sbx-edge"},
		},
	})
	if st.Kind != protocol.TransportPathP2PDirect {
		t.Fatalf("ObserveIPNStatus must not lie about CurAddr under ForceDERP, got %+v", st)
	}
}

func TestProbeSTUNSuccessAndSanitizedErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := startEdgeSTUN(ctx, "127.0.0.1:0", edgeSTUNConfig{perIPMaxPPS: 20, perIPBurst: 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	obs := NewPathObserver(true, 901)
	rtt, err := ProbeSTUN(ctx, srv.LocalAddr().String())
	if err != nil {
		t.Fatalf("ProbeSTUN against live listener failed: %v", err)
	}
	obs.RecordSTUNProbe(rtt, nil)
	if st := obs.Status(); st.FallbackReason != "" {
		t.Fatalf("unexpected fallback after live STUN: %+v", st)
	}

	// Silent blackhole UDP socket simulates a firewall dropping all UDP packets.
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()

	probeCtx, stop := context.WithTimeout(ctx, 120*time.Millisecond)
	defer stop()
	_, err = ProbeSTUN(probeCtx, blackhole.LocalAddr().String())
	if !errors.Is(err, ErrSTUNTimeout) {
		t.Fatalf("expected ErrSTUNTimeout, got %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), ":") {
		t.Fatalf("ProbeSTUN error leaked endpoint details: %q", err.Error())
	}

	// Bad IPv6 literal address error must also strip IPv6/port details.
	_, err = ProbeSTUN(ctx, "[2001:db8::99]:invalidport")
	if err == nil || strings.Contains(err.Error(), "2001:db8") {
		t.Fatalf("ProbeSTUN error leaked IPv6 literal: %v", err)
	}

	obs.RecordSTUNProbe(0, err)
	obs.RecordDERPFallback(901, FallbackReasonSTUNTimeout, 15*time.Millisecond)
	st := obs.Status()
	if st.Kind != protocol.TransportPathDERPRelay || st.FallbackReason != FallbackReasonSTUNTimeout || st.DERPRegionID != 901 {
		t.Fatalf("expected DERP fallback with stun_timeout, got %+v", st)
	}
	if err := st.Validate(); err != nil {
		t.Fatalf("invalid TransportPathStatus: %v", err)
	}
}

func TestPathStatusAllowlistAndRedaction(t *testing.T) {
	// Strict allowlist must reject arbitrary alphanumeric strings (preventing secret passthrough).
	secretInputs := []string{
		"tailcat://peer123?psk=supersecretkey",
		"failed dialing 192.168.1.99:41641 with nodekey:abcdef0123456789",
		"psk=topsecret",
		"http://user:pass@10.0.0.5:8080/leak",
		"my_raw_secret_token_12345",
		"arbitrary_unlisted_code",
		strings.Repeat("a", 80),
	}
	for _, raw := range secretInputs {
		clean := SanitizeFallbackReason(raw)
		if clean != FallbackReasonSTUNFailed {
			t.Fatalf("unlisted fallback reason was not mapped to stun_failed: raw=%q clean=%q", raw, clean)
		}
		obs := NewPathObserver(true, 901)
		obs.RecordDERPFallback(901, raw, 5*time.Millisecond)
		st := obs.Status()
		if err := st.Validate(); err != nil {
			t.Fatalf("sanitized status failed validation: %+v err=%v", st, err)
		}
		encoded, err := json.Marshal(st)
		if err != nil {
			t.Fatalf("marshal sanitized status failed: %v", err)
		}
		body := string(encoded)
		for _, forbidden := range []string{"tailcat://", "supersecret", "topsecret", "nodekey:", "192.168.1.99", "10.0.0.5", "user:pass", "my_raw_secret_token"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("serialized TransportPathStatus leaked %q: %s", forbidden, body)
			}
		}
	}

	obs := NewPathObserver(true, 901)
	obs.ObservePingResult(&ipnstate.PingResult{Err: "tailcat://abc?psk=secret 10.20.30.40:51820"}, nil)
	if st := obs.Status(); st.Kind != protocol.TransportPathUnknown || st.FallbackReason != FallbackReasonPingFailed {
		t.Fatalf("expected unknown/ping_failed, got %+v", st)
	}
	encoded, err := json.Marshal(obs.Status())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"tailcat://", "secret", "10.20.30.40"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("ping error leaked %q in %s", forbidden, encoded)
		}
	}

	diag := RedactTransportDiagnostic("dial tailcat://abc123?psk=deadbeef nodekey:0123456789abcdef 192.168.1.10:51820 [fd7a:115c::1]:41641")
	for _, forbidden := range []string{"tailcat://", "deadbeef", "0123456789abcdef", "192.168.1.10", "fd7a:115c"} {
		if strings.Contains(diag, forbidden) {
			t.Fatalf("diagnostic redaction leaked %q: %s", forbidden, diag)
		}
	}
}

func TestForceDERPRejectsUnstrippableDERPMapURL(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []Config{
		{
			NodeID:         "node-a",
			KeyPath:        filepath.Join(t.TempDir(), "k.json"),
			DERPMapURL:     "https://relay.example.test/derpmap.json",
			DisableSTUN:    true,
			GrantPublicKey: pub,
			Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
				return protocol.Sandbox{}, protocol.Service{}, nil
			},
			Authorize: func(context.Context, protocol.Grant) error { return nil },
		},
		{
			NodeID:         "node-b",
			KeyPath:        filepath.Join(t.TempDir(), "k.json"),
			DERPMapURL:     "https://relay.example.test/derpmap.json",
			ForceDERPOnly:  true,
			GrantPublicKey: pub,
			Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
				return protocol.Sandbox{}, protocol.Service{}, nil
			},
			Authorize: func(context.Context, protocol.Grant) error { return nil },
		},
	} {
		if s, err := NewServer(context.Background(), cfg); err == nil {
			_ = s.Close()
			t.Fatalf("accepted unstrippable DERPMapURL with DisableSTUN/ForceDERPOnly: %+v", cfg)
		}
	}

	// Client with ForceDERP + remote DERPMapURL (no embedded region in address) must fail validation.
	k := tailcat.NewPrivateKey()
	k.Public.RegionID = 901
	c := NewClient(string(k.Public.Addr()))
	c.SetDERPMapURL("https://relay.example.test/derpmap.json")
	c.SetForceDERP(true)
	if err := c.validateSTUNPolicy(); err == nil {
		t.Fatal("client accepted ForceDERP with remote DERPMapURL and no embedded region")
	}
}

func TestCloneDERPRegionAndStripAddressSTUN(t *testing.T) {
	orig := &tailcfg.DERPRegion{
		RegionID:   901,
		RegionCode: "sbx-edge",
		Nodes: []*tailcfg.DERPNode{
			{Name: "sbx-edge", RegionID: 901, HostName: "relay.example.test", DERPPort: 9443, STUNPort: 3478},
			{Name: "sbx-edge-stun", RegionID: 901, HostName: "stun.example.test", STUNPort: 3478, STUNOnly: true},
		},
	}
	if !RegionSTUNEnabled(orig) {
		t.Fatal("expected original region to have STUN enabled")
	}
	disabled := CloneDERPRegion(orig, true)
	if RegionSTUNEnabled(disabled) {
		t.Fatal("cloned DERP-only region still has STUN enabled")
	}
	if len(disabled.Nodes) != 1 || disabled.Nodes[0].STUNPort != -1 {
		t.Fatalf("unexpected disabled region nodes: %+v", disabled.Nodes)
	}
	if orig.Nodes[0].STUNPort != 3478 || len(orig.Nodes) != 2 {
		t.Fatal("CloneDERPRegion mutated caller's original region")
	}

	k := tailcat.NewPrivateKey()
	ci := k.Public
	ci.Region = []*tailcfg.DERPRegion{orig}
	addr := string(ci.Addr())
	stripped, err := StripAddressSTUN(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateAddress(stripped, k.Private.Public().String()); err != nil {
		t.Fatalf("stripped address broke identity binding: %v", err)
	}
	parsed, err := tailcat.ParseAddr(tailcat.Addr(stripped))
	if err != nil || len(parsed.Region) != 1 || RegionSTUNEnabled(parsed.Region[0]) {
		t.Fatalf("stripped address still advertises STUN: %+v err=%v", parsed.Region, err)
	}
}
