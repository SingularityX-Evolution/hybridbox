package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestPathObserverTransitionsAndFallback(t *testing.T) {
	obs := NewPathObserver(true, 901)
	if st := obs.Status(); st.Kind != protocol.TransportPathUnknown || !st.STUNEnabled || st.DERPRegionID != 901 {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// Direct P2P via IPN status clears fallback reason and never leaks endpoint.
	pKey := key.NewNode().Public()
	st := obs.ObserveIPNStatus(&ipnstate.Status{
		Self: &ipnstate.PeerStatus{Relay: "sbx-edge"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {CurAddr: "192.168.10.20:51820", Relay: "sbx-edge"},
		},
	})
	if st.Kind != protocol.TransportPathP2PDirect || st.FallbackReason != "" {
		t.Fatalf("expected p2p_direct with empty fallback, got %+v", st)
	}

	// Ping reporting DERP relay transitions cleanly to derp_relay with RTT.
	st = obs.ObservePingResult(&ipnstate.PingResult{
		DERPRegionID:   901,
		DERPRegionCode: "sbx-edge",
		LatencySeconds: 0.042,
	}, nil)
	if st.Kind != protocol.TransportPathDERPRelay || st.RTTMillis != 42 || st.FallbackReason != FallbackReasonPeerRelayed {
		t.Fatalf("expected derp_relay with 42ms RTT, got %+v", st)
	}

	// STUN timeout records stun_timeout fallback reason.
	obs.RecordSTUNProbe(0, context.DeadlineExceeded)
	st = obs.ObservePingResult(&ipnstate.PingResult{
		DERPRegionID:   901,
		LatencySeconds: 0.035,
	}, nil)
	if st.Kind != protocol.TransportPathDERPRelay || st.FallbackReason != FallbackReasonSTUNTimeout || st.RTTMillis != 35 {
		t.Fatalf("expected stun_timeout fallback, got %+v", st)
	}

	// Ping reporting direct Endpoint upgrades back to p2p_direct.
	st = obs.ObservePingResult(&ipnstate.PingResult{
		Endpoint:       "203.0.113.5:41641",
		LatencySeconds: 0.011,
	}, nil)
	if st.Kind != protocol.TransportPathP2PDirect || st.FallbackReason != "" || st.RTTMillis != 11 {
		t.Fatalf("expected p2p_direct upgrade, got %+v", st)
	}

	// ForceDERP overrides STUN and keeps path in derp_relay mode.
	obs.SetForceDERP(true)
	st = obs.Status()
	if st.STUNEnabled || st.Kind != protocol.TransportPathDERPRelay || st.FallbackReason != FallbackReasonForceDERP {
		t.Fatalf("ForceDERP did not force derp_relay: %+v", st)
	}
}

func TestProbeSTUNSuccessAndUDPBlockedFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Real STUN server responds cleanly.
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
	if err == nil {
		t.Fatal("blackhole UDP socket unexpectedly answered STUN")
	}
	obs.RecordSTUNProbe(0, err)
	obs.RecordDERPFallback(901, obs.Status().FallbackReason, 15*time.Millisecond)
	st := obs.Status()
	if st.Kind != protocol.TransportPathDERPRelay || st.FallbackReason != FallbackReasonSTUNTimeout || st.DERPRegionID != 901 {
		t.Fatalf("expected DERP fallback with stun_timeout, got %+v", st)
	}
	if err := st.Validate(); err != nil {
		t.Fatalf("invalid TransportPathStatus: %v", err)
	}
}

func TestPathStatusRedactionAndSanitization(t *testing.T) {
	secretInputs := []string{
		"tailcat://peer123?psk=supersecretkey",
		"failed dialing 192.168.1.99:41641 with nodekey:abcdef0123456789",
		"psk=topsecret",
		"http://user:pass@10.0.0.5:8080/leak",
		strings.Repeat("a", 80),
	}
	for _, raw := range secretInputs {
		clean := SanitizeFallbackReason(raw)
		if clean == raw || strings.Contains(clean, "secret") || strings.Contains(clean, "tailcat") || strings.Contains(clean, "192.168") {
			t.Fatalf("unsafe fallback reason leaked: raw=%q clean=%q", raw, clean)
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
		for _, forbidden := range []string{"tailcat://", "supersecret", "topsecret", "nodekey:", "192.168.1.99", "10.0.0.5", "user:pass"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("serialized TransportPathStatus leaked %q: %s", forbidden, body)
			}
		}
	}

	// Raw error with secrets passed to ObservePingResult must also be sanitized.
	obs := NewPathObserver(true, 901)
	obs.ObservePingResult(&ipnstate.PingResult{Err: "tailcat://abc?psk=secret 10.20.30.40:51820"}, nil)
	obs.ObservePingResult(nil, errors.New("udp connect refused 10.20.30.40:3478 psk=secret"))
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
