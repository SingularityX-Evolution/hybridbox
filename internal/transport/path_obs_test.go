package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestPathObserverTransitionsAndFreshEvidence(t *testing.T) {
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

	// Stale handshake (1h old), historical cumulative bytes, or bare Online flag
	// must NOT be treated as live DERP relay evidence.
	pKey := key.NewNode().Public()
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {
				Relay:         "sbx-edge",
				Online:        true,
				RxBytes:       4096,
				TxBytes:       2048,
				LastHandshake: now.Add(-time.Hour),
			},
		},
	})
	if st.Kind != protocol.TransportPathUnknown {
		t.Fatalf("stale handshake/historical bytes/Online falsely classified as %s: %+v", st.Kind, st)
	}

	// Traffic increase on the next poll within the activity window proves fresh live DERP activity.
	now = now.Add(5 * time.Second)
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {
				Relay:         "sbx-edge",
				Online:        true,
				RxBytes:       4608,
				TxBytes:       2048,
				LastHandshake: now.Add(-time.Hour),
			},
		},
	})
	if st.Kind != protocol.TransportPathDERPRelay {
		t.Fatalf("expected derp_relay on live traffic delta, got %+v", st)
	}

	// Traffic increase observed only after a stale gap (> activityWindow since prev sample)
	// must NOT be treated as current live traffic.
	now = now.Add(10 * time.Minute)
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {
				Relay:         "sbx-edge",
				Online:        true,
				RxBytes:       5120,
				TxBytes:       2048,
				LastHandshake: now.Add(-time.Hour),
			},
		},
	})
	if st.Kind != protocol.TransportPathUnknown {
		t.Fatalf("stale-gap traffic delta falsely classified as %s: %+v", st.Kind, st)
	}

	// Direct P2P with fresh handshake/write sets p2p_direct and clears fallback.
	tDirect := now.Add(10 * time.Second)
	now = tDirect
	st = obs.ObserveIPNStatus(&ipnstate.Status{
		Self: &ipnstate.PeerStatus{Relay: "sbx-edge"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pKey: {CurAddr: "192.168.10.20:51820", Relay: "sbx-edge", LastWrite: tDirect},
		},
	})
	if st.Kind != protocol.TransportPathP2PDirect || st.FallbackReason != "" || !st.ObservedAt.Equal(tDirect) {
		t.Fatalf("expected p2p_direct at %v, got %+v", tDirect, st)
	}

	// Ping updates direct RTT to 11ms at tDirect.
	st = obs.ObservePingResult(&ipnstate.PingResult{
		Endpoint:       "203.0.113.5:41641",
		LatencySeconds: 0.011,
	}, nil)
	if st.Kind != protocol.TransportPathP2PDirect || st.RTTMillis != 11 || !st.ObservedAt.Equal(tDirect) {
		t.Fatalf("expected p2p_direct with 11ms RTT, got %+v", st)
	}

	// STUN server probe success later MUST NOT pollute direct peer RTTMillis or ObservedAt.
	now = tDirect.Add(15 * time.Second)
	obs.RecordSTUNProbe(87*time.Millisecond, nil)
	st = obs.Status()
	if st.Kind != protocol.TransportPathP2PDirect || st.RTTMillis != 11 || !st.ObservedAt.Equal(tDirect) {
		t.Fatalf("STUN probe polluted direct RTT or timestamp: %+v", st)
	}
	stunRTT, stunAt := obs.LastSTUNProbe()
	if stunRTT != 87 || !stunAt.Equal(now) {
		t.Fatalf("expected separate STUN probe record (87, %v), got (%d, %v)", now, stunRTT, stunAt)
	}
	// A subsequent failed STUN probe must clear stale STUN RTT (never pair old RTT with new failure time).
	now = now.Add(5 * time.Second)
	obs.RecordSTUNProbe(0, context.DeadlineExceeded)
	if failRTT, failAt := obs.LastSTUNProbe(); failRTT != 0 || !failAt.IsZero() {
		t.Fatalf("failed STUN probe retained stale RTT/timestamp: (%d, %v)", failRTT, failAt)
	}

	// Failed ping sets Kind=unknown with ping-specific reason and MUST NOT refresh
	// the stale direct observation timestamp.
	now = tDirect.Add(30 * time.Second)
	st = obs.ObservePingResult(nil, context.DeadlineExceeded)
	if st.Kind != protocol.TransportPathUnknown || st.FallbackReason != FallbackReasonPingTimeout || !st.ObservedAt.Equal(tDirect) {
		t.Fatalf("failed ping should set unknown/ping_timeout and preserve direct timestamp %v, got %+v", tDirect, st)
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
}

func TestProbeSTUNSuccessIPv6PaddedAndSanitizedErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Verify built-in ProbeSTUN request is >= 44 bytes (48 bytes) and accepted
	// by strict dual-stack zero-amplification IPv6 edge STUN server.
	txID := stun.NewTxID()
	req := buildProbeSTUNRequest(txID)
	if len(req) < maxSTUNResponseBytes {
		t.Fatalf("built-in ProbeSTUN request (%dB) smaller than IPv6 response (%dB)", len(req), maxSTUNResponseBytes)
	}
	if gotTx, ok := validateSTUNBindingRequest(req); !ok || gotTx != txID {
		t.Fatalf("built-in ProbeSTUN request failed strict validation: ok=%v tx=%v", ok, gotTx)
	}

	fakeIPv6 := newFakePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::9"), Port: 3478})
	ipv6MockSrv, err := startEdgeSTUNOnConn(ctx, fakeIPv6, edgeSTUNConfig{perIPMaxPPS: 20, perIPBurst: 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ipv6MockSrv.Close()
	fakeIPv6.in <- fakePacket{data: req, addr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 41641}}
	select {
	case pkt := <-fakeIPv6.out:
		if len(pkt.data) > len(req) {
			t.Fatalf("IPv6 ProbeSTUN amplified: req=%d resp=%d", len(req), len(pkt.data))
		}
		gotTx, mapped, err := stun.ParseResponse(pkt.data)
		if err != nil || gotTx != txID || mapped != netip.MustParseAddrPort("[2001:db8::1]:41641") {
			t.Fatalf("bad IPv6 ProbeSTUN reply: tx=%v mapped=%v err=%v", gotTx, mapped, err)
		}
	case <-time.After(time.Second):
		t.Fatal("IPv6 edge STUN dropped padded built-in ProbeSTUN request")
	}

	// End-to-end IPv4 ProbeSTUN against real UDP edgeSTUNServer.
	srv, err := startEdgeSTUN(ctx, "127.0.0.1:0", edgeSTUNConfig{perIPMaxPPS: 20, perIPBurst: 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	if _, err := ProbeSTUN(ctx, srv.LocalAddr().String()); err != nil {
		t.Fatalf("ProbeSTUN IPv4 failed: %v", err)
	}

	// End-to-end IPv6 ProbeSTUN against real [::1]:0 edgeSTUNServer when IPv6 loopback exists.
	if srv6, err := startEdgeSTUN(ctx, "[::1]:0", edgeSTUNConfig{perIPMaxPPS: 20, perIPBurst: 20}, nil); err == nil {
		defer srv6.Close()
		if _, err := ProbeSTUN(ctx, srv6.LocalAddr().String()); err != nil {
			t.Fatalf("ProbeSTUN real IPv6 [::1] failed: %v (stats=%+v)", err, srv6.Stats())
		}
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
}

func TestPathStatusAllowlistAndRedaction(t *testing.T) {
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

	// Verify bare IPv6, zone-scoped IPv6, bracketed zoned IPv6, and punctuation preservation.
	diag := RedactTransportDiagnostic("dial tailcat://abc123?psk=deadbeef nodekey:0123456789abcdef 192.168.1.10:51820 [fd7a:115c::1]:41641 [fe80::1%en0], peer 2001:db8::1. zone=(fe80::1%en0); mapped=::ffff:192.0.2.1 loop=::1 status:ok")
	for _, forbidden := range []string{"tailcat://", "deadbeef", "0123456789abcdef", "192.168.1.10", "fd7a:115c", "fe80::1", "en0", "2001:db8", "192.0.2.1", "::1"} {
		if strings.Contains(diag, forbidden) {
			t.Fatalf("diagnostic redaction leaked %q: %s", forbidden, diag)
		}
	}
	for _, preserved := range []string{"[redacted-endpoint],", "peer [redacted-endpoint].", "zone=([redacted-endpoint]);", "status:ok"} {
		if !strings.Contains(diag, preserved) {
			t.Fatalf("diagnostic redaction did not preserve punctuation %q in: %s", preserved, diag)
		}
	}
}

func TestForceDERPFailClosedAndDisableSTUNPrechecks(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	region := &tailcfg.DERPRegion{
		RegionID: 901,
		Nodes:    []*tailcfg.DERPNode{{Name: "sbx", RegionID: 901, HostName: "relay.example.test", DERPPort: 9443, STUNPort: 3478}},
	}

	// Server with ForceDERPOnly must fail-closed with ErrForceDERPOnlyUnsupported.
	if s, err := NewServer(context.Background(), Config{
		NodeID:         "node-force",
		KeyPath:        filepath.Join(t.TempDir(), "k.json"),
		Region:         region,
		ForceDERPOnly:  true,
		GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
	}); !errors.Is(err, ErrForceDERPOnlyUnsupported) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrForceDERPOnlyUnsupported, got %v", err)
	}

	// Server with DisableSTUN and remote DERPMapURL (without explicit Region) must fail-closed.
	if s, err := NewServer(context.Background(), Config{
		NodeID:         "node-a",
		KeyPath:        filepath.Join(t.TempDir(), "k.json"),
		DERPMapURL:     "https://relay.example.test/derpmap.json",
		DisableSTUN:    true,
		GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
	}); err == nil {
		_ = s.Close()
		t.Fatal("accepted unstrippable DERPMapURL with DisableSTUN")
	}

	// Client with ForceDERP must fail-closed on BOTH open()/Connect AND ObservePath.
	k := tailcat.NewPrivateKey()
	k.Public.Region = []*tailcfg.DERPRegion{region}
	cForce := NewClient(string(k.Public.Addr()))
	cForce.SetForceDERP(true)
	if _, err := cForce.Connect(context.Background(), protocol.SignedGrant{}); !errors.Is(err, ErrForceDERPOnlyUnsupported) {
		t.Fatalf("Client.Connect did not fail-closed on ForceDERP: %v", err)
	}
	if _, err := cForce.ObservePath(context.Background()); !errors.Is(err, ErrForceDERPOnlyUnsupported) {
		t.Fatalf("Client.ObservePath bypassed ForceDERP precheck: %v", err)
	}

	// Client with DisableSTUN + remote DERPMapURL (no embedded region) fails on BOTH Connect and ObservePath.
	kNoReg := tailcat.NewPrivateKey()
	kNoReg.Public.RegionID = 901
	cNoReg := NewClient(string(kNoReg.Public.Addr()))
	cNoReg.SetDERPMapURL("https://relay.example.test/derpmap.json")
	cNoReg.SetDisableSTUN(true)
	if _, err := cNoReg.Connect(context.Background(), protocol.SignedGrant{}); err == nil {
		t.Fatal("client Connect accepted DisableSTUN without embedded region")
	}
	if _, err := cNoReg.ObservePath(context.Background()); err == nil {
		t.Fatal("client ObservePath bypassed DisableSTUN embedded-region precheck")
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

func TestPathAndHomeChangesAreIndependent(t *testing.T) {
	o := NewPathObserver(true, 1)
	o.home(1)
	o.RecordDERPFallback(1, FallbackReasonPeerRelayed, time.Millisecond)
	o.ObservePingResult(nil, context.DeadlineExceeded)
	o.home(0)
	if s := o.home(2); s.HomeDERPChanges != 1 || s.PathSwitches != 0 {
		t.Fatal(s)
	}
	for range 2 {
		s := o.ObservePingResult(&ipnstate.PingResult{Endpoint: "direct"}, nil)
		if s.PathSwitches != 1 || s.HomeDERP != 2 || s.HomeDERPChanges != 1 {
			t.Fatal(s)
		}
	}
	o.RecordDERPFallback(1, FallbackReasonPeerRelayed, time.Millisecond)
	if s := o.Status(); s.PathSwitches != 2 || s.HomeDERPChanges != 1 {
		t.Fatal(s)
	}
}

func TestHomeSanitizesInvalidRegion(t *testing.T) {
	var o PathObserver
	s := o.home(-1)
	if s.HomeDERP != 0 || s.Kind != protocol.TransportPathUnknown || s.ObservedAt.IsZero() || s.Validate() != nil {
		t.Fatalf("invalid zero-value observation: %+v", s)
	}
	o.home(1)
	o.home(-2)
	if s := o.home(2); s.HomeDERP != 2 || s.HomeDERPChanges != 1 {
		t.Fatalf("invalid region counted as drift: %+v", s)
	}
}
