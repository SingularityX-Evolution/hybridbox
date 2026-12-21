package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	controlclient "github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/net/stun"
	"tailscale.com/types/key"
)

func newTestEdgeControl(t *testing.T) (string, string, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	}))
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		srv.Close()
		t.Fatal(err)
	}
	return srv.URL, caFile, srv.Close
}

func reserveLoopbackTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func sendSTUNOnce(t *testing.T, stunAddr string, req []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	conn, err := net.DialTimeout("udp", stunAddr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func TestEdgeSTUNEnableDisableAndPublicHost(t *testing.T) {
	ctrlURL, caFile, stopCtrl := newTestEdgeControl(t)
	defer stopCtrl()

	cfg := controlclient.Config{URL: ctrlURL, CAFile: caFile}

	t.Run("disabled by default binds no UDP", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		relay, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, EdgeRelayOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer relay.Close()
		if relay.STUNAddr() != nil {
			t.Fatalf("unexpected STUN socket bound: %v", relay.STUNAddr())
		}
		if len(relay.Region.Nodes) != 1 || relay.Region.Nodes[0].STUNPort != -1 || relay.Region.Nodes[0].InsecureForTests {
			t.Fatalf("unexpected region node: %+v", relay.Region.Nodes)
		}
		st := relay.STUNStats()
		if st.Enabled || st.ListenPort != -1 {
			t.Fatalf("unexpected STUN stats: %+v", st)
		}
	})

	t.Run("explicit DisableSTUN suppresses STUNAddr", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		relay, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, EdgeRelayOptions{
			STUNAddr:    "127.0.0.1:0",
			DisableSTUN: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer relay.Close()
		if relay.STUNAddr() != nil {
			t.Fatalf("DisableSTUN still bound UDP socket: %v", relay.STUNAddr())
		}
		if relay.Region.Nodes[0].STUNPort != -1 || relay.Region.Nodes[0].InsecureForTests {
			t.Fatalf("unexpected region node: %+v", relay.Region.Nodes[0])
		}
	})

	t.Run("enabled STUN responds and closes cleanly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		relay, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, EdgeRelayOptions{
			STUNAddr: "127.0.0.1:0",
		})
		if err != nil {
			t.Fatal(err)
		}
		if relay.STUNAddr() == nil {
			t.Fatal("STUN address missing")
		}
		node := relay.Region.Nodes[0]
		if node.STUNPort <= 0 || node.InsecureForTests {
			t.Fatalf("expected STUNPort > 0 and InsecureForTests == false, got %+v", node)
		}
		txID := stun.NewTxID()
		req := stun.Request(txID)
		resp, err := sendSTUNOnce(t, relay.STUNAddr().String(), req, time.Second)
		if err != nil {
			t.Fatalf("STUN binding request failed: %v", err)
		}
		if len(resp) > len(req) {
			t.Fatalf("STUN amplified packet: req=%d resp=%d", len(req), len(resp))
		}
		gotTx, mapped, err := stun.ParseResponse(resp)
		if err != nil || gotTx != txID || !mapped.IsValid() {
			t.Fatalf("invalid STUN response: tx=%v mapped=%v err=%v", gotTx, mapped, err)
		}
		stunAddrStr := relay.STUNAddr().String()
		if err := relay.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-relay.Done():
		case <-time.After(time.Second):
			t.Fatal("relay did not close cleanly")
		}
		if _, err := sendSTUNOnce(t, stunAddrStr, stun.Request(stun.NewTxID()), 150*time.Millisecond); err == nil {
			t.Fatal("closed STUN listener still responded")
		}
	})

	t.Run("public STUN host and port published securely", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		relay, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, EdgeRelayOptions{
			STUNAddr:       "127.0.0.1:0",
			PublicSTUNHost: "stun.example.test",
			PublicSTUNPort: 3478,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer relay.Close()
		if len(relay.Region.Nodes) != 2 {
			t.Fatalf("expected DERP + STUNOnly nodes, got %d", len(relay.Region.Nodes))
		}
		derpNode, stunNode := relay.Region.Nodes[0], relay.Region.Nodes[1]
		if derpNode.HostName != "relay.example.test" || derpNode.STUNPort != -1 || derpNode.InsecureForTests {
			t.Fatalf("unexpected DERP node: %+v", derpNode)
		}
		if stunNode.HostName != "stun.example.test" || stunNode.STUNPort != 3478 || !stunNode.STUNOnly || stunNode.InsecureForTests {
			t.Fatalf("unexpected STUN node: %+v", stunNode)
		}
	})

	t.Run("same public STUN host overrides primary node STUNPort", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		relay, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, EdgeRelayOptions{
			STUNAddr:       "127.0.0.1:0",
			PublicSTUNHost: "relay.example.test",
			PublicSTUNPort: 3479,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer relay.Close()
		if len(relay.Region.Nodes) != 1 || relay.Region.Nodes[0].STUNPort != 3479 || relay.Region.Nodes[0].InsecureForTests {
			t.Fatalf("unexpected primary node: %+v", relay.Region.Nodes)
		}
	})

	t.Run("invalid STUN options rejected", func(t *testing.T) {
		ctx := context.Background()
		for _, opts := range []EdgeRelayOptions{
			{STUNAddr: "127.0.0.1:0", STUNMaxPPS: -1},
			{STUNAddr: "127.0.0.1:0", STUNBurst: -1},
			{STUNAddr: "127.0.0.1:0", PublicSTUNPort: 70000},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "bad host/name"},
		} {
			if r, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, opts); err == nil {
				_ = r.Close()
				t.Fatalf("invalid STUN options accepted: %+v", opts)
			}
		}
	})
}

func TestEdgeSTUNMalformedOversizedAndZeroAmplification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := startEdgeSTUN(ctx, "127.0.0.1:0", edgeSTUNConfig{
		perIPMaxPPS:   100,
		perIPBurst:    100,
		globalMaxPPS:  1000,
		globalBurst:   1000,
		maxTrackedIPs: 64,
		entryTTL:      time.Minute,
		maxInFlight:   16,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Build a variety of malformed / non-Binding / oversized packets.
	badMagic := append([]byte(nil), stun.Request(stun.NewTxID())...)
	badMagic[4] ^= 0xff

	badTopBits := append([]byte(nil), stun.Request(stun.NewTxID())...)
	badTopBits[0] |= 0x80

	bindingResponse := stun.Response(stun.NewTxID(), netip.MustParseAddrPort("127.0.0.1:12345"))

	badFingerprint := append([]byte(nil), stun.Request(stun.NewTxID())...)
	badFingerprint[len(badFingerprint)-1] ^= 0x01

	trailingGarbage := append(append([]byte(nil), stun.Request(stun.NewTxID())...), 0x00, 0x01, 0x02, 0x03)

	bareHeader := make([]byte, 20)
	binary.BigEndian.PutUint16(bareHeader[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(bareHeader[2:4], 0)
	binary.BigEndian.PutUint32(bareHeader[4:8], stunMagicCookie)
	_, _ = rand.Read(bareHeader[8:20])

	oversized := make([]byte, maxSTUNRequestBytes+128)
	copy(oversized, stun.Request(stun.NewTxID()))

	malformed := [][]byte{
		[]byte("short"),
		make([]byte, 19),
		badMagic,
		badTopBits,
		bindingResponse,
		badFingerprint,
		trailingGarbage,
		bareHeader,
		oversized,
	}

	conn, err := net.Dial("udp", srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, pkt := range malformed {
		if _, err := conn.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var reply [2048]byte
	if n, err := conn.Read(reply[:]); err == nil {
		t.Fatalf("malformed STUN packet received %d-byte reply", n)
	}

	// Valid request still succeeds cleanly after malformed drops and has <= request size.
	txID := stun.NewTxID()
	validReq := stun.Request(txID)
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(validReq); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(reply[:])
	if err != nil {
		t.Fatalf("valid STUN request failed after malformed inputs: %v", err)
	}
	if n > len(validReq) || n > maxSTUNResponseBytes {
		t.Fatalf("amplified response: req=%d resp=%d", len(validReq), n)
	}
	gotTx, mapped, err := stun.ParseResponse(reply[:n])
	if err != nil || gotTx != txID || !mapped.IsValid() {
		t.Fatalf("invalid response: %v %v %v", gotTx, mapped, err)
	}
	stats := srv.Stats()
	if stats.DroppedMalformed < uint64(len(malformed)) {
		t.Fatalf("expected >= %d malformed drops, got %+v", len(malformed), stats)
	}
	if stats.ResponsesSent != 1 {
		t.Fatalf("expected exactly 1 response sent, got %+v", stats)
	}

	// Verify egress WriteTo guard blocks oversized or non-response frames.
	if _, err := srv.conn.WriteTo(make([]byte, maxSTUNResponseBytes+1), srv.LocalAddr()); err == nil {
		t.Fatal("oversized STUN egress allowed")
	}
	if _, err := srv.conn.WriteTo(validReq, srv.LocalAddr()); err == nil {
		t.Fatal("non-response STUN egress allowed")
	}
}

func TestEdgeSTUNPerIPGlobalRateLimitAndLRUEviction(t *testing.T) {
	t.Run("single-source UDP flood rate-limited", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv, err := startEdgeSTUN(ctx, "127.0.0.1:0", edgeSTUNConfig{
			perIPMaxPPS:   3,
			perIPBurst:    3,
			globalMaxPPS:  100,
			globalBurst:   100,
			maxTrackedIPs: 64,
			entryTTL:      time.Minute,
			maxInFlight:   16,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		conn, err := net.Dial("udp", srv.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		const burstSend = 25
		for i := 0; i < burstSend; i++ {
			if _, err := conn.Write(stun.Request(stun.NewTxID())); err != nil {
				t.Fatal(err)
			}
		}

		got := 0
		var buf [512]byte
		deadline := time.Now().Add(200 * time.Millisecond)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
			if _, err := conn.Read(buf[:]); err == nil {
				got++
			}
		}
		if got == 0 || got > 5 {
			t.Fatalf("expected rate-limited responses in [1,5], got %d", got)
		}
		stats := srv.Stats()
		if stats.DroppedRateLimited == 0 {
			t.Fatalf("expected non-zero per-IP rate-limit drops, got %+v", stats)
		}
	})

	t.Run("per-IP isolation, global cap, IPv4-mapped IPv6, and LRU+TTL eviction", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		limiter := newSTUNRateLimiter(edgeSTUNConfig{
			perIPMaxPPS:   2,
			perIPBurst:    2,
			globalMaxPPS:  5,
			globalBurst:   5,
			maxTrackedIPs: 4,
			entryTTL:      10 * time.Second,
			now:           func() time.Time { return now },
		})

		ipA := netip.MustParseAddr("198.51.100.1")
		ipAMapped := netip.MustParseAddr("::ffff:198.51.100.1")
		ipB := netip.MustParseAddr("198.51.100.2")
		ipC := netip.MustParseAddr("198.51.100.3")
		ipD := netip.MustParseAddr("198.51.100.4")
		ipE := netip.MustParseAddr("198.51.100.5")

		// Exhaust IP A using both IPv4 and IPv4-mapped IPv6 forms.
		if ok, _ := limiter.allow(ipA); !ok {
			t.Fatal("first packet from ipA denied")
		}
		if ok, _ := limiter.allow(ipAMapped); !ok {
			t.Fatal("second packet from ipA (mapped) denied")
		}
		for i := 0; i < 10; i++ {
			if ok, global := limiter.allow(ipA); ok || global {
				t.Fatalf("ipA flood should hit per-IP limit, not global: ok=%v global=%v", ok, global)
			}
		}

		// Legitimate IP B and IP C still have global budget left (3 of 5 remaining).
		if ok, _ := limiter.allow(ipB); !ok {
			t.Fatal("ipB starved by ipA flood")
		}
		if ok, _ := limiter.allow(ipB); !ok {
			t.Fatal("ipB second burst denied")
		}
		if ok, _ := limiter.allow(ipC); !ok {
			t.Fatal("ipC denied before global limit")
		}
		// Global bucket (5) is now exhausted.
		if ok, global := limiter.allow(ipD); ok || !global {
			t.Fatalf("expected global limit hit for ipD, got ok=%v global=%v", ok, global)
		}

		// LRU eviction caps tracked IPs at maxTrackedIPs=4.
		_, _ = limiter.allow(ipE)
		if count := limiter.trackedCount(); count > 4 {
			t.Fatalf("LRU failed to bound tracked IPs: %d", count)
		}

		// TTL eviction refreshes bucket after entryTTL.
		now = now.Add(15 * time.Second)
		if ok, _ := limiter.allow(ipA); !ok {
			t.Fatal("ipA not refreshed after TTL")
		}
		if count := limiter.trackedCount(); count > 4 {
			t.Fatalf("unexpected tracked count after TTL: %d", count)
		}
	})
}

func TestRelayBytesHookAccountingAndRedaction(t *testing.T) {
	// Nil sink produces nil hook (zero overhead).
	if h := newRelayBytesHook(context.Background(), "sbx-edge:test", time.Second, nil); h != nil {
		t.Fatal("expected nil hook when sink is nil")
	}

	var mu sync.Mutex
	var reports []protocol.RelayUsageReport
	var sinkCalls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hook := newRelayBytesHook(ctx, "sbx-edge:relay.example.test", 50*time.Millisecond, func(_ context.Context, rep protocol.RelayUsageReport) error {
		if sinkCalls.Add(1) == 1 {
			panic("simulated misbehaving sink")
		}
		mu.Lock()
		reports = append(reports, rep)
		mu.Unlock()
		return nil
	})
	defer hook.Close()

	peer := key.NewNode().Public().String()
	hook.noteAdmitted(peer)

	serverSide, clientSide := net.Pipe()
	wrapped := hook.wrapConn(serverSide, peer, true)

	go func() {
		_, _ = clientSide.Write([]byte("hello-upstream"))
		buf := make([]byte, 32)
		_, _ = clientSide.Read(buf)
		_ = clientSide.Close()
	}()

	buf := make([]byte, 32)
	n, err := wrapped.Read(buf)
	if err != nil || string(buf[:n]) != "hello-upstream" {
		t.Fatalf("unexpected read: %q %v", buf[:n], err)
	}
	if _, err := wrapped.Write([]byte("world-downstream")); err != nil {
		t.Fatal(err)
	}
	// Trigger first flush (panics in sink, must be recovered safely).
	wrapped.flush()
	// Write a second batch and close to trigger final flush.
	c2s, c2c := net.Pipe()
	wrapped2 := hook.wrapConn(c2s, peer, true)
	go func() {
		_, _ = c2c.Write([]byte("second-up"))
		_, _ = io.ReadAll(c2c)
	}()
	n, err = wrapped2.Read(buf)
	if err != nil || n != len("second-up") {
		t.Fatalf("read2: %d %v", n, err)
	}
	if _, err := wrapped2.Write([]byte("second-down-bytes")); err != nil {
		t.Fatal(err)
	}
	_ = wrapped2.Close()
	_ = c2c.Close()
	_ = wrapped.Close()

	// Unadmitted peer produces zero reports.
	unauthPeer := key.NewNode().Public().String()
	u1, u2 := net.Pipe()
	unauthConn := hook.wrapConn(u1, unauthPeer, true)
	go func() {
		_, _ = u2.Write([]byte("should-not-bill"))
		_ = u2.Close()
	}()
	_, _ = unauthConn.Read(buf)
	_ = unauthConn.Close()

	hook.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(reports) == 0 {
		t.Fatal("expected at least one usage report")
	}
	for _, rep := range reports {
		if rep.PeerKey != peer {
			t.Fatalf("unexpected peer key in report: %+v", rep)
		}
		if rep.RelayID != "sbx-edge:relay.example.test" || !strings.HasPrefix(rep.ReportID, "rur-") {
			t.Fatalf("unexpected report metadata: %+v", rep)
		}
		if rep.BytesUp != int64(len("second-up")) || rep.BytesDown != int64(len("second-down-bytes")) {
			t.Fatalf("unexpected byte counts: %+v", rep)
		}
		if rep.WindowEnd.Before(rep.WindowStart) {
			t.Fatalf("invalid window timestamps: %+v", rep)
		}
	}
}
