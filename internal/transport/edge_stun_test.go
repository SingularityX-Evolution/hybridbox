package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	controlclient "github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/derp"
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

// buildPaddedTailscaleSTUNRequest constructs a valid RFC 5389 Tailscale STUN
// Binding Request (>= 48 bytes) with an extra comprehension-optional attribute
// before FINGERPRINT so IPv6 responses (44 bytes) satisfy len(resp) <= len(req).
func buildPaddedTailscaleSTUNRequest(txID stun.TxID, padBytes int) []byte {
	padBytes = (padBytes + 3) &^ 3
	const (
		attrSoftware    uint16 = 0x8022
		attrPadOpt      uint16 = 0x8023
		attrFingerprint uint16 = 0x8028
	)
	software := []byte("tailnode")
	attrsLen := (4 + len(software)) + (4 + padBytes) + 8
	b := make([]byte, 0, stunHeaderLen+attrsLen)
	b = append(b, 0x00, 0x01)
	b = binary.BigEndian.AppendUint16(b, uint16(attrsLen))
	b = binary.BigEndian.AppendUint32(b, stunMagicCookie)
	b = append(b, txID[:]...)
	b = binary.BigEndian.AppendUint16(b, attrSoftware)
	b = binary.BigEndian.AppendUint16(b, uint16(len(software)))
	b = append(b, software...)
	b = binary.BigEndian.AppendUint16(b, attrPadOpt)
	b = binary.BigEndian.AppendUint16(b, uint16(padBytes))
	b = append(b, make([]byte, padBytes)...)
	fp := crc32.ChecksumIEEE(b) ^ 0x5354554e
	b = binary.BigEndian.AppendUint16(b, attrFingerprint)
	b = binary.BigEndian.AppendUint16(b, 4)
	b = binary.BigEndian.AppendUint32(b, fp)
	return b
}

type fakePacket struct {
	data []byte
	addr net.Addr
}

type fakePacketConn struct {
	local  net.Addr
	in     chan fakePacket
	out    chan fakePacket
	closed chan struct{}
	once   sync.Once
}

func newFakePacketConn(local *net.UDPAddr) *fakePacketConn {
	return &fakePacketConn{
		local:  local,
		in:     make(chan fakePacket, 16),
		out:    make(chan fakePacket, 16),
		closed: make(chan struct{}),
	}
}

func (c *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.in:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	cp := append([]byte(nil), p...)
	c.out <- fakePacket{data: cp, addr: addr}
	return len(p), nil
}

func (c *fakePacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *fakePacketConn) LocalAddr() net.Addr              { return c.local }
func (c *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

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

	t.Run("public STUN IP literals accepted", func(t *testing.T) {
		for _, ipHost := range []string{"203.0.113.10", "2001:db8::1"} {
			if !validPublicSTUNHost(ipHost) {
				t.Fatalf("valid IP literal rejected: %q", ipHost)
			}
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

	t.Run("invalid STUN options and RFC DNS labels rejected", func(t *testing.T) {
		ctx := context.Background()
		for _, opts := range []EdgeRelayOptions{
			{STUNAddr: "127.0.0.1:0", STUNMaxPPS: -1},
			{STUNAddr: "127.0.0.1:0", STUNBurst: -1},
			{STUNAddr: "127.0.0.1:0", PublicSTUNPort: 70000},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "bad host/name"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "a..b"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "host\tname.test"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: ".leading.test"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "trailing.test."},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "-bad.example.test"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "bad-.example.test"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "12345"},
			{STUNAddr: "127.0.0.1:0", PublicSTUNHost: "fe80::1%en0"},
		} {
			if r, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, opts); err == nil {
				_ = r.Close()
				t.Fatalf("invalid STUN options accepted: %+v", opts)
			}
		}
	})

	t.Run("cancelled parent context closes safely without constructor race", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		relay, err := NewEdgeRelayWithOptions(ctx, reserveLoopbackTCP(t), "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), cfg, EdgeRelayOptions{
			STUNAddr: "127.0.0.1:0",
			RelayUsageSink: func(context.Context, protocol.RelayUsageReport) error {
				return nil
			},
		})
		if err != nil {
			return
		}
		select {
		case <-relay.Done():
		case <-time.After(2 * time.Second):
			_ = relay.Close()
			t.Fatal("relay with cancelled parent context did not shut down")
		}
	})
}

func TestEdgeSTUNIPv6ZeroAmplification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fakeConn := newFakePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::9"), Port: 3478})
	srv, err := startEdgeSTUNOnConn(ctx, fakeConn, edgeSTUNConfig{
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

	clientAddr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 41641}

	// Standard 40-byte STUN Binding Request from IPv6 would produce a 44-byte
	// response; uniform dual-stack zero amplification must drop it silently.
	shortReq := stun.Request(stun.NewTxID())
	if len(shortReq) != 40 {
		t.Fatalf("unexpected tailscale STUN request length: %d", len(shortReq))
	}
	fakeConn.in <- fakePacket{data: shortReq, addr: clientAddr}

	select {
	case pkt := <-fakeConn.out:
		t.Fatalf("IPv6 40B request received amplified %dB reply", len(pkt.data))
	case <-time.After(100 * time.Millisecond):
	}

	if st := srv.Stats(); st.DroppedAmplification != 1 || st.ResponsesSent != 0 {
		t.Fatalf("expected amplification drop=1 responses=0, got %+v", st)
	}

	// Padded 48-byte valid IPv6 Binding Request produces a 44-byte response (44 <= 48).
	txID := stun.NewTxID()
	paddedReq := buildPaddedTailscaleSTUNRequest(txID, 4)
	if len(paddedReq) < 44 {
		t.Fatalf("expected >=44B padded request, got %d", len(paddedReq))
	}
	fakeConn.in <- fakePacket{data: paddedReq, addr: clientAddr}

	select {
	case pkt := <-fakeConn.out:
		if len(pkt.data) > len(paddedReq) || len(pkt.data) != 44 {
			t.Fatalf("unexpected IPv6 STUN response length: req=%d resp=%d", len(paddedReq), len(pkt.data))
		}
		gotTx, mapped, err := stun.ParseResponse(pkt.data)
		if err != nil || gotTx != txID || mapped != netip.MustParseAddrPort("[2001:db8::1]:41641") {
			t.Fatalf("unexpected IPv6 STUN response: tx=%v mapped=%v err=%v", gotTx, mapped, err)
		}
	case <-time.After(time.Second):
		t.Fatal("padded IPv6 STUN request received no reply")
	}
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
	if _, err := srv.conn.WriteTo(make([]byte, maxSTUNResponseBytes+1), srv.LocalAddr()); err == nil {
		t.Fatal("oversized STUN egress allowed")
	}
	if _, err := srv.conn.WriteTo(validReq, srv.LocalAddr()); err == nil {
		t.Fatal("non-response STUN egress allowed")
	}

	// UDP delivery can precede WriteTo returning and recording the response.
	// Join the server loop before checking the final counters.
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	stats := srv.Stats()
	if stats.DroppedMalformed < uint64(len(malformed)) {
		t.Fatalf("expected >= %d malformed drops, got %+v", len(malformed), stats)
	}
	if stats.ResponsesSent != 1 {
		t.Fatalf("expected exactly 1 response sent, got %+v", stats)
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

	t.Run("global budget checked before allocating new IP buckets", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		limiter := newSTUNRateLimiter(edgeSTUNConfig{
			perIPMaxPPS:   1,
			perIPBurst:    2,
			globalMaxPPS:  5,
			globalBurst:   4,
			maxTrackedIPs: 3,
			entryTTL:      time.Minute,
			now:           func() time.Time { return now },
		})

		ipA := netip.MustParseAddr("198.51.100.1")
		ipAMapped := netip.MustParseAddr("::ffff:198.51.100.1")
		ipB := netip.MustParseAddr("198.51.100.2")
		ipC := netip.MustParseAddr("198.51.100.3")

		// Exhaust IP A using IPv4 + IPv4-mapped IPv6 forms (2 global tokens used).
		if ok, _ := limiter.allow(ipA); !ok {
			t.Fatal("first packet from ipA denied")
		}
		if ok, _ := limiter.allow(ipAMapped); !ok {
			t.Fatal("second packet from ipA (mapped) denied")
		}
		for i := 0; i < 10; i++ {
			if ok, global := limiter.allow(ipA); ok || global {
				t.Fatalf("ipA flood should hit per-IP limit without draining global: ok=%v global=%v", ok, global)
			}
		}

		// Legitimate IP B and IP C consume remaining 2 global tokens (4 total).
		if ok, _ := limiter.allow(ipB); !ok {
			t.Fatal("ipB starved by ipA flood")
		}
		if ok, _ := limiter.allow(ipC); !ok {
			t.Fatal("ipC denied before global exhaustion")
		}

		// Now global budget is 0. Spoofed unseen IPs must be rejected BEFORE
		// allocating/evicting buckets so ipA's exhausted bucket is NOT evicted!
		for i := 10; i < 60; i++ {
			spoofed := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
			if ok, global := limiter.allow(spoofed); ok || !global {
				t.Fatalf("expected global drop for spoofed IP %v, got ok=%v global=%v", spoofed, ok, global)
			}
		}
		if count := limiter.trackedCount(); count != 3 {
			t.Fatalf("spoofed IPs mutated LRU count: %d", count)
		}
		// Advance 200ms: global refills 1 token, but ipA only refilled 0.2 token
		// and must STILL be per-IP rate-limited (proving its bucket was preserved).
		now = now.Add(200 * time.Millisecond)
		if ok, global := limiter.allow(ipA); ok || global {
			t.Fatalf("ipA burst was reset by spoofed flood: ok=%v global=%v", ok, global)
		}

		// After TTL expires, ipA refreshes cleanly.
		now = now.Add(2 * time.Minute)
		if ok, _ := limiter.allow(ipA); !ok {
			t.Fatal("ipA not refreshed after TTL")
		}
	})
}

func makeDERPFrame(typ derp.FrameType, payload []byte) []byte {
	out := make([]byte, derpFrameHeaderBytes+len(payload))
	out[0] = byte(typ)
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

func TestRelayBytesHookHandshakeBindingAndFailedHandshakeZeroAttribution(t *testing.T) {
	if h := newRelayBytesHook(context.Background(), "sbx-edge:test", time.Second, nil); h != nil {
		t.Fatal("expected nil hook when sink is nil")
	}

	var mu sync.Mutex
	var reports []protocol.RelayUsageReport
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hook := newRelayBytesHookWithConfig(ctx, "sbx-edge:relay.example.test", relayUsageHookConfig{
		window:            50 * time.Millisecond,
		closeDrainTimeout: time.Second,
	}, func(_ context.Context, rep protocol.RelayUsageReport) error {
		mu.Lock()
		reports = append(reports, rep)
		mu.Unlock()
		return nil
	})
	hook.Start()
	defer hook.Close()

	peerKey := key.NewNode().Public()
	rawPeer := peerKey.AppendTo(nil)
	clientInfoFrame := makeDERPFrame(derp.FrameClientInfo, append(rawPeer, []byte("sealed-box")...))
	serverKeyFrame := makeDERPFrame(derp.FrameServerKey, make([]byte, 40))
	serverInfoFrame := makeDERPFrame(derp.FrameServerInfo, []byte("server-info-box"))

	// Connection 1: completes full handshake (ServerKey -> ClientInfo -> ServerInfo).
	s1, c1 := net.Pipe()
	w1 := hook.wrapDERPConn(s1)
	go func() {
		buf := make([]byte, 256)
		_, _ = c1.Read(buf) // ServerKey
		_, _ = c1.Write(clientInfoFrame)
		_, _ = c1.Read(buf) // ServerInfo
		_, _ = c1.Write([]byte("admitted-payload"))
		_ = c1.Close()
	}()
	if _, err := w1.Write(serverKeyFrame); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	if _, err := io.ReadFull(w1, buf[:len(clientInfoFrame)]); err != nil {
		t.Fatal(err)
	}
	if _, err := w1.Write(serverInfoFrame); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(w1, buf[:len("admitted-payload")]); err != nil {
		t.Fatal(err)
	}
	_ = w1.Close()

	// Connection 2: SAME peer key, but handshake/admission FAILS (closed before FrameServerInfo).
	s2, c2 := net.Pipe()
	w2 := hook.wrapDERPConn(s2)
	go func() {
		buf := make([]byte, 256)
		_, _ = c2.Read(buf) // ServerKey
		_, _ = c2.Write(clientInfoFrame)
		_, _ = io.ReadAll(c2)
	}()
	if _, err := w2.Write(serverKeyFrame); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(w2, buf[:len(clientInfoFrame)]); err != nil {
		t.Fatal(err)
	}
	_ = w2.Close()
	_ = c2.Close()

	hook.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 1 {
		t.Fatalf("expected exactly 1 report (failed handshake must not count), got %d: %+v", len(reports), reports)
	}
	if reports[0].PeerKey != peerKey.String() || reports[0].BytesUp != int64(len(clientInfoFrame)+len("admitted-payload")) || reports[0].BytesDown != int64(len(serverKeyFrame)+len(serverInfoFrame)) {
		t.Fatalf("unexpected report: %+v", reports[0])
	}
	if !(reports[0].WindowStart.UnixMilli() < reports[0].WindowEnd.UnixMilli()) {
		t.Fatalf("expected strict start < end ms window, got %+v", reports[0])
	}
}

func TestRelayBytesHookAsyncRetryFixedReportIDSlowSinkAndClockClamp(t *testing.T) {
	t.Run("lost receipts across 3 attempts retry same immutable ReportID without duplicate metering", func(t *testing.T) {
		var mu sync.Mutex
		seenIDs := []string{}
		seenStarts := []time.Time{}
		seenEnds := []time.Time{}
		ledger := map[string]protocol.RelayUsageReport{}
		var totalUp, totalDown int64
		var calls atomic.Int32

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		hook := newRelayBytesHookWithConfig(ctx, "sbx-edge:idempotent.test", relayUsageHookConfig{
			window:            time.Hour,
			retryDelay:        10 * time.Millisecond,
			maxRetryDelay:     25 * time.Millisecond,
			closeDrainTimeout: 2 * time.Second,
		}, func(_ context.Context, rep protocol.RelayUsageReport) error {
			n := calls.Add(1)
			mu.Lock()
			seenIDs = append(seenIDs, rep.ReportID)
			seenStarts = append(seenStarts, rep.WindowStart)
			seenEnds = append(seenEnds, rep.WindowEnd)
			// Simulate M1-D control plane committing on first receipt and deduplicating by ReportID.
			if _, exists := ledger[rep.ReportID]; !exists {
				ledger[rep.ReportID] = rep
				totalUp += rep.BytesUp
				totalDown += rep.BytesDown
			}
			mu.Unlock()
			if n == 1 {
				panic("simulated sink panic after control-plane commit")
			}
			if n <= 3 {
				return errors.New("lost receipt after control-plane commit")
			}
			return nil
		})
		hook.Start()

		peer := key.NewNode().Public().String()
		s, c := net.Pipe()
		w := hook.wrapConn(s, peer, false)
		go func() {
			_, _ = c.Write([]byte("retry-up-payload"))
			_, _ = io.ReadAll(c)
		}()
		buf := make([]byte, 32)
		if _, err := w.Read(buf); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("retry-down-payload")); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		_ = c.Close()
		hook.Close()

		mu.Lock()
		defer mu.Unlock()
		if len(seenIDs) != 4 {
			t.Fatalf("expected 4 attempts (3 lost receipts + 1 ack), got %d (%v)", len(seenIDs), seenIDs)
		}
		for i := 1; i < len(seenIDs); i++ {
			if seenIDs[i] != seenIDs[0] || !seenStarts[i].Equal(seenStarts[0]) || !seenEnds[i].Equal(seenEnds[0]) {
				t.Fatalf("immutable report mutated across retry %d: id=%v start=%v end=%v", i, seenIDs, seenStarts, seenEnds)
			}
		}
		if len(ledger) != 1 || totalUp != int64(len("retry-up-payload")) || totalDown != int64(len("retry-down-payload")) {
			t.Fatalf("duplicate metering or mismatch detected: ledger=%d up=%d down=%d", len(ledger), totalUp, totalDown)
		}
		st := hook.Stats()
		if st.Delivered != 1 || st.Retried != 3 || st.PanicsRecovered != 1 || st.UndeliveredReports != 0 {
			t.Fatalf("unexpected retry stats: %+v", st)
		}
	})

	t.Run("M1-D millisecond window contract: same-ms defer, backward clock clamp, and >24h stale window clamp", func(t *testing.T) {
		var clockMu sync.Mutex
		now := time.Unix(1700001000, 500_000).UTC()
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		var repMu sync.Mutex
		var got []protocol.RelayUsageReport
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		hook := newRelayBytesHookWithConfig(ctx, "sbx-edge:window.test", relayUsageHookConfig{
			window:            time.Hour,
			closeDrainTimeout: time.Second,
			now:               getNow,
		}, func(_ context.Context, rep protocol.RelayUsageReport) error {
			repMu.Lock()
			got = append(got, rep)
			repMu.Unlock()
			return nil
		})
		hook.Start()

		peer := key.NewNode().Public().String()
		s, c := net.Pipe()
		w := hook.wrapConn(s, peer, false)
		addInt64Saturating(&w.bytesUp, 128)

		// Same millisecond periodic flush must defer without sealing.
		w.flush(false)
		// Backward clock jump of 5 minutes must clamp anchor and defer without sealing.
		clockMu.Lock()
		now = now.Add(-5 * time.Minute)
		clockMu.Unlock()
		w.flush(false)
		if hook.Stats().Enqueued != 0 {
			t.Fatalf("periodic flush sealed invalid zero/backward window: %+v", hook.Stats())
		}

		// Advancing 25 hours triggers >24h stale window clamping while satisfying M1-D contract.
		clockMu.Lock()
		now = now.Add(25 * time.Hour)
		expectedNow1 := now.UTC().Truncate(time.Millisecond)
		clockMu.Unlock()
		w.flush(false)

		// Final flush at same millisecond with saturated int64 bytes must still produce startMs < endMs <= nowMs.
		addInt64Saturating(&w.bytesUp, math.MaxInt64-10)
		addInt64Saturating(&w.bytesUp, 100)
		if w.bytesUp.Load() != math.MaxInt64 {
			t.Fatalf("saturating add wrapped: %d", w.bytesUp.Load())
		}
		_ = w.Close()
		_ = c.Close()
		hook.Close()

		repMu.Lock()
		defer repMu.Unlock()
		if len(got) != 2 {
			t.Fatalf("expected 2 valid reports, got %d: %+v", len(got), got)
		}
		for i, rep := range got {
			if !(rep.WindowStart.UnixMilli() < rep.WindowEnd.UnixMilli()) {
				t.Fatalf("report %d violated strict WindowStart < WindowEnd ms: %+v", i, rep)
			}
			if rep.WindowEnd.After(expectedNow1) {
				t.Fatalf("report %d WindowEnd exceeded now: %+v now=%v", i, rep, expectedNow1)
			}
			if expectedNow1.Sub(rep.WindowStart) > maxRelayUsageWindowAge {
				t.Fatalf("report %d WindowStart older than 24h: %+v now=%v", i, rep, expectedNow1)
			}
		}
		if got[0].BytesUp != 128 || got[1].BytesUp != math.MaxInt64 {
			t.Fatalf("unexpected report byte totals: %+v", got)
		}
		if hook.Stats().ClampedStaleWindows == 0 {
			t.Fatalf("expected stale window clamp counter > 0, got %+v", hook.Stats())
		}
		// Initial >24h stale clamp must leave transmission headroom (23h55m, not right on 24h edge).
		if expectedNow1.Sub(got[0].WindowStart) > maxRelayUsageWindowAge-relayUsageWindowHeadroom {
			t.Fatalf("stale window clamp lacked transmission headroom: age=%v", expectedNow1.Sub(got[0].WindowStart))
		}
	})

	t.Run("re-check window before Sink: forward >24h drop without Sink call and backward clock defer until catch-up", func(t *testing.T) {
		// Subcase A: clock jumps forward >24h before retry -> expired, never calls Sink again.
		var clockMu sync.Mutex
		now := time.Unix(1700002000, 0).UTC()
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		var sinkCalls atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		hookExp := newRelayBytesHookWithConfig(ctx, "sbx-edge:exp.test", relayUsageHookConfig{
			window:            time.Hour,
			retryDelay:        40 * time.Millisecond,
			maxRetryDelay:     40 * time.Millisecond,
			closeDrainTimeout: time.Second,
			now:               getNow,
		}, func(_ context.Context, _ protocol.RelayUsageReport) error {
			sinkCalls.Add(1)
			clockMu.Lock()
			now = now.Add(25 * time.Hour)
			clockMu.Unlock()
			return errors.New("transient error before 25h jump")
		})
		hookExp.Start()
		peer := key.NewNode().Public().String()
		s1, c1 := net.Pipe()
		w1 := hookExp.wrapConn(s1, peer, false)
		addInt64Saturating(&w1.bytesUp, 64)
		_ = w1.Close()
		_ = c1.Close()

		deadline := time.Now().Add(time.Second)
		for hookExp.Stats().ExpiredWindows == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		hookExp.Close()
		stExp := hookExp.Stats()
		if sinkCalls.Load() != 1 || stExp.ExpiredWindows != 1 || stExp.UndeliveredReports != 1 || stExp.UndeliveredBytesUp != 64 || stExp.Delivered != 0 {
			t.Fatalf("expected 1 sink call then expiry drop, got calls=%d stats=%+v", sinkCalls.Load(), stExp)
		}

		// Subcase B: clock steps backward after sealing -> deferred without calling Sink,
		// then delivered with the exact same ReportID once clock catches up.
		var clockMu2 sync.Mutex
		now2 := time.Unix(1700003000, 0).UTC()
		getNow2 := func() time.Time {
			clockMu2.Lock()
			defer clockMu2.Unlock()
			return now2
		}
		var seenMu sync.Mutex
		var deliveredReps []protocol.RelayUsageReport
		var attempts atomic.Int32
		hookBack := newRelayBytesHookWithConfig(ctx, "sbx-edge:back.test", relayUsageHookConfig{
			window:            time.Hour,
			retryDelay:        15 * time.Millisecond,
			maxRetryDelay:     20 * time.Millisecond,
			closeDrainTimeout: 2 * time.Second,
			now:               getNow2,
		}, func(_ context.Context, rep protocol.RelayUsageReport) error {
			n := attempts.Add(1)
			seenMu.Lock()
			deliveredReps = append(deliveredReps, rep)
			seenMu.Unlock()
			if n == 1 {
				// Step clock backward by 10s so report's WindowEnd > now2.
				clockMu2.Lock()
				now2 = now2.Add(-10 * time.Second)
				clockMu2.Unlock()
				return errors.New("fail before backward clock")
			}
			return nil
		})
		hookBack.Start()
		s2, c2 := net.Pipe()
		w2 := hookBack.wrapConn(s2, peer, false)
		addInt64Saturating(&w2.bytesUp, 96)
		_ = w2.Close()
		_ = c2.Close()

		// Wait until first attempt ran and stepped clock backward.
		deadline = time.Now().Add(time.Second)
		for attempts.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		// While clock is behind WindowEnd, Sink must NOT be called again.
		time.Sleep(60 * time.Millisecond)
		if attempts.Load() != 1 {
			t.Fatalf("future-window report called Sink while clock was behind: attempts=%d", attempts.Load())
		}
		// Catch clock back up; original immutable ReportID must now deliver cleanly.
		clockMu2.Lock()
		now2 = now2.Add(12 * time.Second)
		clockMu2.Unlock()

		deadline = time.Now().Add(time.Second)
		for hookBack.Stats().Delivered == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		hookBack.Close()

		seenMu.Lock()
		defer seenMu.Unlock()
		if len(deliveredReps) != 2 || deliveredReps[0].ReportID != deliveredReps[1].ReportID || deliveredReps[0].WindowStart != deliveredReps[1].WindowStart || deliveredReps[0].WindowEnd != deliveredReps[1].WindowEnd {
			t.Fatalf("deferred future-window retry mutated report: %+v", deliveredReps)
		}
		if st := hookBack.Stats(); st.Delivered != 1 || st.UndeliveredReports != 0 {
			t.Fatalf("unexpected backward-clock recovery stats: %+v", st)
		}
	})

	t.Run("concurrent bidirectional Read/Write, periodic flush, and Close conserve every byte under full queue", func(t *testing.T) {
		var repMu sync.Mutex
		var deliveredUp, deliveredDown int64
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		hook := newRelayBytesHookWithConfig(ctx, "sbx-edge:conserve.test", relayUsageHookConfig{
			window:            3 * time.Millisecond,
			queueSize:         1,
			retryDelay:        5 * time.Millisecond,
			closeDrainTimeout: 2 * time.Second,
		}, func(_ context.Context, rep protocol.RelayUsageReport) error {
			time.Sleep(2 * time.Millisecond)
			repMu.Lock()
			deliveredUp += rep.BytesUp
			deliveredDown += rep.BytesDown
			repMu.Unlock()
			return nil
		})
		hook.Start()

		peer := key.NewNode().Public().String()
		var expectedUp, expectedDown atomic.Int64
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			s, c := net.Pipe()
			w := hook.wrapConn(s, peer, false)
			wg.Add(3)
			// Peer side: concurrently write upstream and drain downstream.
			go func() {
				defer wg.Done()
				payload := []byte("0123456789abcdef")
				for j := 0; j < 20; j++ {
					if _, err := c.Write(payload); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 32)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}()
			// Wrapped relay side: concurrently Read, Write, periodic flush, and Close.
			go func() {
				defer wg.Done()
				buf := make([]byte, 16)
				downMsg := []byte("downstream-data!")
				for j := 0; j < 20; j++ {
					n, err := w.Read(buf)
					if n > 0 {
						expectedUp.Add(int64(n))
					}
					if err != nil {
						break
					}
					if wn, werr := w.Write(downMsg); wn > 0 {
						expectedDown.Add(int64(wn))
					} else if werr != nil {
						break
					}
					if j == 10 {
						go func() { w.flush(false) }()
						go func() { _ = w.Close() }()
					}
				}
				_ = w.Close()
				_ = c.Close()
			}()
		}
		wg.Wait()
		hook.Close()

		st := hook.Stats()
		repMu.Lock()
		accountedUp := deliveredUp + int64(st.UndeliveredBytesUp)
		accountedDown := deliveredDown + int64(st.UndeliveredBytesDown)
		repMu.Unlock()
		if expectedUp.Load() == 0 || expectedDown.Load() == 0 {
			t.Fatalf("test did not exercise bidirectional traffic: up=%d down=%d", expectedUp.Load(), expectedDown.Load())
		}
		if accountedUp != expectedUp.Load() || accountedDown != expectedDown.Load() {
			t.Fatalf("byte conservation violated: expected=(%d,%d) accounted=(%d,%d) stats=%+v",
				expectedUp.Load(), expectedDown.Load(), accountedUp, accountedDown, st)
		}
	})

	for _, tc := range []struct {
		name      string
		lateError error
	}{
		{"late_sink_error_single_claim", errors.New("late sink error")},
		{"late_sink_success_single_claim", nil},
	} {
		t.Run("slow ctx-ignoring sink "+tc.name, func(t *testing.T) {
			block := make(chan struct{})
			var sawDeadline atomic.Bool
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			hook := newRelayBytesHookWithConfig(ctx, "sbx-edge:slow.test", relayUsageHookConfig{
				window:            time.Hour,
				sinkTimeout:       5 * time.Second,
				closeDrainTimeout: 120 * time.Millisecond,
				queueSize:         8,
			}, func(sinkCtx context.Context, _ protocol.RelayUsageReport) error {
				if _, ok := sinkCtx.Deadline(); ok {
					sawDeadline.Store(true)
				}
				<-block // deliberately ignores ctx cancellation
				return tc.lateError
			})
			hook.Start()

			peer := key.NewNode().Public().String()
			for i := 0; i < 4; i++ {
				s, c := net.Pipe()
				w := hook.wrapConn(s, peer, false)
				go func() { _, _ = c.Write([]byte("1234")); _ = c.Close() }()
				buf := make([]byte, 8)
				_, _ = w.Read(buf)
				_ = w.Close()
			}

			start := time.Now()
			hook.Close()
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("Close hung on slow sink: %v", elapsed)
			}
			if !sawDeadline.Load() {
				t.Fatal("sink context lacked bounded timeout deadline")
			}

			// Unblock the late Sink return and wait for workerDone to finish;
			// single-claim settlement must guarantee delivered + undelivered == 4
			// with zero duplicate undelivered or double-counted delivery.
			close(block)
			select {
			case <-hook.workerDone:
			case <-time.After(time.Second):
				t.Fatal("worker did not exit after releasing slow sink")
			}

			st := hook.Stats()
			if st.Delivered != 0 || st.UndeliveredReports != 4 || st.UndeliveredBytesUp != 16 || st.Delivered+st.UndeliveredReports != 4 {
				t.Fatalf("single-claim settlement violated after late return (%v): %+v", tc.lateError, st)
			}
		})
	}
}
