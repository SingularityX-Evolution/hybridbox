package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type silentWire struct {
	net.Conn
	drop *atomic.Bool
}

func (c silentWire) Write(p []byte) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestFailClosedHTTPStream(t *testing.T) {
	for _, mode := range []string{"blackhole", "cancel", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			originDone := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(originDone)
				w.WriteHeader(200)
				_, _ = io.WriteString(w, "active")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer origin.Close()
			policy := &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", ProxyPublicWeb: true}
			resolver := new(testResolver)
			resolver.set("origin.example", "8.8.8.8")
			cfg := Config{Policy: policy, Resolver: resolver, Dialer: &localTestDialer{backend: origin.Listener.Addr().String(), reportChecked: true}}
			ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
			defer stop()
			var canceller context.CancelFunc
			var creator context.Context
			if mode == "expiry" {
				creator, canceller = context.WithTimeout(ctx, 550*time.Millisecond)
			} else {
				creator, canceller = context.WithCancel(ctx)
			}
			defer canceller()
			var drop atomic.Bool
			a, b := net.Pipe()
			guest, compute := net.Pipe()
			defer guest.Close()
			go bridgeStream(ctx, silentWire{a, &drop}, compute)
			go func() { _ = serveStream(creator, cfg, silentWire{b, &drop}) }()
			_ = guest.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(guest, "GET http://origin.example/ HTTP/1.1\r\nHost: origin.example\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(guest), nil)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("stream setup: %v", err)
			}
			defer resp.Body.Close()
			buf := make([]byte, 6)
			if _, err = io.ReadFull(resp.Body, buf); err != nil || string(buf) != "active" {
				t.Fatal("no streamed response")
			}
			start := time.Now()
			switch mode {
			case "blackhole":
				drop.Store(true)
			case "cancel":
				canceller()
			}
			_ = guest.SetReadDeadline(start.Add(900 * time.Millisecond))
			if _, err = resp.Body.Read(buf); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("guest stream survived")
			}
			select {
			case <-originDone:
			case <-time.After(time.Until(start.Add(900 * time.Millisecond))):
				t.Fatal("origin stream survived")
			}
			if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
				t.Fatal(elapsed)
			} else {
				t.Logf("%s closed both HTTP endpoints in %v", mode, elapsed)
			}
		})
	}
}

func TestIdleCreatorTunnelSurvivesHeartbeats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		guest, compute := net.Pipe()
		defer guest.Close()
		a, b := net.Pipe()
		creator, upstream := net.Pipe()
		defer upstream.Close()
		go bridgeStream(t.Context(), a, compute)
		go bridgeStream(t.Context(), b, creator)
		go func() { _, _ = io.Copy(upstream, upstream) }()

		_ = guest.SetDeadline(time.Now().Add(5 * pulseTimeout))
		echo := func(want string) {
			t.Helper()
			if _, err := io.WriteString(guest, want); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(guest, buf); err != nil || string(buf) != want {
				t.Fatalf("echo %q: got %q, %v", want, buf, err)
			}
		}
		echo("hello")
		time.Sleep(3 * pulseTimeout)
		echo("alive")
	})
}

func TestFailClosedOneWayPartition(t *testing.T) {
	wire, blackhole := net.Pipe()
	guest, local := net.Pipe()
	defer guest.Close()
	defer blackhole.Close()
	go bridgeStream(t.Context(), wire, local)
	// Keep accepting outbound heartbeats without ever sending a reply.
	go func() { _, _ = io.Copy(io.Discard, blackhole) }()
	start := time.Now()
	_ = guest.SetReadDeadline(start.Add(900 * time.Millisecond))
	if _, err := guest.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("partition not fenced: %v", err)
	}
	t.Logf("one-way stall fenced in %v", time.Since(start))
}

func TestCreatorTunnelSlowHandshake(t *testing.T) {
	for _, tc := range []struct {
		method string
		size   int
	}{{"POST", 12 << 10}, {"PUT", 512 << 10}, {"PATCH", 64 << 10}} {
		t.Run(tc.method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			body := make([]byte, tc.size)
			for i := range body {
				body[i] = byte(i*13 + i/4096)
			}
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, err := io.ReadAll(r.Body)
				if err != nil || r.Method != tc.method || !bytes.Equal(data, body) {
					t.Error("request body corrupted")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				_, _ = w.Write(data)
			}))
			defer origin.Close()
			resolver := new(testResolver)
			resolver.set("origin.example", "8.8.8.8")
			dialer := &localTestDialer{backend: origin.Listener.Addr().String(), reportChecked: true}
			cfg := Config{
				Policy:   &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", ProxyPublicWeb: true},
				Resolver: resolver, Dialer: dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
					select {
					case <-time.After(375 * time.Millisecond):
						return dialer.DialContext(ctx, network, address)
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}),
			}
			guest, compute := net.Pipe()
			defer guest.Close()
			a, b := net.Pipe()
			var wg sync.WaitGroup
			wg.Go(func() { bridgeStream(ctx, a, compute) })
			wg.Go(func() { _ = serveStream(ctx, cfg, b) })
			deadline, _ := ctx.Deadline()
			_ = guest.SetDeadline(deadline)
			req, err := http.NewRequest(tc.method, "http://origin.example/upload", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Close = true
			start := time.Now()
			if err = req.WriteProxy(guest); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(guest), req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			// Force the receiver to stop consuming an entire response window too.
			if tc.size > maxPayload*windowFrames {
				time.Sleep(375 * time.Millisecond)
			}
			data, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 || !bytes.Equal(data, body) {
				t.Fatalf("status=%d response=%d/%d error=%v", resp.StatusCode, len(data), len(body), err)
			}
			if dialer.count() != 1 || time.Since(start) < 375*time.Millisecond {
				t.Fatal("delayed dial not exercised exactly once")
			}
			t.Logf("%d bytes each direction, 375ms dial, complete in %v", tc.size, time.Since(start))
			guest.Close()
			wg.Wait()
		})
	}
}

type windowWire struct {
	silentWire
	full   chan struct{}
	writes int
}

func (c *windowWire) Write(p []byte) (int, error) {
	n, err := c.silentWire.Write(p)
	if len(p) > 2 && err == nil {
		c.writes++
		if c.writes == windowFrames {
			close(c.full)
		}
	}
	return n, err
}

func TestCreatorTunnelFullWindowFailClosed(t *testing.T) {
	for _, action := range []string{"revoke", "blackhole", "disconnect"} {
		t.Run(action, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
			defer stop()
			creator, revoke := context.WithCancel(ctx)
			defer revoke()
			a, b := net.Pipe()
			guest, compute := net.Pipe()
			upstream, local := net.Pipe()
			defer guest.Close()
			defer upstream.Close()
			var drop atomic.Bool
			left := &windowWire{silentWire: silentWire{a, &drop}, full: make(chan struct{})}
			right := &windowWire{silentWire: silentWire{b, &drop}, full: make(chan struct{})}
			done := make(chan struct{}, 4)
			go func() { bridgeStream(ctx, left, compute); done <- struct{}{} }()
			go func() { bridgeStream(creator, right, local); done <- struct{}{} }()
			// Neither application reads. Both local writers should remain blocked
			// with full windows while the wire still exchanges pulses.
			for _, app := range []net.Conn{guest, upstream} {
				go func() {
					if _, err := app.Write(make([]byte, 4*windowFrames*maxPayload)); err == nil {
						t.Error("unbounded tunnel buffering")
					}
					done <- struct{}{}
				}()
			}
			for _, full := range []chan struct{}{left.full, right.full} {
				select {
				case <-full:
				case <-time.After(time.Second):
					t.Fatal("did not fill window")
				}
			}
			select {
			case <-done:
				t.Fatal("application backpressure killed the tunnel")
			case <-time.After(375 * time.Millisecond):
			}
			start := time.Now()
			switch action {
			case "revoke":
				revoke()
			case "blackhole":
				drop.Store(true)
			case "disconnect":
				b.Close()
			}
			for range 4 {
				select {
				case <-done:
				case <-time.After(time.Until(start.Add(900 * time.Millisecond))):
					t.Fatal("stuck application or tunnel worker")
				}
			}
			if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
				t.Fatal(elapsed)
			} else {
				t.Logf("%s unwound both full windows in %v", action, elapsed)
			}
		})
	}
}

// The creator may send OK and its first pulse before the compute end can
// start its bridge. Once any header arrives even a partial first payload
// must meet the regular liveness deadline.
func TestCreatorFirstHeaderBudget(t *testing.T) {
	for _, mode := range []string{"delayed", "silent", "partial", "pulse"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				wire, peer := net.Pipe()
				local, app := net.Pipe()
				defer app.Close()
				defer peer.Close()
				go bridgeWithFirstHeader(t.Context(), wire, local, creatorFirstHeader)
				go func() { _, _ = io.Copy(io.Discard, peer) }()
				start := time.Now()
				want := 500 * time.Millisecond
				if mode != "silent" {
					time.Sleep(320 * time.Millisecond)
					frame := []byte{0, 1, 'x'}
					switch mode {
					case "partial":
						frame = frame[:2]
					case "pulse":
						frame = []byte{0, 0}
					}
					if _, err := peer.Write(frame); err != nil {
						t.Fatal(err)
					}
					if mode == "delayed" {
						var b [1]byte
						if _, err := io.ReadFull(app, b[:]); err != nil || b[0] != 'x' {
							t.Fatalf("initial data %q: %v", b, err)
						}
					}
					start = time.Now()
					want = 250 * time.Millisecond
				}
				if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(start) != want {
					t.Fatalf("closed in %v, want %v: %v", time.Since(start), want, err)
				}
			})
		})
	}
}

// Close between the header and body. Only a peer failure should be
// attributed to the wire when running with HBX_DIAGNOSTICS=1.
func TestPayloadReadCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, localCancel := range []bool{true, false} {
			ctx, cancel := context.WithCancel(diag.Flow(t.Context()))
			wire, peer := net.Pipe()
			local, app := net.Pipe()
			done := make(chan struct{})
			go func() { defer close(done); bridgeStream(ctx, wire, local) }()
			if _, err := peer.Write([]byte{0, 1}); err != nil {
				cancel()
				t.Fatal(err)
			}
			synctest.Wait()
			start := time.Now()
			if localCancel {
				cancel()
			}
			peer.Close()
			<-done
			cancel()
			app.Close()
			if time.Since(start) != 0 {
				t.Fatal("partial payload survived cancellation or EOF")
			}
			if diag.Enabled() {
				var buf bytes.Buffer
				diag.Flush(&buf)
				var dump struct {
					Recent []struct {
						Flow  uint64
						Stage string
					}
				}
				if json.Unmarshal(buf.Bytes(), &dump) != nil || len(dump.Recent) == 0 {
					t.Fatal("missing diagnostics")
				}
				last := dump.Recent[len(dump.Recent)-1]
				found := false
				for _, e := range dump.Recent {
					if e.Flow == last.Flow && e.Stage == "wire_read" {
						found = true
					}
				}
				if last.Stage != "stream_close" || found == localCancel {
					t.Fatalf("local cancel=%v, wire failure=%v", localCancel, found)
				}
			}
		}
	})
}

func TestCreatorOfflinePOSTDrainsBeforeClose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer server.Close()
		rejectCreator(server, ErrCreatorOffline)
	}()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	req, err := http.NewRequest("POST", "http://origin.example/", bytes.NewReader(make([]byte, 64*1024)))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.WriteProxy(client); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 503 || resp.Header.Get("X-HBX-Egress-Error") != "creator_daemon_offline" ||
		len(body) == 0 || int64(len(body)) != resp.ContentLength {
		t.Fatalf("incomplete offline response: %s %v", resp.Status, err)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("expected clean EOF after response, got %v", err)
	}
}

func TestCreatorOfflineSOCKSReadsFragmentedGreeting(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		rejectCreator(server, ErrCreatorOffline)
	}()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	for _, fragment := range [][]byte{{5}, {2}, {0, 2}} {
		if _, err := client.Write(fragment); err != nil {
			t.Fatal(err)
		}
	}
	if reply, err := io.ReadAll(client); err != nil || !bytes.Equal(reply, []byte{5, 0xff}) {
		t.Fatalf("SOCKS reply %x: %v", reply, err)
	}
}

func TestCreatorProxyDiagnostics(t *testing.T) {
	for _, request := range []string{"GET http://origin.example/ HTTP/1.1\r\nHost: origin.example\r\n\r\n", "CONNECT origin.example:443 HTTP/1.1\r\nHost: origin.example:443\r\n\r\n"} {
		for _, tc := range []struct {
			status int
			code   string
			cause  error
		}{
			{503, "creator_daemon_offline", ErrCreatorOffline}, {503, "creator_daemon_unreachable", net.ErrClosed},
			{403, "egress_denied", ErrDenied}, {403, "egress_denied", nil}, {502, "upstream_dial_failed", nil},
		} {
			t.Run(request[:3]+"/"+tc.code, func(t *testing.T) {
				guest, compute := net.Pipe()
				defer guest.Close()
				_ = guest.SetDeadline(time.Now().Add(time.Second))
				dialer := new(localTestDialer)
				if tc.cause != nil {
					go func() { defer compute.Close(); rejectCreator(compute, tc.cause) }()
				} else {
					resolver := new(testResolver)
					resolver.set("origin.example", "8.8.8.8")
					cfg := Config{Policy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", ProxyPublicWeb: true}, Resolver: resolver, Dialer: dialer}
					if tc.status == 403 {
						cfg.DenyHosts = []string{"origin.example"}
					}
					wire, remote := net.Pipe()
					go bridgeStream(t.Context(), wire, compute)
					go serveStream(t.Context(), cfg, remote)
				}
				if _, err := io.WriteString(guest, request); err != nil {
					t.Fatal(err)
				}
				res, err := http.ReadResponse(bufio.NewReader(guest), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, err := io.ReadAll(res.Body)
				if err != nil || res.Proto != "HTTP/1.1" || res.StatusCode != tc.status || !res.Close || res.Header.Get("Content-Type") != "text/plain; charset=utf-8" || res.Header.Get("X-HBX-Egress-Error") != tc.code || len(body) == 0 || res.ContentLength != int64(len(body)) {
					t.Fatalf("bad response: %v %v %v", res.Status, res.Header, err)
				}
				if (tc.status == 502) != (dialer.count() > 0) {
					t.Fatal("unexpected upstream dial")
				}
			})
		}
	}
}
