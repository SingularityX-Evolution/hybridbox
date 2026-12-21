package egress

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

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
			policy := &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", AllowPublicInternet: true}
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
