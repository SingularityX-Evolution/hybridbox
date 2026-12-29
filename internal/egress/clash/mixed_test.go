package clash

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
)

// Refuse any direct dial or target resolution by the guest-facing proxy.
type mixedOnly struct {
	endpoint string
	attempts atomic.Int32
	bypass   atomic.Bool
}

func (d *mixedOnly) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if address != d.endpoint {
		d.bypass.Store(true)
		return nil, net.ErrClosed
	}
	d.attempts.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (d *mixedOnly) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	d.bypass.Store(true)
	return nil, net.ErrClosed
}

// Model the mixed listener, including HTTP Basic and RFC 1929. Resolve only
// at this creator-side boundary, using a static DNS fixture with no network.
func mixedHandshake(c net.Conn, auth string) (*bufio.Reader, error) {
	r := bufio.NewReader(c)
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	invalid := errors.New("incorrect mixed proxy handshake")
	var target string
	if first[0] == 5 {
		take := func(n int) string {
			b := make([]byte, n)
			if _, err := io.ReadFull(r, b); err != nil {
				return ""
			}
			return string(b)
		}
		if take(3) != "\x05\x01\x02" {
			return nil, invalid
		}
		c.Write([]byte{5, 2})
		field := func() string {
			n, err := r.ReadByte()
			if err != nil {
				return ""
			}
			return take(int(n))
		}
		if take(1) != "\x01" || field()+":"+field() != auth {
			return nil, invalid
		}
		c.Write([]byte{1, 0})
		if take(4) != "\x05\x01\x00\x03" {
			return nil, invalid
		}
		target = field()
		if take(2) != "\x01\xbb" {
			return nil, invalid
		}
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	} else {
		req, err := http.ReadRequest(r)
		if err != nil || req.Method != "CONNECT" || req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)) || req.Header.Get("Authorization") != "" {
			return nil, invalid
		}
		target, _, err = net.SplitHostPort(req.Host)
		if err != nil {
			return nil, invalid
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	}
	dns := map[string]netip.Addr{"destination.example": netip.MustParseAddr("127.0.0.1")}
	if !dns[target].IsLoopback() {
		return nil, invalid
	}
	return r, nil
}

func TestSubscriptionMixedLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "token=private-feed" || r.Header.Get("User-Agent") != "hbx-subscription/1" {
			t.Error("subscription transport")
		}
		io.WriteString(w, "mode: direct\nrules: [DIRECT]\nproxies:\n - {type: socks5, server: 8.8.8.8, port: 443, username: fixture, password: provider-secret}\n")
	}))
	defer feed.Close()
	body, err := fetchWith(t.Context(), "https://feed.example/sub?token=private-feed", nil, func(http.RoundTripper) http.RoundTripper {
		return redirectTransport(func(r *http.Request) (*http.Response, error) {
			local := r.Clone(r.Context())
			local.URL.Host = feed.Listener.Addr().String()
			return feed.Client().Transport.RoundTrip(local)
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := rewrite(t.Context(), body, nil, port, "mixed-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cfg)
	var conf struct {
		Port    int      `json:"mixed-port"`
		Auth    []string `json:"authentication"`
		Mode    string
		Bind    string `json:"bind-address"`
		Proxies []struct{ Type, Password string }
	}
	if json.Unmarshal(cfg, &conf) != nil || conf.Bind != "127.0.0.1" || conf.Port != port || conf.Mode != "global" || len(conf.Proxies) != 1 || conf.Proxies[0].Password != "provider-secret" || len(conf.Auth) != 1 || conf.Auth[0] != "hbx:mixed-secret" || bytes.Contains(cfg, []byte("DIRECT")) {
		t.Fatal("unsafe generated configuration")
	}
	d := &mixedOnly{endpoint: net.JoinHostPort(conf.Bind, strconv.Itoa(conf.Port))}
	for _, scheme := range []string{"http", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			up, err := egress.ParseUpstream(scheme + "://" + conf.Auth[0] + "@" + d.endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer up.Clear()
			proxy, err := egress.Start(t.Context(), egress.Config{Upstream: up, Dialer: d, Resolver: d})
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			origin := make(chan net.Conn, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				r, err := mixedHandshake(c, conf.Auth[0])
				if err != nil {
					t.Error(err)
					c.Close()
					return
				}
				origin <- c
				_, _ = io.Copy(c, r)
			}()
			guest, err := net.DialTimeout("tcp", proxy.Addr(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer guest.Close()
			guest.SetDeadline(time.Now().Add(3 * time.Second))
			io.WriteString(guest, "CONNECT destination.example:443 HTTP/1.1\r\nHost: destination.example:443\r\n\r\nhello")
			br := bufio.NewReader(guest)
			resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
			if err != nil || resp.StatusCode != 200 || resp.Header.Get("Proxy-Authorization") != "" {
				t.Fatal("guest handshake")
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
				t.Fatal("unexpected payload or credential leakage")
			}
			socket := <-origin
			start := time.Now()
			socket.Close()
			guest.SetReadDeadline(start.Add(850 * time.Millisecond))
			if _, err := br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) >= 850*time.Millisecond {
				t.Fatal("upstream cutoff failed")
			}
			t.Logf("mixed upstream cutoff %v", time.Since(start))
			if scheme == "socks5h" {
				ln.Close()
				again, err := net.DialTimeout("tcp", proxy.Addr(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer again.Close()
				again.SetDeadline(time.Now().Add(time.Second))
				io.WriteString(again, "CONNECT destination.example:443 HTTP/1.1\r\nHost: destination.example:443\r\n\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(again), &http.Request{Method: "CONNECT"})
				if err != nil || resp.StatusCode == 200 {
					t.Fatal("closed proxy did not fail closed")
				}
				resp.Body.Close()
			}
		})
	}
	if d.bypass.Load() || d.attempts.Load() != 3 {
		t.Fatal("unexpected DNS or fallback")
	}
}
