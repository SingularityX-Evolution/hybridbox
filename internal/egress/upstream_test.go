package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpstreamSOCKSRemoteDNS(t *testing.T) {
	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan bool, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					done <- false
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				exchange := func(want, reply string) bool {
					data := make([]byte, len(want))
					if _, err := io.ReadFull(c, data); err != nil || string(data) != want {
						return false
					}
					_, err := io.WriteString(c, reply)
					return err == nil
				}
				done <- exchange("\x05\x01\x02", "\x05\x02") && exchange("\x01\x04user\x04pass", "\x01\x00") && exchange("\x05\x01\x00\x03\x12public.example.com\x01\xbb", "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00") && exchange("hello", "hello")
			}()
			u, err := ParseUpstream(scheme + "://user:pass@" + ln.Addr().String())
			if err != nil || u.Kind() != "socks5" {
				t.Fatal(err)
			}
			var calls atomic.Int32
			server, err := Start(t.Context(), Config{Upstream: u, Resolver: resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) { calls.Add(1); return nil, net.ErrClosed })})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			c, _ := tunnel(t, server)
			defer c.Close()
			if !<-done || calls.Load() != 0 {
				t.Fatal("wrong SOCKS exchange or local target lookup")
			}
		})
	}
}

func TestUpstreamHTTPAuthOnlyOnConnect(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.RequestURI != "origin.example:80" || r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" || r.Header.Get("Authorization") != "" {
			t.Error("incorrect upstream handshake")
			w.WriteHeader(403)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		origin, err := http.ReadRequest(rw.Reader)
		if err != nil || origin.RequestURI != "/resource" || origin.Header.Get("Proxy-Authorization") != "" || origin.Header.Get("X-Guest-Hop") != "" {
			t.Error("credential or hop header reached origin")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close, X-Test\r\nX-Test: hidden\r\nProxy-Authorization: hidden\r\n\r\nok")
	}))
	defer proxy.Close()
	u, err := ParseUpstream(strings.Replace(proxy.URL, "://", "://user:pass@", 1))
	if err != nil {
		t.Fatal(err)
	}
	server, err := Start(t.Context(), Config{Upstream: u, Resolver: &testResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	r, _ := http.NewRequest("GET", "http://origin.example/resource", nil)
	r.Header.Set("Proxy-Authorization", "Basic guest")
	r.Header.Set("Connection", "X-Guest-Hop")
	r.Header.Set("X-Guest-Hop", "hidden")
	resp, err := proxyClient(t, server, nil).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(data) != "ok" || resp.Header.Get("X-Test") != "" || resp.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("unexpected response or hop headers")
	}
}

func TestUpstreamFailuresDoNotLeakOrFallBack(t *testing.T) {
	for _, raw := range []string{"http://user:pass@%", "socks5://user:pass@localhost:0", "https://user:pass@proxy:9090/subscription?token=secret", "http://user:pass@proxy:80#secret", ""} {
		if _, err := ParseUpstream(raw); err != errInvalidProxy {
			t.Fatal("malformed upstream was accepted or reflected")
		}
	}
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "http://user:pass@proxy:8080 token=secret", 407)
	}))
	defer proxy.Close()
	u, err := ParseUpstream(strings.Replace(proxy.URL, "://", "://user:pass@", 1))
	if err != nil {
		t.Fatal(err)
	}
	audits := make(chan Event, 16)
	server, err := Start(t.Context(), Config{Upstream: u, Resolver: &testResolver{}, Audit: func(e Event) { audits <- e }})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cli := proxyClient(t, server, nil)
	for _, host := range []string{"127.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "169.254.169.254", "metadata.google.internal", "localhost", "10.1.2.3", "0177.0.0.1", "127.0.0x0.1", "2130706433", "foo.local", "singlelabel", "public.example.com"} {
		r, err := cli.Get("http://" + host + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		want := 403
		if host == "public.example.com" {
			want = 502
		}
		if r.StatusCode != want {
			t.Fatalf("%s status %d", host, r.StatusCode)
		}
		event, _ := json.Marshal(<-audits)
		for _, bad := range []string{"user:pass", "secret", "dXNlcjpwYXNz", "Proxy-Authorization"} {
			if bytes.Contains(event, []byte(bad)) || strings.Contains(string(body)+fmt.Sprintf("%v %#v", u, u), bad) {
				t.Fatal("leak to event, response or formatted value")
			}
		}
	}
	if hits.Load() != 1 {
		t.Fatal("unsafe destination reached proxy or request retried")
	}
}

func TestHTTPSUpstreamVerifiesCertificateBeforeAuth(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer proxy.Close()
	u, err := ParseUpstream(strings.Replace(proxy.URL, "://", "://user:pass@", 1))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := u.dial(ctx, &net.Dialer{}, "origin.example", "443"); err != errDialFailed || requests.Load() != 0 {
		t.Fatal("untrusted TLS proxy saw authentication")
	}
}

func TestUpstreamPreservesPipelinedBytes(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_, _ = http.ReadRequest(bufio.NewReader(b))
		_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\n\r\nfirst")
	}()
	_ = a.SetDeadline(time.Now().Add(time.Second))
	c, err := new(Upstream).connect(a, "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	var buf [5]byte
	if _, err = io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "first" {
		t.Fatal("lost bytes")
	}
}
