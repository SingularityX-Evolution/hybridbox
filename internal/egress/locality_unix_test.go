//go:build unix

package egress

import (
	"bytes"
	"context"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestLocalityFence(t *testing.T) {
	p := protocol.LocalityProfile{ID: "profile", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "en_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	n := protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, ProxyPublicWeb: true, EgressNodeID: p.EgressNodeID, EgressProfileID: p.EgressProfileID}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []protocol.EgressMode{"direct", "host", "creator", "disabled"} {
		v := n
		v.EgressMode = mode
		if v.Validate() == nil {
			t.Fatal("mode accepted")
		}
	}
	v := n
	v.PreferVsock = true
	if v.Validate() == nil {
		t.Fatal("vsock accepted")
	}
	if strictEndpoint(&p, &Upstream{kind: "https", address: net.JoinHostPort(net.IPv6loopback.String(), "443")}, []string{net.JoinHostPort(net.IPv6loopback.String(), "443")}) || strictEndpoint(&p, &Upstream{kind: "https", address: "bad:443"}, nil) {
		t.Fatal("endpoint accepted")
	}
	for _, u := range []*Upstream{nil, {kind: "https", address: "bad:443"}} {
		server := Server{cfg: Config{Policy: &n, Upstream: u}}
		if _, err := server.dial(t.Context(), "tcp", "echo.test:443"); err == nil {
			t.Fatal("unverified route admitted")
		}
	}
	for _, fault := range []string{"country", "disconnect", "timeout", "stale", "freeze", "dns"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var broken atomic.Bool
			// Independent gate watches a separate, stoppable proof worker.
			worker := exec.Command("sh", "-c", "while read line; do echo MY; done")
			input, _ := worker.StdinPipe()
			output, _ := worker.StdoutPipe()
			if err := worker.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { worker.Process.Kill(); worker.Wait() }()
			question := dnsmessage.Question{Name: dnsmessage.MustNewName("echo.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
			query := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{question}}
			packed, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if broken.Load() && fault == "dns" {
					w.WriteHeader(503)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || r.Header.Get("Content-Type") != "application/dns-message" || !bytes.Equal(body, packed) {
					w.WriteHeader(400)
					return
				}
				msg := query
				msg.Response = true
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
				reply, err := msg.Pack()
				if err != nil {
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(reply)
			}))
			defer doh.Close()
			echo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if broken.Load() {
					switch fault {
					case "timeout":
						<-r.Context().Done()
						return
					case "country":
						io.WriteString(w, "GB")
						return
					case "stale":
						time.Sleep(80 * time.Millisecond)
						w.Header().Set("Old", "yes")
					}
				}
				io.WriteString(w, "MY")
			}))
			defer echo.Close()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if broken.Load() && fault == "disconnect" {
					panic(http.ErrAbortHandler)
				}
				for _, s := range []*httptest.Server{doh, echo} {
					req, _ := http.NewRequestWithContext(r.Context(), "GET", s.URL, nil)
					if s == doh {
						req, _ = http.NewRequestWithContext(r.Context(), "POST", s.URL+"/dns-query", bytes.NewReader(packed))
						req.Header.Set("Content-Type", "application/dns-message")
					}
					resp, e := s.Client().Do(req)
					if e != nil {
						w.WriteHeader(502)
						return
					}
					defer resp.Body.Close()
					if resp.StatusCode != 200 {
						w.WriteHeader(502)
						return
					}
					if s == doh {
						var msg dnsmessage.Message
						data, err := io.ReadAll(resp.Body)
						if err != nil || resp.Header.Get("Content-Type") != "application/dns-message" || msg.Unpack(data) != nil || !msg.Response || msg.ID != query.ID || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Questions) != 1 || msg.Questions[0] != question || len(msg.Answers) != 1 || msg.Answers[0].Header.Type != dnsmessage.TypeA {
							w.WriteHeader(502)
							return
						}
					}
					if s == echo {
						w.Header().Set("Old", resp.Header.Get("Old"))
						io.Copy(w, resp.Body)
					}
				}
			}))
			defer proxy.Close()
			probe := func(c context.Context, ep string, g int64) (LocalityProof, error) {
				input.Write([]byte("check\n"))
				var answer [3]byte
				if _, e := io.ReadFull(output, answer[:]); e != nil {
					return LocalityProof{}, e
				}
				req, _ := http.NewRequestWithContext(c, "GET", proxy.URL, nil)
				r, e := proxy.Client().Do(req)
				if e != nil {
					return LocalityProof{}, e
				}
				defer r.Body.Close()
				data, e := io.ReadAll(r.Body)
				if r.Header.Get("Old") != "" {
					g--
				}
				return LocalityProof{Country: string(data), Endpoint: ep, Generation: g, RemoteDoH: r.StatusCode == 200}, e
			}
			a, b := net.Pipe()
			defer b.Close()
			if err := guardLocality(ctx, cancel, a, p, "approved", 5, probe); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			broken.Store(true)
			if fault == "freeze" {
				if e := worker.Process.Signal(syscall.SIGSTOP); e != nil {
					t.Fatal(e)
				}
			}
			b.SetReadDeadline(start.Add(time.Second))
			_, err = b.Read(make([]byte, 1))
			elapsed := time.Since(start)
			if ctx.Err() == nil {
				t.Fatal("stream still active after EOF")
			}
			if err != io.EOF || elapsed >= time.Second {
				t.Fatalf("deadline: %v %s", err, elapsed)
			}
			t.Logf("cutoff %s %.3f ms", fault, float64(elapsed)/1e6)
		})
	}
}

func TestLocalityFrozenRelay(t *testing.T) {
	conn := func(f *os.File) net.Conn {
		c, e := net.FileConn(f)
		f.Close()
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	local, guest := net.Pipe()
	defer guest.Close()
	if os.Getenv("HBX_TEST_FROZEN_RELAY") == "1" {
		wire := conn(os.NewFile(3, "wire"))
		go func() { guest.Write([]byte("ready")) }()
		bridgeStream(t.Context(), wire, local)
		return
	}
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if e != nil {
		t.Fatal(e)
	}
	wire := conn(os.NewFile(uintptr(pair[0]), "wire"))
	remote := os.NewFile(uintptr(pair[1]), "remote")
	cmd := exec.Command(os.Args[0], "-test.run=^TestLocalityFrozenRelay$")
	cmd.Env = append(os.Environ(), "HBX_TEST_FROZEN_RELAY=1")
	cmd.ExtraFiles = []*os.File{remote}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	remote.Close()
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	go bridgeStream(t.Context(), wire, local)
	guest.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [5]byte
	if _, e = io.ReadFull(guest, b[:]); e != nil || string(b[:]) != "ready" {
		t.Fatal("relay did not start")
	}
	start := time.Now()
	if e = cmd.Process.Signal(syscall.SIGSTOP); e != nil {
		t.Fatal(e)
	}
	guest.SetReadDeadline(start.Add(time.Second))
	_, e = guest.Read(b[:])
	elapsed := time.Since(start)
	if e != io.EOF || elapsed >= time.Second {
		t.Fatalf("deadline: %v %s", e, elapsed)
	}
	t.Logf("cutoff relay-stop %.3f ms", float64(elapsed)/1e6)
}

// Model a delayed context timer: the deadline passed but Done has not fired.
type expiredProbeClock struct{ context.Context }

func (expiredProbeClock) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }
func TestLocalityExpiredProof(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	p := protocol.LocalityProfile{ID: "locked", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	probe := func(context.Context, string, int64) (LocalityProof, error) {
		return LocalityProof{Country: p.Country, Endpoint: "approved", Generation: 1, RemoteDoH: true}, nil
	}
	if guardLocality(expiredProbeClock{ctx}, cancel, a, p, "approved", 1, probe) == nil || ctx.Err() == nil {
		t.Fatal("expired proof admitted")
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("wire still open", err)
	}
}
