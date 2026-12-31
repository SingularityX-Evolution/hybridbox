//go:build linux || darwin

package egress

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func putOperator(t *testing.T, p string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p+".tmp", b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(p+".tmp", p); err != nil {
		t.Fatal(err)
	}
}

// Documentation prefixes are deliberately denied. Derive stable synthetic
// answers for the in-memory transport without pinning real DNS services.
func operatorTestAddr(name string) netip.Addr {
	sum := sha256.Sum256([]byte(name + ".example"))
	return netip.AddrFrom4([4]byte(sum[:4]))
}

func localFixture(t *testing.T) (*Daemon, observation, string) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proof, anchor := filepath.Join(dir, "proof"), filepath.Join(dir, "anchor")
	id := "loc-stage"
	a := localAnchor{Endpoint: id, Exit: operatorTestAddr("exit").String(), DNS: operatorTestAddr("resolver").String()}
	putOperator(t, anchor, a)
	d := &Daemon{Managed: true, NodeID: "relay"}
	if err := d.ConfigureLocality(id+"="+net.JoinHostPort("127.0.0.1", "3128"), proof, anchor); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	o := observation{"MY", id, 7, true, a.Exit, now, now + 600}
	putOperator(t, proof, o)
	return d, o, proof
}
func TestOperatorProofFile(t *testing.T) {
	d, o, path := localFixture(t)
	check := func() bool { _, err := d.LocalityProbe(t.Context(), o.Endpoint, 7); return err == nil }
	if !check() {
		t.Fatal("valid proof refused")
	}
	for _, change := range []func(*observation){
		func(x *observation) { x.Exit = "changed" }, func(x *observation) { x.Expires = x.Observed }, func(x *observation) { x.Expires += 5000 }, func(x *observation) { x.Generation++ }, func(x *observation) { x.Endpoint = "loc-other" }, func(x *observation) { x.DoH = false }, func(x *observation) { x.Observed += 10000 },
	} {
		v := o
		change(&v)
		putOperator(t, path, v)
		if check() {
			t.Fatal("bad proof accepted")
		}
	}
	putOperator(t, path, o)
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if check() {
		t.Fatal("writable proof")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if check() {
		t.Fatal("symlink")
	}
	os.Remove(path)
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	c := make(chan bool, 1)
	go func() { c <- check() }()
	select {
	case ok := <-c:
		if ok {
			t.Fatal("fifo accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("fifo blocked")
	}
	os.Remove(path)
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", 4096)), 0600); err != nil {
		t.Fatal(err)
	}
	if check() {
		t.Fatal("oversize proof")
	}
}
func TestOperatorFence(t *testing.T) {
	for _, fault := range []string{"exit-change", "wrong-country", "expired", "generation", "doh", "withdraw"} {
		t.Run(fault, func(t *testing.T) {
			d, o, path := localFixture(t)
			p := protocol.LocalityProfile{ID: "example", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			if err := guardLocality(ctx, cancel, a, p, o.Endpoint, 7, d.LocalityProbe); err != nil {
				t.Fatal(err)
			}
			go a.Write([]byte("a"))
			var buf [1]byte
			b.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := b.Read(buf[:]); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			switch fault {
			case "exit-change":
				o.Exit = operatorTestAddr("public").String()
			case "wrong-country":
				o.Country = "SG"
			case "expired":
				o.Expires = start.UnixMilli()
			case "generation":
				o.Generation++
			case "doh":
				o.DoH = false
			}
			if fault == "withdraw" {
				os.Remove(path)
			} else {
				putOperator(t, path, o)
			}
			if _, err := b.Read(buf[:]); err == nil || ctx.Err() == nil || time.Since(start) >= time.Second {
				t.Fatal("stream not fenced")
			}
			t.Logf("cut_ms=%.3f", float64(time.Since(start))/1e6)
		})
	}
}

type refusingDialer struct{ calls int }

func (d *refusingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls++
	return nil, errUnavailable
}
func TestOperatorSSRF(t *testing.T) {
	d, _, _ := localFixture(t)
	r := d.local
	if _, e := ManagedUpstream([]byte("https://"+r.address), false); e == nil {
		t.Fatal("API loopback admitted")
	}
	for _, addr := range []string{"localhost:9999", "127.0.0.1:22", "10.0.0.1:2345", "[::1]:8080", "proxy.test:8080", "/tmp/route", "127.0.0.1:3128/path"} {
		if _, _, e := localAddress("loc-stage=" + addr); e == nil {
			t.Fatal("bad target admitted")
		}
	}
	p := protocol.LocalityProfile{ID: "example", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	n := protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, ProxyPublicWeb: true, EgressNodeID: p.EgressNodeID, EgressProfileID: p.EgressProfileID}
	dial := new(refusingDialer)
	s := Server{cfg: Config{localityVerified: true, Policy: &n, Upstream: r.upstream(), Dialer: dial, ConnectTimeout: time.Second, DenyHosts: []string{"admin.example"}}, localAddresses: interfaceAddresses}
	for _, dest := range []string{"127.0.0.1:443", "10.0.0.1:443", "[::1]:443", "localhost:443", "server.local:443", "x.internal:443", "admin.example:443", "example.com:80", "127.1:443", "0x7f000001:443", "public.example:444", "guest:443", "169.254.169.254:443"} {
		if _, e := s.dial(t.Context(), "tcp", dest); e == nil || dial.calls != 0 {
			t.Fatal("prohibited target dialed")
		}
	}
	if _, e := s.dial(t.Context(), "tcp", "valid.example:443"); e == nil || dial.calls != 1 {
		t.Fatal("expected exactly one resolver tunnel dial without fallback")
	}
	name := dnsmessage.MustNewName("valid.example.")
	rr := func(a [4]byte) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: a}}
	}
	a := rr(operatorTestAddr("public").As4())
	if _, e := checkedAnswers(name, []dnsmessage.Resource{a}); e != nil {
		t.Fatal(e)
	}
	for _, ip := range [][4]byte{{127, 0, 0, 1}, {192, 168, 1, 2}, {10, 0, 0, 1}, {169, 254, 169, 254}} {
		if _, e := checkedAnswers(name, []dnsmessage.Resource{a, rr(ip)}); e == nil {
			t.Fatal("mixed private answer accepted")
		}
	}
}

type fakeLocalControl struct{ m ProfileRequest }

func (f fakeLocalControl) Do(_ context.Context, _, _ string, _ any, out any, _ string) error {
	*out.(*ProfileRequest) = f.m
	return nil
}
func TestOperatorMaterialScope(t *testing.T) {
	d, o, _ := localFixture(t)
	p := protocol.LocalityProfile{EgressNodeID: d.NodeID}
	d.Control = fakeLocalControl{ProfileRequest{LogicalID: o.Endpoint}}
	u, e := d.upstreamForPolicy(t.Context(), CheckRequest{}, nil, &p)
	if e != nil || u == nil || u.proofEndpoint() != o.Endpoint || !strictEndpoint(&p, u, d.Endpoints) {
		t.Fatal("bound local upstream refused")
	}
	if _, e = d.upstream(t.Context(), CheckRequest{}, nil); e == nil {
		t.Fatal("unscoped upstream")
	}
	for _, bad := range []ProfileRequest{{LogicalID: "loc-other"}, {LogicalID: o.Endpoint, URL: SecretURL("file:///run/no")}, {}} {
		d.Control = fakeLocalControl{bad}
		if _, e = d.upstreamForPolicy(t.Context(), CheckRequest{}, nil, &p); e == nil {
			t.Fatal("untrusted mapping accepted")
		}
	}
}
func TestOperatorStalledRenewal(t *testing.T) {
	d, o, path := localFixture(t)
	o.Expires = o.Observed + 300
	putOperator(t, path, o)
	p := protocol.LocalityProfile{ID: "example", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	called := make(chan struct{}, 1)
	probe := func(c context.Context, id string, gen int64) (LocalityProof, error) {
		select {
		case called <- struct{}{}:
			return d.LocalityProbe(c, id, gen)
		default:
			<-c.Done()
			return LocalityProof{}, c.Err()
		}
	}
	start := time.Now()
	if err := guardLocality(ctx, cancel, a, p, o.Endpoint, 7, probe); err != nil {
		t.Fatal(err)
	}
	b.SetReadDeadline(start.Add(time.Second))
	var v [1]byte
	if _, err := b.Read(v[:]); err == nil || ctx.Err() == nil || time.Since(start) > 450*time.Millisecond {
		t.Fatal("proof deadline extended by stalled reader")
	}
	t.Logf("cut_ms=%.3f", float64(time.Since(start))/1e6)
}
