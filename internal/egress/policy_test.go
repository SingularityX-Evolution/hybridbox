package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type testResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	calls   map[string]int
	failure map[string]error
}

func (r *testResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[host]++
	if e := r.failure[host]; e != nil {
		return nil, e
	}
	return append([]netip.Addr(nil), r.answers[host]...), nil
}
func (r *testResolver) set(host string, ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.answers == nil {
		r.answers = map[string][]netip.Addr{}
	}
	r.answers[host] = addrs(ips...)
}
func addrs(values ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range values {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}
func policyServer(t *testing.T, r Resolver, hosts []string) *Server {
	t.Helper()
	cfg, e := normalize(Config{Resolver: r, DenyHosts: hosts})
	if e != nil {
		t.Fatal(e)
	}
	return &Server{cfg: cfg, connections: map[*trackedConn]struct{}{}, localAddresses: func() ([]netip.Addr, error) { return nil, nil }}
}

func TestOnlyPublicNonTransitionAddressesAreEligible(t *testing.T) {
	denied := []string{"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.169.254", "169.254.170.2", "172.16.0.1", "172.31.255.255", "192.0.0.9", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.1", "192.168.1.1", "192.175.48.1", "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "168.63.129.16", "::", "::1", "::127.0.0.1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "64:ff9b::a00:1", "64:ff9b:1::c0a8:1", "100::1", "2001::1", "2001:2::1", "2001:20::1", "2001:db8::1", "2002:7f00:1::1", "2620:4f:8000::1", "3fff::1", "fc00::1", "fd00::1", "fe80::1", "fe80::1%en0", "fec0::1", "ff02::1"}
	for _, raw := range denied {
		if publicAddress(netip.MustParseAddr(raw)) {
			t.Errorf("accepted special/private address %s", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "93.184.215.14", "100.128.0.1", "172.32.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4009:80a::200e"} {
		if !publicAddress(netip.MustParseAddr(raw)) {
			t.Errorf("rejected public address %s", raw)
		}
	}
}
func TestDNSMixedPrivateAnswerAndRebindingFailClosed(t *testing.T) {
	resolver := &testResolver{}
	resolver.set("public.example.com", "8.8.8.8")
	server := policyServer(t, resolver, nil)
	if _, e := server.target(context.Background(), "public.example.com"); e != nil {
		t.Fatal(e)
	}
	resolver.set("public.example.com", "8.8.8.8", "127.0.0.1")
	if _, e := server.target(context.Background(), "public.example.com"); reasonFor(e) != "address_denied" {
		t.Fatalf("mixed DNS answer permitted: %v", e)
	}
	resolver.set("public.example.com", "10.0.0.1")
	if _, e := server.target(context.Background(), "public.example.com"); reasonFor(e) != "address_denied" {
		t.Fatalf("DNS rebinding permitted: %v", e)
	}
	if resolver.calls["public.example.com"] != 3 {
		t.Fatal("target DNS was cached across connections")
	}
}
func TestProtectedHostAliasesAndLiteralIPsAreBlocked(t *testing.T) {
	resolver := &testResolver{}
	resolver.set("host.example.com", "1.1.1.1")
	resolver.set("alias.example.com", "1.1.1.1")
	resolver.set("public.example.com", "8.8.8.8")
	server := policyServer(t, resolver, []string{"host.example.com"})
	for _, target := range []string{"host.example.com", "child.host.example.com", "alias.example.com", "1.1.1.1"} {
		if _, e := server.target(context.Background(), target); reasonFor(e) != "host_denied" {
			t.Errorf("protected target %s: %v", target, e)
		}
	}
	if _, e := server.target(context.Background(), "public.example.com"); e != nil {
		t.Fatal(e)
	}
	resolver.mu.Lock()
	resolver.failure = map[string]error{"host.example.com": errors.New("not found")}
	resolver.mu.Unlock()
	if _, e := server.target(context.Background(), "public.example.com"); reasonFor(e) != "host_identity_unavailable" {
		t.Fatalf("protected DNS failure was ignored: %v", e)
	}
}
func TestHostInterfacesAndConfiguredPrefixesRemainDenied(t *testing.T) {
	resolver := &testResolver{}
	server := policyServer(t, resolver, nil)
	server.localAddresses = func() ([]netip.Addr, error) { return addrs("8.8.8.8"), nil }
	if _, e := server.target(context.Background(), "8.8.8.8"); reasonFor(e) != "host_denied" {
		t.Fatal(e)
	}
	server.cfg.DenyPrefixes = prefixes("1.1.1.0/24")
	if _, e := server.target(context.Background(), "1.1.1.1"); reasonFor(e) != "address_denied" {
		t.Fatal(e)
	}
	server.localAddresses = func() ([]netip.Addr, error) { return nil, errors.New("interfaces unavailable") }
	if _, e := server.target(context.Background(), "9.9.9.9"); reasonFor(e) != "host_identity_unavailable" {
		t.Fatal(e)
	}
}
func TestReservedNamesAndAmbiguousAuthorities(t *testing.T) {
	server := policyServer(t, &testResolver{}, nil)
	for _, host := range []string{"localhost", "machine.local", "host.lima.internal", "metadata.google.internal", "foo.localhost", "router.home.arpa"} {
		if _, e := server.target(context.Background(), host); reasonFor(e) != "host_denied" {
			t.Errorf("%s: %v", host, e)
		}
	}
	for _, raw := range []string{"127.0.0.1:22", "public.example.com:080", "public.example.com:0", "public.example.com:", "public.example.com:65536", "user:pass@public.example.com:80", "2130706433:80", "0177.0.0.1:80", "0x7f000001:80", "[fe80::1%en0]:443", "public.example.com:80/path", "public.example.com\r\n:80"} {
		if _, _, e := parseAuthority(raw, ""); e == nil {
			t.Errorf("ambiguous target accepted %q", raw)
		}
	}
	host, port, e := parseAuthority("PUBLIC.EXAMPLE.COM.:443", "")
	if e != nil || host != "public.example.com" || port != "443" {
		t.Fatalf("hostname normalization failed: %s %s %v", host, port, e)
	}
}

type resolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

type dialerFunc func(context.Context, string, string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}
func TestResolutionDeadlinePreventsDial(t *testing.T) {
	server := policyServer(t, resolverFunc(func(ctx context.Context, _, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() }), nil)
	server.cfg.ConnectTimeout = 20 * time.Millisecond
	server.cfg.Dialer = dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed after unresolved policy")
		return nil, errors.New("unexpected")
	})
	start := time.Now()
	if _, e := server.dial(context.Background(), "tcp", "public.example.com:80"); e == nil {
		t.Fatal("resolution timeout accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("resolution ignored deadline")
	}
}
