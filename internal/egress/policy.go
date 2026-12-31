// Package egress exposes a bounded HTTP proxy for an already-authorized VM
// transport. It never binds a public listener or supplies host credentials.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type policyError struct{ reason string }

func (e *policyError) Error() string { return e.reason }
func denied(reason string) error     { return &policyError{reason: reason} }

// Global unicast alone includes private, documentation and transition ranges.
// These exclusions intentionally also reject globally reachable special-purpose
// blocks, rather than assuming an exception is safe for a guest proxy.
var forbiddenPrefixes = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4", "168.63.129.16/32",
	"::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20",
	"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)
var ipv6Global = netip.MustParsePrefix("2000::/3")
var localNames = []string{"localhost", "local", "localdomain", "internal", "home.arpa", "invalid", "lan", "metadata.azure.com", "metadata.tencentyun.com"}

func prefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

func publicAddress(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.Is6() && !ipv6Global.Contains(ip) {
		return false
	}
	for _, p := range forbiddenPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func hostname(raw string) (string, error) {
	if raw == "" || len(raw) > 254 || strings.ContainsAny(raw, "%/@?#\\ \t\r\n\x00") {
		return "", denied("invalid_target")
	}
	raw = strings.ToLower(strings.TrimSuffix(raw, "."))
	if ip, e := netip.ParseAddr(raw); e == nil {
		return ip.String(), nil
	}
	// Avoid legacy integer/octal/hex IP interpretation in downstream resolvers.
	if strings.Contains(raw, ":") || strings.HasPrefix(raw, "0x") {
		return "", denied("invalid_target")
	}
	numeric := true
	for _, r := range raw {
		if (r < '0' || r > '9') && r != '.' {
			numeric = false
		}
	}
	if numeric {
		return "", denied("invalid_target")
	}
	for _, label := range strings.Split(raw, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", denied("invalid_target")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", denied("invalid_target")
			}
		}
	}
	return raw, nil
}
func domainMatches(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}
func localName(host string) bool {
	for _, name := range localNames {
		if domainMatches(host, name) {
			return true
		}
	}
	return false
}
func parseAuthority(raw, defaultPort string) (string, string, error) {
	return parsePolicyAuthority(raw, defaultPort, false)
}

func (s *Server) authority(raw, defaultPort string) (string, string, error) {
	if s.cfg.Policy == nil {
		return parseAuthority(raw, defaultPort)
	}
	return parsePolicyAuthority(raw, defaultPort, true)
}

func parsePolicyAuthority(raw, defaultPort string, customPort bool) (string, string, error) {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t /@?#\\\x00") {
		return "", "", denied("invalid_target")
	}
	host, port, e := net.SplitHostPort(raw)
	if e != nil {
		if defaultPort == "" {
			return "", "", denied("invalid_target")
		}
		// An unbracketed IPv6 literal must not be mistaken for host:port.
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		} else if strings.Contains(raw, ":") {
			return "", "", denied("invalid_target")
		} else {
			host = raw
		}
		port = defaultPort
	}
	normalized, e := hostname(host)
	if e != nil {
		return "", "", e
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 || strconv.FormatUint(number, 10) != port || (!customPort && port != "80" && port != "443") {
		return "", "", denied("port_denied")
	}
	return normalized, port, nil
}
func interfaceAddresses() ([]netip.Addr, error) {
	list, e := net.InterfaceAddrs()
	if e != nil {
		return nil, e
	}
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		prefix, e := netip.ParsePrefix(a.String())
		if e != nil {
			return nil, errors.New("cannot verify host interface addresses")
		}
		out = append(out, prefix.Addr().Unmap())
	}
	return out, nil
}
func (s *Server) resolved(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, e := netip.ParseAddr(host); e == nil {
		return []netip.Addr{ip}, nil
	}
	ips, e := s.cfg.Resolver.LookupNetIP(ctx, "ip", host)
	if e != nil || len(ips) == 0 || len(ips) > 64 {
		return nil, denied("dns_unavailable")
	}
	for _, ip := range ips {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, denied("dns_unavailable")
		}
	}
	return ips, nil
}
func (s *Server) target(ctx context.Context, host string) ([]netip.Addr, error) {
	return s.targetPort(ctx, host, "")
}

func exactEndpoint(p *protocol.NetworkPolicy, host, port string) bool {
	if p == nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, ep := range p.L4Allowlist {
		if addr == netip.MustParseAddr(ep.Address) && strconv.Itoa(ep.Port) == port {
			return true
		}
	}
	return false
}

func (s *Server) targetPort(ctx context.Context, host, port string) ([]netip.Addr, error) {
	if localName(host) {
		return nil, denied("host_denied")
	}
	for _, name := range s.cfg.DenyHosts {
		if domainMatches(host, name) {
			return nil, denied("host_denied")
		}
	}
	exact := exactEndpoint(s.cfg.Policy, host, port)
	if s.cfg.Policy != nil && !exact && (!(s.cfg.Policy.AllowPublicInternet || (s.cfg.Policy.EgressMode.Tunnel() && s.cfg.Policy.ProxyPublicWeb)) || port != "80" && port != "443") {
		return nil, denied("endpoint_denied")
	}
	// CONNECT and SOCKS expose no authenticated DNS answer. Apply all name
	// and literal restrictions here. A remote resolver must enforce public-only
	// destination ACLs after resolution (including aliases and rebinding).
	if s.cfg.Upstream != nil {
		if domainMatches(host, s.cfg.Upstream.host) {
			return nil, denied("host_denied")
		}
		if _, err := netip.ParseAddr(host); err != nil {
			if !strings.Contains(host, ".") {
				return nil, denied("host_denied")
			}
			for _, label := range strings.Split(host, ".") {
				if strings.HasPrefix(label, "0x") {
					return nil, denied("invalid_target")
				}
			}
			return nil, nil
		}
	}
	blocked := map[netip.Addr]bool{}
	local, e := s.localAddresses()
	if e != nil {
		return nil, denied("host_identity_unavailable")
	}
	for _, ip := range local {
		blocked[ip.Unmap()] = true
	}
	// Resolve protected hostnames too, so a literal IP or DNS alias cannot
	// bypass a hostname denial. No stale-success cache survives a DNS error.
	for _, name := range s.cfg.DenyHosts {
		if localName(name) {
			continue
		}
		if s.cfg.Upstream != nil {
			if ip, err := netip.ParseAddr(name); err == nil {
				blocked[ip.Unmap()] = true
			}
			continue
		}
		ips, e := s.resolved(ctx, name)
		if e != nil {
			return nil, denied("host_identity_unavailable")
		}
		for _, ip := range ips {
			blocked[ip.Unmap()] = true
		}
	}
	ips, e := s.resolved(ctx, host)
	if e != nil {
		return nil, e
	}
	for _, ip := range ips {
		if !publicAddress(ip) && (!exact || s.cfg.Upstream != nil || (s.cfg.Policy != nil && s.cfg.Policy.EgressMode.Tunnel())) {
			return nil, denied("address_denied")
		}
		if blocked[ip.Unmap()] {
			return nil, denied("host_denied")
		}
		for _, p := range s.cfg.DenyPrefixes {
			if p.Contains(ip) {
				return nil, denied("address_denied")
			}
		}
	}
	return ips, nil
}
func (s *Server) dial(ctx context.Context, network, address string) (_ net.Conn, failure error) {
	if u := s.cfg.Upstream; u != nil && u.local != nil && (s.cfg.Policy == nil || s.cfg.Policy.Locality == nil) {
		return nil, errUnavailable
	}
	if n := s.cfg.Policy; n != nil && n.Locality != nil {
		if !s.cfg.localityVerified || n.Locality.Check(n) != nil || s.cfg.Upstream == nil || (s.cfg.Upstream.kind != "https" && s.cfg.Upstream.local == nil) {
			return nil, errUnavailable
		}
		h, port, err := net.SplitHostPort(address)
		if err != nil || port != "443" || net.ParseIP(h) != nil {
			return nil, errUnavailable
		}
	}
	start := time.Now()
	defer func() { diag.Record(ctx, "target_dial", start, failure, 0) }()
	if network != "tcp" {
		return nil, denied("protocol_denied")
	}
	host, port, e := s.authority(address, "")
	if e != nil {
		return nil, e
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.ConnectTimeout)
	defer cancel()
	// net/http may detach a pooled dial from the request context. Revocation
	// still owns the pending handshake until the connection enters track().
	if s.ctx != nil {
		stop := context.AfterFunc(s.ctx, cancel)
		defer stop()
	}
	var ips []netip.Addr
	if s.cfg.Policy == nil {
		ips, e = s.target(dialCtx, host)
	} else {
		ips, e = s.targetPort(dialCtx, host, port)
	}
	if e != nil {
		return nil, e
	}
	if u := s.cfg.Upstream; u != nil {
		if u.local != nil {
			if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") {
				return nil, errUnavailable
			}
			resolved, err := u.local.lookup(dialCtx, s.cfg.Dialer, host)
			if err != nil || len(resolved) == 0 {
				return nil, errUnavailable
			}
			for _, a := range resolved {
				if _, err := s.targetPort(dialCtx, a.String(), port); err != nil {
					return nil, errUnavailable
				}
			}
			host = resolved[0].String()
		}
		conn, err := u.dial(dialCtx, s.cfg.Dialer, host, port)
		if err != nil {
			return nil, errDialFailed
		}
		return s.track(captureResponseHeaders(ctx, conn), false), nil
	}
	var last error
	for _, ip := range ips {
		// The dialer receives a numeric, checked IP, never a hostname. Its
		// network is fixed to the checked family, avoiding a second DNS lookup.
		family := "tcp4"
		if ip.Is6() {
			family = "tcp6"
		}
		conn, e := s.cfg.Dialer.DialContext(dialCtx, family, net.JoinHostPort(ip.String(), port))
		if e != nil {
			last = e
			continue
		}
		actual, e := netip.ParseAddrPort(conn.RemoteAddr().String())
		expectedPort, _ := strconv.Atoi(port)
		if e != nil || actual.Addr().Unmap() != ip.Unmap() || int(actual.Port()) != expectedPort {
			conn.Close()
			return nil, denied("dial_target_mismatch")
		}
		return s.track(captureResponseHeaders(ctx, conn), false), nil
	}
	if last != nil {
		return nil, fmt.Errorf("public connection failed: %w", errDialFailed)
	}
	return nil, errDialFailed
}

var errDialFailed = errors.New("dial_failed")
