package egress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type SecretURL []byte

func (s SecretURL) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *SecretURL) UnmarshalJSON(data []byte) error {
	var raw string
	if json.Unmarshal(data, &raw) != nil || len(raw) > 4096 {
		return errInvalidProxy
	}
	clear(*s)
	*s = []byte(raw)
	return nil
}
func (SecretURL) String() string   { return "[redacted]" }
func (SecretURL) GoString() string { return "[redacted]" }

type ProfileRequest struct {
	LogicalID string    `json:"logical_id,omitempty"`
	URL       SecretURL `json:"url"`
}
type Profile struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	HostFingerprint string `json:"host_fingerprint"`
}

func (u *Upstream) Fingerprint() string {
	sum := sha256.Sum256([]byte(u.address))
	return hex.EncodeToString(sum[:8])
}
func (u *Upstream) InsecureAuth() bool { return u != nil && u.user != nil && u.kind != "https" }
func ManagedUpstream(raw []byte, allow bool) (*Upstream, error) {
	if len(raw) > 4096 {
		return nil, errInvalidProxy
	}
	u, err := ParseUpstream(string(raw))
	if err != nil || u == nil || u.InsecureAuth() && !allow {
		u.Clear()
		return nil, errInvalidProxy
	}
	_, port, _ := net.SplitHostPort(u.address)
	if !safeEndpoint(u.host, port) {
		u.Clear()
		return nil, errInvalidProxy
	}
	return u, nil
}
func safeEndpoint(host, port string) bool {
	switch port {
	case "22", "25", "53", "2375", "2376", "2379", "2380", "6443", "10250", "10255":
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return publicAddress(ip)
	}
	return strings.Contains(host, ".") && !localName(host)
}

// PinEndpoints validates every answer before allowing any connection.
func PinEndpoints(ctx context.Context, addr string, protected []string) ([]string, error) {
	return pinEndpoints(ctx, addr, protected, net.DefaultResolver)
}
func pinEndpoints(ctx context.Context, addr string, protected []string, resolver Resolver) ([]string, error) {
	host, port, err := parsePolicyAuthority(addr, "", true)
	if err != nil || !safeEndpoint(host, port) {
		return nil, errInvalidProxy
	}
	var deny []string
	for _, raw := range protected {
		name, err := hostname(strings.TrimPrefix(strings.TrimSpace(raw), "."))
		if err != nil {
			return nil, errInvalidProxy
		}
		deny = append(deny, name)
	}
	s := Server{cfg: Config{Resolver: resolver, DenyHosts: deny}, localAddresses: interfaceAddresses}
	ips, err := s.target(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, errInvalidProxy
	}
	var result []string
	for _, ip := range ips {
		result = append(result, net.JoinHostPort(ip.String(), port))
	}
	return result, nil
}
func PinEndpoint(ctx context.Context, addr string, protected []string) (string, error) {
	all, err := PinEndpoints(ctx, addr, protected)
	if err != nil {
		return "", err
	}
	return all[0], nil
}
func approvedEndpoint(all, allowed []string) string {
	for _, addr := range all {
		if slices.Contains(allowed, addr) {
			return addr
		}
	}
	return ""
}
func (d *Daemon) upstream(ctx context.Context, req CheckRequest, protected []string) (*Upstream, error) {
	return d.upstreamForPolicy(ctx, req, protected, nil)
}
func (d *Daemon) upstreamForPolicy(ctx context.Context, req CheckRequest, protected []string, profile *protocol.LocalityProfile) (*Upstream, error) {
	var material ProfileRequest
	defer func() { clear(material.URL) }()
	if d.Control.Do(ctx, "POST", "/v1/egress/profiles/material"+d.proof, req, &material, "") != nil {
		return nil, errUnavailable
	}
	if d.local != nil {
		if profile == nil || !d.Managed || d.local.id != material.LogicalID || len(material.URL) != 0 || profile.EgressNodeID != d.NodeID {
			return nil, errUnavailable
		}
		return d.local.upstream(), nil
	}
	if material.LogicalID != "" {
		return nil, errUnavailable
	}
	u, err := ManagedUpstream(material.URL, true)
	if err != nil {
		return nil, errUnavailable
	}
	var resolver Resolver = net.DefaultResolver
	if profile != nil {
		if !strictEndpoint(profile, u, d.Endpoints) {
			u.Clear()
			return nil, errUnavailable
		}
		resolver = noLocalDNS{}
	}
	all, err := pinEndpoints(ctx, u.address, protected, resolver)
	pinned := approvedEndpoint(all, d.Endpoints)
	if err != nil || pinned == "" {
		u.Clear()
		return nil, errUnavailable
	}
	u.address = pinned
	return u, nil
}
