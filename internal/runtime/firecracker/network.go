package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const privateIPv4 = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4, 168.63.129.16/32 }"

func routedPolicy(p *protocol.NetworkPolicy) bool {
	return p != nil && (p.AllowPublicInternet || len(p.L4Allowlist) != 0)
}

func ipv4Forwarding() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	return err == nil && strings.TrimSpace(string(raw)) == "1"
}

func (h *Helper) validateNetwork(p *protocol.NetworkPolicy) error {
	if p == nil {
		return nil
	}
	if err := p.Validate(); err != nil {
		return err
	}
	for _, endpoint := range p.L4Allowlist {
		if !netip.MustParseAddr(endpoint.Address).Is4() {
			return errors.New("Firecracker TAP egress requires IPv4 endpoints")
		}
	}
	if routedPolicy(p) && !ipv4Forwarding() {
		return errors.New("Firecracker routed egress requires host IPv4 forwarding")
	}
	for _, f := range p.VsockForwards {
		if h.Config.VsockEndpoints[f.HostEndpointKey] == "" {
			return errors.New("unapproved vsock endpoint key")
		}
	}
	return nil
}

func endpointRules(base string, p *protocol.NetworkPolicy) string {
	if p == nil {
		return ""
	}
	var out strings.Builder
	for _, endpoint := range p.L4Allowlist {
		fmt.Fprintf(&out, "  %s ip daddr %s tcp dport %d ct state new accept\n", base, netip.MustParseAddr(endpoint.Address), endpoint.Port)
	}
	return out.String()
}

// NetworkPolicy is the original isolated management-only namespace policy.
func NetworkPolicy() string { return namespaceRules(nil) }

func namespaceRules(p *protocol.NetworkPolicy) string {
	outgoing := `iifname "tap0" oifname "uplink" ip saddr 172.30.0.2`
	egress := endpointRules(outgoing, p)
	established := "established,related"
	if p != nil {
		established = "established"
	}
	var nat string
	if routedPolicy(p) {
		nat = "  oifname \"uplink\" ip saddr 172.30.0.2 masquerade\n"
	}
	if p != nil && p.AllowPublicInternet {
		egress += "  " + outgoing + " ip daddr != " + privateIPv4 + " meta l4proto tcp ct state new accept\n"
	}
	return `table inet sbx {
 chain input { type filter hook input priority 0; policy drop; }
 chain output { type filter hook output priority 0; policy drop; }
 chain forward { type filter hook forward priority 0; policy drop;
  meta nfproto ipv6 drop
  ct state ` + established + ` accept
  iifname "uplink" oifname "tap0" ip daddr 172.30.0.2 tcp dport 22 ct state new accept
` + egress + ` }
}
table ip sbxnat {
 chain pre { type nat hook prerouting priority -100; iifname "uplink" tcp dport 2222 dnat to 172.30.0.2:22; }
 chain post { type nat hook postrouting priority 100; oifname "tap0" ip daddr 172.30.0.2 tcp dport 22 snat to 172.30.0.1;
` + nat + ` }
}
`
}

func rootRules(name, iface, peer string, p *protocol.NetworkPolicy) string {
	base := fmt.Sprintf("iifname %q ip saddr %s", iface, peer)
	exact := endpointRules(base, p)
	public := ""
	if p != nil && p.AllowPublicInternet {
		public = "  " + base + " ip daddr != " + privateIPv4 + " meta l4proto tcp ct state new accept\n"
	}
	var nat string
	if routedPolicy(p) {
		nat = fmt.Sprintf(" chain post { type nat hook postrouting priority 100; iifname %q ip saddr %s masquerade; }\n", iface, peer)
	}
	return fmt.Sprintf(`create table inet sbx_%s
table inet sbx_%s {
 chain input { type filter hook input priority -10; policy accept;
  iifname %q meta nfproto ipv6 drop
  %s ct state established accept
%s  iifname %q drop
 }
 chain output { type filter hook output priority -10; policy accept;
  oifname %q meta nfproto ipv6 drop
 }
 chain forward { type filter hook forward priority -10; policy accept;
  iifname %q meta nfproto ipv6 drop
  oifname %q meta nfproto ipv6 drop
  %s ct state established accept
%s%s  iifname %q drop
  oifname %q ct state != established drop
 }
%s}
`, name, name, iface, base, exact, iface, iface, iface, iface, base, exact, public, iface, iface, nat)
}

func (h *Helper) tableExists(ctx context.Context, family, name string) (bool, error) {
	tables, err := h.run(ctx, nil, "nft", "list", "tables")
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(string(tables), "\n") {
		if strings.TrimSpace(line) == "table "+family+" "+name {
			return true, nil
		}
	}
	return false, nil
}

// A legacy marker owns only the IPv4 table of a routed namespace. Never
// remove a same-named table in a family that the marker doesn't own.
func (h *Helper) teardownNetwork(ctx context.Context, r fcRecord) error {
	marker := filepath.Join(h.dir(r.Sandbox.ID), "network.ready")
	data, err := os.ReadFile(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	family := "inet"
	switch string(data) {
	case "inet-v2:" + r.Name + "\n", "pending-inet:" + r.Name + "\n", "inet:" + r.Name + "\n":
	case "pending-ns:" + r.Name + "\n":
		family = ""
	case r.Name + "\n":
		family = "ip"
	default:
		return errors.New("network ownership marker mismatch")
	}
	if _, err = os.Lstat("/var/run/netns/" + r.Name); err == nil {
		// Deleting a netns name alone leaves the interface alive while a
		// process holds the namespace. Disconnect the peer before removing
		// the host guard, even if a process could not be signaled.
		if family != "" {
			if _, err = h.run(ctx, nil, "ip", "-n", r.Name, "link", "set", "uplink", "down"); err != nil {
				return err
			}
		}
		if _, err = h.run(ctx, nil, "ip", "netns", "delete", r.Name); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if family == "inet" || (family == "ip" && routedPolicy(r.Sandbox.NetworkPolicy)) {
		name := "sbx_" + r.Name
		exists, err := h.tableExists(ctx, family, name)
		if err != nil {
			return err
		}
		if exists {
			if _, err := h.run(ctx, nil, "nft", "delete", "table", family, name); err != nil {
				return err
			}
		}
	}
	return os.Remove(marker)
}

type vsockDevice struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

const vsockPath = "/vsock.sock"

func vsockPayload(p *protocol.NetworkPolicy) *vsockDevice {
	if p == nil || !p.PreferVsock && len(p.VsockForwards) == 0 {
		return nil
	}
	// Each guest has an independent Firecracker backend and socket namespace.
	return &vsockDevice{GuestCID: 3, UDSPath: vsockPath}
}

func (h *Helper) vsockTarget(r fcRecord, port int) string {
	return h.root(r) + vsockPath + "_" + strconv.Itoa(port)
}

func (h *Helper) configureVsock(ctx context.Context, r fcRecord) error {
	p := r.Sandbox.NetworkPolicy
	if p == nil {
		return nil
	}
	for _, f := range p.VsockForwards {
		if err := bindEndpoint(h.Config.VsockEndpoints[f.HostEndpointKey], h.vsockTarget(r, f.GuestPort)); err != nil {
			return fmt.Errorf("vsock endpoint %s: %w", f.HostEndpointKey, err)
		}
	}
	return ctx.Err()
}

func (h *Helper) removeVsock(r fcRecord) error {
	if r.Sandbox.NetworkPolicy == nil {
		return nil
	}
	var errs []error
	for _, f := range r.Sandbox.NetworkPolicy.VsockForwards {
		if err := unbindEndpoint(h.vsockTarget(r, f.GuestPort)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
