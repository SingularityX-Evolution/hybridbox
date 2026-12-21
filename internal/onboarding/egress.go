package onboarding

import (
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The presence of this private administrator-owned file enables only the
// Agent's fixed HTTP/80 and CONNECT/443 policy. It cannot add allowed networks.
type nodeEgressPolicy struct {
	DenyHosts []string `json:"deny_hosts"`
	DenyCIDRs []string `json:"deny_cidrs"`
}

func installationEgressPolicy(a Attempt, r Release) (nodeEgressPolicy, error) {
	policy := nodeEgressPolicy{DenyHosts: []string{}, DenyCIDRs: []string{}}
	hosts := map[string]bool{}
	add := func(raw string) error {
		host := strings.ToLower(strings.TrimSuffix(raw, "."))
		if host == "" || len(host) > 253 || strings.ContainsAny(host, "%/@?#\\ \t\r\n\x00") {
			return errors.New("invalid protected node endpoint")
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			// Private fixture endpoints are already unconditionally denied by
			// the proxy; they need no resolvable protected hostname entry.
			if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsGlobalUnicast() {
				return nil
			}
			hosts[ip.String()] = true
			return nil
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid protected node endpoint")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return errors.New("invalid protected node endpoint")
				}
			}
		}
		hosts[host] = true
		return nil
	}
	for _, raw := range []string{a.Server, a.ControlURL} {
		if _, e := HTTPSOrigin(raw); e != nil {
			return policy, e
		}
		u, _ := url.Parse(raw)
		if e := add(u.Hostname()); e != nil {
			return policy, e
		}
	}
	var relay struct {
		Nodes []struct{ HostName string } `json:"Nodes"`
	}
	if json.Unmarshal(r.RelayRegion, &relay) != nil || len(relay.Nodes) == 0 {
		return policy, errors.New("invalid protected relay configuration")
	}
	for _, node := range relay.Nodes {
		if e := add(node.HostName); e != nil {
			return policy, e
		}
	}
	for host := range hosts {
		policy.DenyHosts = append(policy.DenyHosts, host)
	}
	sort.Strings(policy.DenyHosts)
	return policy, nil
}

func ensureEgressPolicy(state string, required nodeEgressPolicy) error {
	path := filepath.Join(state, "egress-policy.json")
	var existing nodeEgressPolicy
	e := readPrivate(path, &existing)
	if errors.Is(e, os.ErrNotExist) {
		return savePrivate(path, required)
	}
	if e != nil {
		return e
	}
	if len(existing.DenyHosts) > 32 || len(existing.DenyCIDRs) > 256 {
		return errors.New("existing egress policy exceeds bounds; preserving it for administrator review")
	}
	for _, cidr := range existing.DenyCIDRs {
		if _, e := netip.ParsePrefix(cidr); e != nil {
			return errors.New("existing egress policy has an invalid CIDR; preserving it for administrator review")
		}
	}
	for _, requiredHost := range required.DenyHosts {
		found := false
		for _, host := range existing.DenyHosts {
			if strings.EqualFold(strings.TrimSuffix(host, "."), requiredHost) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("existing egress policy omits a required protected endpoint; preserve it and explicitly add the current control, console and relay hosts")
		}
	}
	// Preserve user additions, formatting and permissions on a resumed install.
	return nil
}
