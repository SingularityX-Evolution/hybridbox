package egress

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var logicalName = regexp.MustCompile("^loc-[a-z][a-z0-9-]{0,47}$")

// LogicalEndpoint accepts an opaque identifier, never an address or a URL.
func LogicalEndpoint(id string) bool { return logicalName.MatchString(id) }

// Only the local administrator supplies the actual CONNECT listener. No value
// from a profile, grant or proof is ever used as its network address.
type localRoute struct {
	id, address string
	anchor      localAnchor
	proofFile   string
}

type localAnchor struct {
	Endpoint string `json:"endpoint"`
	Exit     string `json:"pinned_exit_ip"`
	DNS      string `json:"doh_ip"`
}

type observation struct {
	Country    string `json:"country"`
	Endpoint   string `json:"endpoint"`
	Generation int64  `json:"generation"`
	DoH        bool   `json:"doh_ok"`
	Exit       string `json:"exit_ip"`
	Observed   int64  `json:"observed_unix_ms"`
	Expires    int64  `json:"expires_unix_ms"`
}

func localAddress(mapping string) (string, string, error) {
	id, addr, ok := strings.Cut(mapping, "=")
	a, e := netip.ParseAddrPort(addr)
	if !ok || !LogicalEndpoint(id) || e != nil || !a.Addr().Is4() || a.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || a.Port() < 1024 || a.String() != addr {
		return "", "", errUnavailable
	}
	return id, addr, nil
}

func (r *localRoute) upstream() *Upstream {
	host, _, _ := net.SplitHostPort(r.address)
	return &Upstream{kind: "http", address: r.address, host: host, local: r}
}
func (u *Upstream) proofEndpoint() string {
	if u.local != nil {
		return u.local.id
	}
	return u.address
}
func (r *localRoute) verify(p observation, endpoint string, gen int64, now time.Time) (LocalityProof, error) {
	ms := now.UnixMilli()
	if endpoint != r.id || p.Endpoint != r.id || gen <= 0 || p.Generation != gen || !p.DoH || p.Exit != r.anchor.Exit ||
		p.Observed < ms-650 || p.Observed > ms || p.Expires <= ms || p.Expires > p.Observed+650 || len(p.Country) != 2 {
		return LocalityProof{}, errUnavailable
	}
	return LocalityProof{Country: p.Country, Endpoint: endpoint, Generation: gen, RemoteDoH: true, ValidUntil: now.Add(time.UnixMilli(p.Expires).Sub(now))}, nil
}

func (r *localRoute) dialDNS(ctx context.Context, d Dialer) (net.Conn, error) {
	u := r.upstream()
	defer u.Clear()
	return u.dial(ctx, d, r.anchor.DNS, "443")
}
