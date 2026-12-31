package egress

import (
	"context"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"net"
	"net/netip"
	"time"
)

// LocalityProbe is provided by a trusted exit. The proof must cover this
// specific pinned endpoint, remote DNS policy and current grant generation.
type LocalityProof struct {
	Country, Endpoint string
	Generation        int64
	RemoteDoH         bool
}
type LocalityProbe func(context.Context, string, int64) (LocalityProof, error)

func strictEndpoint(p *protocol.LocalityProfile, u *Upstream, allowed []string) bool {
	if p == nil || u == nil || u.kind != "https" || approvedEndpoint([]string{u.address}, allowed) == "" {
		return false
	}
	a, e := netip.ParseAddrPort(u.address)
	return e == nil && a.Addr().Is4() && publicAddress(a.Addr())
}

// No successful check survives an expired or failed generation. An independent
// timer closes the wire even when an observer ignores cancellation.
func guardLocality(ctx context.Context, cancelStream context.CancelFunc, wire net.Conn, p protocol.LocalityProfile, endpoint string, generation int64, probe LocalityProbe) error {
	closeStream := func() { cancelStream(); _ = wire.Close() }
	if probe == nil || p.Validate() != nil || generation < 1 {
		closeStream()
		return errUnavailable
	}
	check := func() bool {
		c, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
		defer cancel()
		deadline, _ := c.Deadline()
		result := make(chan bool, 1)
		go func() {
			r, e := probe(c, endpoint, generation)
			result <- e == nil && r.Generation == generation && r.Country == p.Country && r.Endpoint == endpoint && r.RemoteDoH
		}()
		select {
		case ok := <-result:
			return ok && c.Err() == nil && time.Now().Before(deadline)
		case <-c.Done():
			return false
		}
	}
	if !check() {
		closeStream()
		return errUnavailable
	}
	go func() {
		defer closeStream()
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if !check() {
					return
				}
			}
		}
	}()
	return nil
}

// Static protected addresses are mandatory at a strict exit. If a protected
// name would need local DNS, fail the admission instead of consulting it.
type noLocalDNS struct{}

func (noLocalDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errUnavailable
}
