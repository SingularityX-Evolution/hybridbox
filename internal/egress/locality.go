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
	ValidUntil        time.Time // optional lease deadline, with monotonic component for local observations
}
type LocalityProbe func(context.Context, string, int64) (LocalityProof, error)

func strictEndpoint(p *protocol.LocalityProfile, u *Upstream, allowed []string) bool {
	if p != nil && u != nil && u.local != nil {
		return u.kind == "http" && u.address == u.local.address && approvedEndpoint([]string{u.local.id}, allowed) != ""
	}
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
	var until time.Time
	check := func() bool {
		budget := 350 * time.Millisecond
		if !until.IsZero() {
			budget = min(budget, time.Until(until))
		}
		if budget <= 0 {
			return false
		}
		c, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		deadline, _ := c.Deadline()
		result := make(chan LocalityProof, 1)
		go func() {
			r, e := probe(c, endpoint, generation)
			if e != nil {
				r = LocalityProof{}
			}
			result <- r
		}()
		select {
		case r := <-result:
			now := time.Now()
			if c.Err() != nil || !now.Before(deadline) || (!until.IsZero() && !now.Before(until)) || (!r.ValidUntil.IsZero() && !now.Before(r.ValidUntil)) {
				return false
			}
			until = r.ValidUntil
			return r.Generation == generation && r.Country == p.Country && r.Endpoint == endpoint && r.RemoteDoH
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
		t := time.NewTimer(150 * time.Millisecond)
		defer t.Stop()
		for {
			wait := 150 * time.Millisecond
			if !until.IsZero() {
				wait = min(wait, time.Until(until))
			}
			t.Reset(wait)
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
