package firecracker

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"strings"
	"testing"
)

func TestLocalityKernelIPv6(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		h := newJailFixture(t, "41")
		r := h.r
		r.Sandbox.Environment.Arch = arch
		for _, policy := range []*protocol.NetworkPolicy{nil, {}, {Locality: &protocol.LocalityProfile{}}, {Locality: &protocol.LocalityProfile{IPv6Deny: true}}} {
			r.Sandbox.NetworkPolicy = policy
			s := h.bootCalls(r)[1].body["boot_args"].(string)
			want := 0
			if policy != nil && policy.Locality != nil && policy.Locality.IPv6Deny {
				want = 1
			}
			if strings.Count(" "+s+" ", " ipv6.disable=1 ") != want {
				t.Fatalf("%s: incorrect IPv6 kernel policy", arch)
			}
		}
	}
}
