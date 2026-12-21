package egress

import (
	"context"
	"net/netip"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestWP1aMacProxyExactTargetFiltering(t *testing.T) {
	s := &Server{cfg: Config{Policy: &protocol.NetworkPolicy{
		L4Allowlist: []protocol.L4Endpoint{{Address: "10.20.30.40", Port: 9443}, {Address: "2001:db8::42", Port: 8443}},
	}}, localAddresses: func() ([]netip.Addr, error) { return nil, nil }}
	for _, item := range []struct {
		host, port string
		allow      bool
	}{
		{"10.20.30.40", "9443", true},
		{"10.20.30.40", "443", false},
		{"10.20.30.41", "9443", false},
		{"8.8.8.8", "443", false},
		{"gateway.example", "9443", false},
		{"2001:db8::42", "8443", true},
	} {
		t.Run(item.host+":"+item.port, func(t *testing.T) {
			got, err := s.targetPort(context.Background(), item.host, item.port)
			if (err == nil) != item.allow {
				t.Fatalf("policy result %v %v", got, err)
			}
		})
	}
}
