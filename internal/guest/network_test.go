package guest

import (
	"strings"
	"testing"
)

func TestScopedHostsPreservesTLSNames(t *testing.T) {
	mappings := []EndpointMapping{{Hostname: "metadata.example", LoopbackIP: "127.80.1.2", Port: 6379, ReversePort: 22001}, {Hostname: "bucket.example", LoopbackIP: "127.80.1.3", Port: 443, ReversePort: 22002}}
	hosts, err := storageHosts(mappings)
	if err != nil || !strings.Contains(hosts, "127.80.1.3 bucket.example\n") {
		t.Fatalf("%q %v", hosts, err)
	}
	for _, changed := range []EndpointMapping{
		{Hostname: "bucket.example\n1.2.3.4 attack.example", LoopbackIP: "127.80.1.3", Port: 443, ReversePort: 22002},
		{Hostname: "bucket.example", LoopbackIP: "192.168.1.1", Port: 443, ReversePort: 22002},
		{Hostname: "bucket.example", LoopbackIP: "127.80.1.3", Port: 443, ReversePort: 22},
	} {
		if ValidateEndpointMappings([]EndpointMapping{changed}) == nil {
			t.Fatal("unsafe network mapping accepted")
		}
	}
}
