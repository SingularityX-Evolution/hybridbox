package transport

import "testing"

func TestDevelopmentRelayRejectsPublicBinds(t *testing.T) {
	for _, address := range []string{":0", "0.0.0.0:1234", "192.168.1.1:1234", "localhost:1234", "example.com:443"} {
		if _, err := loopbackAddress(address); err == nil {
			t.Errorf("accepted non-explicit loopback %q", address)
		}
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:1234"} {
		if _, err := loopbackAddress(address); err != nil {
			t.Errorf("rejected %q: %v", address, err)
		}
	}
}
