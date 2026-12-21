//go:build windows

package egress

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestWindowsRejectsSuppliedListenerAndKeepsLoopbackTCP(t *testing.T) {
	supplied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer supplied.Close()
	if server, err := Start(context.Background(), Config{Listener: supplied}); !errors.Is(err, ErrSuppliedListenerUnsupported) {
		if server != nil {
			server.Close()
		}
		t.Fatalf("supplied listener not rejected: %v", err)
	}
	server, err := Start(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	host, _, err := net.SplitHostPort(server.Addr())
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("default listener is not loopback tcp4: %s", server.Addr())
	}
}
