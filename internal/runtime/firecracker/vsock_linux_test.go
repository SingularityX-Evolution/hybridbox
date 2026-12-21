//go:build linux

package firecracker

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestWP1aVsockEndpointMountReachesApprovedUnixListener(t *testing.T) {
	if os.Getenv("SBX_TEST_VSOCK_BIND") != "1" {
		t.Skip("requires an isolated Linux mount namespace with CAP_SYS_ADMIN")
	}
	root, err := os.MkdirTemp("/root", "sbx-vsock-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	approved := filepath.Join(root, "approved.sock")
	target := filepath.Join(root, "virtio.sock_9443")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: approved, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := bindEndpoint(approved, target); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unbindEndpoint(target) })
	client, err := net.Dial("unix", target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if err := unbindEndpoint(target); err != nil {
		t.Fatal(err)
	}
}
