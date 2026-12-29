//go:build integration

package guest

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestStorageSSHReverseMountRecoveryAndRevocation(t *testing.T) {
	ep, _ := sshFixture(t)
	ssh := NewSSH(ep)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err := ssh.Call(ctx, Request{Action: "storage-plugin-ready", StoragePlugin: "unsupported"}); protocol.StorageErrorCode(err, "") != protocol.InvalidStorageDriver {
		t.Fatal("SSH error code missing", err)
	}
	dir, err := os.MkdirTemp("", "backend-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "echo")
	backend, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	ops, r, root := fakeTypedMount(t, "touch ../../mounted")
	setFakeUnmount(t, root, false)
	ops.publish = func(context.Context, string, string, bool) (bool, error) { return true, nil }
	// Darwin does not route arbitrary loopback aliases. Substitute only the
	// guest bind address, keeping the real TCP proxy, SSH and Unix backend.
	var address string
	var stopListener func()
	ops.network = func(ctx context.Context, dir string, mappings []EndpointMapping) error {
		if stopListener != nil {
			stopListener()
		}
		hosts, err := storageHosts(mappings)
		if err != nil || hosts == "" {
			t.Fatal("private hosts unavailable")
		}
		child, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		bound := make(chan string, 1)
		go func() {
			done <- listenStorageNetwork(child, mappings, func(network, requested string) (net.Listener, error) {
				if requested != net.JoinHostPort(mappings[0].LoopbackIP, strconv.Itoa(mappings[0].Port)) {
					return nil, os.ErrInvalid
				}
				l, err := net.Listen(network, "127.0.0.1:0")
				if err == nil {
					bound <- l.Addr().String()
				}
				return l, err
			})
		}()
		select {
		case address = <-bound:
		case err := <-done:
			stop()
			return err
		case <-ctx.Done():
			stop()
			return ctx.Err()
		}
		stopListener = func() {
			stop()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	ops.stop = func(_ context.Context, unit string) error {
		if unit == networkUnit(ops.dir) {
			stopListener()
		}
		return nil
	}
	ops.probe = func(ctx context.Context, _ string, _ bool) error {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = c.Write([]byte("storage")); err != nil {
			return err
		}
		var got [7]byte
		if _, err = io.ReadFull(c, got[:]); err != nil || string(got[:]) != "storage" {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	for _, action := range []string{"mount", "mount-health"} {
		tunnel, err := ssh.ReverseForwardDynamic(ctx, socket)
		if err != nil {
			t.Fatal(err)
		}
		r.Network = []EndpointMapping{{Hostname: "metadata.example", LoopbackIP: "127.80.0.1", Port: 6379, ReversePort: tunnel.Addr().(*net.TCPAddr).Port}}
		if got := ops.handle(ctx, action, r); !got.Mounted {
			t.Fatal(got)
		}
		r.PluginSecrets = nil
		if action == "mount-health" {
			r.Network = nil
			if got := ops.handle(ctx, "unmount", r); got.Error != "" {
				t.Fatal(got)
			}
			if c, err := net.DialTimeout("tcp", address, time.Second); err == nil {
				c.Close()
				t.Fatal("revoked listener still reachable")
			}
		}
		if err = tunnel.Close(); err != nil {
			t.Fatal(err)
		}
		if c, err := net.DialTimeout("tcp", tunnel.Addr().String(), time.Second); err == nil {
			c.Close()
			t.Fatal("reverse listener survived shutdown")
		}
	}
}
