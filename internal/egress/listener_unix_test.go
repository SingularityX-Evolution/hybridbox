//go:build !windows

package egress

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrivateUnixListenerValidation(t *testing.T) {
	dir, e := os.MkdirTemp("/tmp", "sbx-egress-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "proxy.sock"), Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	if e = os.Chmod(listener.Addr().String(), 0666); e != nil {
		t.Fatal(e)
	}
	if server, e := Start(context.Background(), Config{Listener: listener}); e == nil {
		server.Close()
		t.Fatal("public Unix socket permissions accepted")
	}
	if e = os.Chmod(listener.Addr().String(), 0600); e != nil {
		t.Fatal(e)
	}
	server, e := Start(context.Background(), Config{Listener: listener})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	if server.Addr() != listener.Addr().String() {
		t.Fatal("Unix listener replaced")
	}
	conn, e := net.Dial("unix", server.Addr())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(conn, "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	response, e := http.ReadResponse(bufio.NewReader(conn), nil)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("Unix transport bypassed policy")
	}
}
