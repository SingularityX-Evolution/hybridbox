//go:build !windows

package egress

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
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

func TestPrepareCreatorRejectsInvalidListenerSynchronously(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "creator-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "proxy.sock")
	listen := func() *net.UnixListener {
		t.Helper()
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0600); err != nil {
			l.Close()
			t.Fatal(err)
		}
		return l
	}
	l := listen()
	defer l.Close()
	reject := func(listener net.Listener) {
		t.Helper()
		if serve, err := PrepareCreator(listener, func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }, nil); err == nil || serve != nil {
			t.Fatal("invalid listener admitted")
		}
	}
	reject(struct{ net.Listener }{l})
	reject(&net.UnixListener{})
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	reject(l)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	reject(l)
	l.Close()
	replacement := listen()
	defer replacement.Close()
	reject(l)
}

// A denied admission must not terminate the listener. A later failed grant
// must close the socket and release exactly the reservation it acquired.
func TestCreatorStreamAdmission(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "creator-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "proxy.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	var admits, opens, releases atomic.Int32
	serve, err := PrepareCreator(ln, func(context.Context) (net.Conn, error) {
		opens.Add(1)
		return nil, net.ErrClosed
	}, func() (func(), error) {
		if admits.Add(1) == 1 {
			return nil, net.ErrClosed
		}
		return func() { releases.Add(1) }, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	for range 2 {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, err = c.Read(make([]byte, 1))
		c.Close()
		if err != io.EOF {
			t.Fatalf("denied stream did not close: %v", err)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("accept loop did not stop")
	}
	deadline := time.Now().Add(time.Second)
	for releases.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if admits.Load() != 2 || opens.Load() != 1 || releases.Load() != 1 {
		t.Fatalf("admit/open/release: %d/%d/%d", admits.Load(), opens.Load(), releases.Load())
	}
}
