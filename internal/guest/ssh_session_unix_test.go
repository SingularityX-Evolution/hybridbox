//go:build linux || darwin

package guest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sshLoopback(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	c, f, err := sshPair(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	peer, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	// A deadlock should fail the test instead of hanging the suite.
	deadline := time.Now().Add(5 * time.Second)
	if err = c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err = peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return c, peer.(*net.TCPConn)
}

func TestSSHBridgeHalfCloseDrains(t *testing.T) {
	c, server := sshLoopback(t)
	request := []byte("request\x00")
	response := bytes.Repeat([]byte("after-EOF\x00\xff"), 1<<16)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		err := bridgeSSH(t.Context(), c, bytes.NewReader(request), &out)
		_ = c.Close() // mirror ServeSSH's teardown
		done <- err
	}()
	// The server deliberately produces no data until it observes the FIN.
	// This forces the input copy to finish first without relying on sleeps.
	got, err := io.ReadAll(server)
	if err != nil || !bytes.Equal(got, request) {
		t.Fatalf("input or FIN: %q %v", got, err)
	}
	if _, err = io.Copy(server, bytes.NewReader(response)); err != nil {
		t.Fatal(err)
	}
	if err = server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), response) {
		t.Fatalf("reply truncated to %d of %d bytes", out.Len(), len(response))
	}
}

func TestSSHBridgeTermination(t *testing.T) {
	for _, cause := range []string{"cancel", "input-error", "server-eof", "output-error"} {
		t.Run(cause, func(t *testing.T) {
			c, server := sshLoopback(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			in, w := io.Pipe()
			defer w.Close()
			var out io.Writer = io.Discard
			var want error
			if cause == "output-error" {
				want = errors.New("unwritable output")
				pipe, writer := io.Pipe()
				pipe.CloseWithError(want)
				defer writer.Close()
				out = writer
			}
			done := make(chan error, 1)
			go func() { done <- bridgeSSH(ctx, c, in, out) }()
			switch cause {
			case "cancel":
				w.Close()
				if _, err := io.ReadAll(server); err != nil {
					t.Fatal(err)
				}
				cancel()
				want = context.Canceled
			case "input-error":
				want = errors.New("unreadable input")
				w.CloseWithError(want)
			case "output-error":
				if _, err := server.Write([]byte("reply")); err != nil {
					t.Fatal(err)
				}
			case "server-eof":
				if err := server.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("got %v want %v", err, want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("bridge did not stop")
			}
		})
	}
}

func TestSSHRetireRevision(t *testing.T) {
	for _, kind := range []string{"regular", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "1")
			if err := os.Mkdir(path, 0750); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"authorized_keys", "sshd_config", "tmp-orphan", "tmp-aborted", "old-file"} {
				if err := os.WriteFile(filepath.Join(path, name), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			current := filepath.Join(root, "current")
			if err := os.WriteFile(current, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "symlink":
				if err := os.Symlink(current, filepath.Join(path, "tmp-link")); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(filepath.Join(path, "tmp-dir"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			parent, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer parent.Close()
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			err = retireSSHRevision(int(parent.Fd()), "1", dir)
			if kind == "regular" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("old revision still present: %v", err)
				}
			} else if err == nil {
				t.Fatal("accepted non-regular entry")
			}
			if data, err := os.ReadFile(current); err != nil || string(data) != "keep" {
				t.Fatal("touched slot marker")
			}
		})
	}
}
