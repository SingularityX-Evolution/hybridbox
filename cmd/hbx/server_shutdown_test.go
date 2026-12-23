//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeCancellationClosesStalledHTTPBodyAfterGracePeriod(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, finished := make(chan struct{}), make(chan error, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		_, err := io.ReadAll(r.Body)
		finished <- err
	})}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveUntilCancelled(ctx, server, listener, false) }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "POST /v1/nodes/enroll HTTP/1.1\r\nHost: fixture\r\nContent-Length: 1000\r\n\r\n{")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request handler did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected bounded graceful-shutdown timeout, got %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("server shutdown did not finish")
	}
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("stalled HTTP read was not interrupted")
		}
	case <-time.After(time.Second):
		t.Fatal("server left a handler blocked after shutdown")
	}
}
