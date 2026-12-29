package main

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestExecWaitsOnlyForListenerProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, failure := range []error{client.ErrListenerPending, transport.ErrExecNotReady, io.EOF, &client.Error{Code: "conflict", Status: 409}, &client.Error{Code: "transient_not_ready", Status: 409}} {
			n := 0
			_, err := requestExecGrant(t.Context(), func(context.Context) (protocol.Connection, error) {
				n++
				if n <= 3 {
					return protocol.Connection{}, failure
				}
				return protocol.Connection{}, nil
			})
			if failure == client.ErrListenerPending {
				if err != nil || n != 4 {
					t.Fatal("listener did not recover")
				}
			} else if n != 1 || err != failure {
				t.Fatal("replayed grant request")
			}
		}
		start := time.Now()
		_, err := requestExecGrant(t.Context(), func(context.Context) (protocol.Connection, error) {
			return protocol.Connection{}, client.ErrListenerPending
		})
		if err != client.ErrListenerPending || time.Since(start) != 5*time.Second {
			t.Fatal("unbounded listener wait")
		}
		for _, err := range []error{client.ErrListenerPending, transport.ErrExecNotReady} {
			d := classify(err)
			if !d.Retryable || d.Dispatched == nil || *d.Dispatched || d.Outcome != "not_dispatched" {
				t.Fatal("missing authoritative response")
			}
		}
		if classify(&transport.ExecError{}).Retryable {
			t.Fatal("unknown cannot be retried")
		}
	})
}
