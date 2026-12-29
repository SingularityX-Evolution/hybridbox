package main

import (
	"context"
	"fmt"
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

func TestExecGrantWaitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(50*time.Millisecond, cancel)
		calls := 0
		_, err := requestExecGrant(ctx, func(context.Context) (protocol.Connection, error) {
			calls++
			return protocol.Connection{}, client.ErrListenerPending
		})
		if calls != 1 || err != context.Canceled || classify(err).Retryable {
			t.Fatalf("parent cancellation: calls=%d err=%v", calls, err)
		}
	})
}

func TestExecGrantInFlightDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// An RPC may have its own shorter deadline or inherit a caller deadline.
		for _, parentDeadline := range []bool{false, true} {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			_, err := requestExecGrant(ctx, func(wait context.Context) (protocol.Connection, error) {
				if wait == ctx {
					return protocol.Connection{}, client.ErrListenerPending
				}
				if parentDeadline {
					<-wait.Done()
				}
				return protocol.Connection{}, context.DeadlineExceeded
			})
			cancel()
			if err != context.DeadlineExceeded {
				t.Fatalf("masked external timeout: %v", err)
			}
		}
		// A non-timeout response remains authoritative even on the budget edge.
		for _, failure := range []error{
			context.DeadlineExceeded, &client.Error{Status: 403}, &client.Error{Status: 404},
			&client.Error{Status: 409}, io.EOF,
		} {
			start := time.Now()
			calls := 0
			_, err := requestExecGrant(t.Context(), func(wait context.Context) (protocol.Connection, error) {
				calls++
				if calls == 1 {
					return protocol.Connection{}, client.ErrListenerPending
				}
				<-wait.Done()
				if failure == context.DeadlineExceeded {
					return protocol.Connection{}, fmt.Errorf("control transport failed: %w", wait.Err())
				}
				return protocol.Connection{}, failure
			})
			if calls != 2 || time.Since(start) != 5*time.Second {
				t.Fatalf("unexpected retry count or budget: %d, %v", calls, time.Since(start))
			}
			if failure != context.DeadlineExceeded {
				if err != failure {
					t.Fatalf("masked %v with %v", failure, err)
				}
				continue
			}
			d := classify(err)
			if err != client.ErrListenerPending || d.Code != "transient_not_ready" || d.Outcome != "not_dispatched" || d.Dispatched == nil || *d.Dispatched || !d.Retryable || d.Exit != 5 {
				t.Fatalf("lost grant-only timeout proof: %+v", d)
			}
		}
	})
}
