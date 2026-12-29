package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Terminate an established HTTP/2 connection before response headers.
// The next request must use one fresh connection inside the original budget.
func TestComputeStaleH2(t *testing.T) {
	var calls atomic.Int32
	type connKey struct{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("expected HTTP/2")
		}
		if calls.Add(1) == 2 {
			r.Context().Value(connKey{}).(net.Conn).Close()
			return
		}
		json.NewEncoder(w).Encode(CheckResult{Grant: protocol.Grant{ID: "ok"}})
	}))
	server.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	do := func(ctx context.Context, _ CheckRequest, out *CheckResult) error {
		r, _ := http.NewRequestWithContext(ctx, "POST", server.URL, nil)
		res, err := server.Client().Do(r)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		return json.NewDecoder(res.Body).Decode(out)
	}
	var out CheckResult
	if err := do(t.Context(), CheckRequest{}, &out); err != nil {
		t.Fatal(err)
	}
	out = CheckResult{}
	ctx, cancel := context.WithTimeout(t.Context(), 360*time.Millisecond)
	defer cancel()
	if err := checkCompute(ctx, do, CheckRequest{}, &out); err != nil || calls.Load() != 3 || out.Grant.ID != "ok" {
		t.Fatalf("calls=%d err=%v", calls.Load(), err)
	}
	for _, failure := range []error{io.EOF, errors.New("denied"), io.ErrUnexpectedEOF} {
		count := 0
		err := checkCompute(ctx, func(ctx context.Context, _ CheckRequest, _ *CheckResult) error {
			count++
			httptrace.ContextClientTrace(ctx).GotFirstResponseByte()
			return failure
		}, CheckRequest{}, &out)
		if !errors.Is(err, failure) || count != 1 {
			t.Fatal("partial/denied response retried")
		}
	}
}

func TestComputeWatchdogDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wire, other := net.Pipe()
		defer other.Close()
		start := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			WatchComputeGrant(t.Context(), protocol.Grant{}, wire, func() bool { return true }, func(context.Context, CheckRequest, *CheckResult) error {
				time.Sleep(time.Second)
				return nil
			})
		}()
		if _, err := other.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(start) != 510*time.Millisecond {
			t.Fatalf("watchdog %v, %v", time.Since(start), err)
		}
		<-done
	})
}
