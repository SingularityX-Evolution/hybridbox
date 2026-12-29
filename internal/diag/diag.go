// Package diag stores opt-in, local-only timing data. No free text, URLs,
// headers, payloads or error strings are accepted by the recorder.
package diag

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const capacity = 512

var enabled = os.Getenv("HBX_DIAGNOSTICS") == "1"

func Enabled() bool { return enabled }

var origin = time.Now()
var sequence atomic.Uint64

type key struct{}
type historyKey struct{}
type history struct{ admission []event }
type scope struct{ ID, Generation, Flow uint64 }

// A flow spans admission, all rechecks and the bridge. Begin allocates
// independent attempt IDs without losing this outer scope.
func Flow(ctx context.Context) context.Context {
	if !enabled {
		return ctx
	}
	ctx = Begin(ctx)
	s := ctx.Value(key{}).(scope)
	s.Flow = s.ID
	ctx = context.WithValue(ctx, historyKey{}, new(history))
	return context.WithValue(ctx, key{}, s)
}

func Begin(ctx context.Context) context.Context {
	if !enabled {
		return ctx
	}
	s, _ := ctx.Value(key{}).(scope)
	s.ID = sequence.Add(1)
	return context.WithValue(ctx, key{}, s)
}
func Generation(ctx context.Context, n uint64) context.Context {
	if !enabled {
		return ctx
	}
	return context.WithValue(ctx, key{}, scope{Generation: n})
}

type event struct {
	scope
	ordinal        int
	Stage          string
	Reason         string
	StartUS, EndUS int64
	RemainingUS    int64
	Value          int64
}

var window struct {
	sync.Mutex
	data      [capacity]event
	count     int
	snapshots []snapshot
}
var allowed = map[string]bool{
	"boot": true, "first_register": true, "heartbeat": true, "managed_lease": true,
	"admission": true, "stream_check": true, "ready": true, "offline": true,
	"last_success": true, "reconnect": true, "rejected": true, "inconsistent": true,
	"certificate": true, "unavailable": true, "deadline": true, "canceled": true,
	"reset": true, "network": true, "denied": true, "malformed": true,
	"closed": true, "rpc_timeout": true, "lease_timeout": true, "grant_expiry": true,
	"caller_cancel": true, "grant_3s": true, "setup_10s": true, "connect_12s": true,
	"compute_240ms": true, "creator_400ms": true, "http_status": true, "http_read": true,
	"dns_start": true, "dns_done": true, "tcp_start": true, "tcp_done": true,
	"proxy_start": true, "proxy_tls": true, "proxy_done": true, "tls_start": true,
	"tls_done": true, "h1": true, "h2": true, "new_conn": true,
	"reused_conn": true, "wrote_request": true, "first_byte": true, "map_fetch": true,
	"region_enter": true, "derp_connect": true, "derp_ready": true, "meow": true,
	"meow_ack": true, "tcp": true, "dial": true, "shared": true,
	"independent": true, "header_write": true, "wait_ok": true, "ok": true,
	"pulse": true, "first_frame": true, "wire_read": true, "wire_write": true, "local_read": true,
	"local_write": true, "stream_close": true, "socks": true, "socks_ok": true,
	"connect": true, "connect_ok": true, "target_dial": true, "target_close": true,
	"result_len": true, "result_body": true, "result_decode": true, "rejected_pre_dispatch": true,
	"guest_unknown": true, "missing_result": true, "dispatch": true, "result_write": true,
	"probe": true, "probe_result": true, "probe_close": true, "sync": true,
	"lease": true, "lookup": true, "ssh": true, "validation": true,
	"queue": true, "transaction": true, "commit": true, "response_write": true,
	"unknown": true, "compute_360ms": true, "stale_check": true,
	"grant_link": true, "proxy_handshake": true, "proxy_copy": true, "wire_frame": true,
	"connect_4s": true, "wait_ready": true, "reconcile_pending": true, "sync_pending": true,
	"snapshot_stale": true, "sandbox_denied": true, "runtime_denied": true,
	"path": true, "path_switch": true, "home_derp": true, "home_drift": true,
	"p2p_direct": true, "derp_relay": true, "http_version": true, "sync_applied": true,
}

func Reason(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "short_read"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "reset"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return "closed"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "deadline"
	}
	return "other"
}
func Mark(ctx context.Context, stage string) { Record(ctx, stage, time.Time{}, nil, 0) }
func Record(ctx context.Context, stage string, start time.Time, err error, value int64) {
	var trace *timeline
	if ctx != nil {
		trace, _ = ctx.Value(timelineKey{}).(*timeline)
	}
	if (!enabled && trace == nil) || !allowed[stage] {
		return
	}
	now := time.Now()
	if start.IsZero() {
		start = now
	}
	e := event{Stage: stage, Reason: Reason(err), StartUS: start.Sub(origin).Microseconds(), EndUS: now.Sub(origin).Microseconds(), Value: value}
	if e.Reason == "other" {
		switch stage {
		case "validation", "rejected_pre_dispatch":
			e.Reason = "denied"
		case "wait_ready":
			e.Reason = "transient_not_ready"
		}
	}
	if trace != nil {
		trace.add(e, start, now)
		if !enabled {
			return
		}
	}
	var h *history
	if ctx != nil {
		h, _ = ctx.Value(historyKey{}).(*history)
		e.scope, _ = ctx.Value(key{}).(scope)
		if d, ok := ctx.Deadline(); ok {
			e.RemainingUS = d.Sub(now).Microseconds()
		}
	}
	window.Lock()
	defer window.Unlock()
	e.ordinal = window.count
	if h != nil && len(h.admission) < 48 {
		h.admission = append(h.admission, e)
	}
	window.data[window.count%capacity] = e
	window.count++
	freeze(e, err, h)
}
func recent(limit int) []event {
	out := make([]event, 0, limit)
	for i := max(0, window.count-limit); i < window.count; i++ {
		out = append(out, window.data[i%capacity])
	}
	return out
}

// Flush runs outside all authorization paths, on CLI return.
func Flush(w io.Writer) {
	if !enabled {
		return
	}
	window.Lock()
	data := recent(capacity)
	snapshots := make([]snapshot, len(window.snapshots))
	for i, f := range window.snapshots {
		snapshots[i] = f
		snapshots[i].Events = append([]event(nil), f.Events...)
	}
	window.Unlock()
	if len(data) != 0 {
		// Keep the original Failure array readable by existing offline tools.
		var first []event
		if len(snapshots) > 0 {
			first = snapshots[0].Events
		}
		_ = json.NewEncoder(w).Encode(struct {
			Run             string
			Failure, Recent []event
			Frozen          []snapshot
		}{rand.Text()[:10], first, data, snapshots})
	}
}
func Trace(ctx context.Context) context.Context {
	if !enabled {
		return ctx
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { Mark(ctx, "dns_start") },
		DNSDone:           func(i httptrace.DNSDoneInfo) { Record(ctx, "dns_done", time.Time{}, i.Err, 0) },
		ConnectStart:      func(string, string) { Mark(ctx, "tcp_start") },
		ConnectDone:       func(_, _ string, e error) { Record(ctx, "tcp_done", time.Time{}, e, 0) },
		TLSHandshakeStart: func() { Mark(ctx, "tls_start") },
		TLSHandshakeDone: func(c tls.ConnectionState, e error) {
			Record(ctx, "tls_done", time.Time{}, e, 0)
			switch c.NegotiatedProtocol {
			case "h2":
				Mark(ctx, "h2")
			case "http/1.1":
				Mark(ctx, "h1")
			}
		},
		GotConn: func(i httptrace.GotConnInfo) {
			stage := "new_conn"
			if i.Reused {
				if conn, ok := i.Conn.(*tls.Conn); ok && conn.ConnectionState().NegotiatedProtocol == "h2" {
					Mark(ctx, "h2")
				}
				stage = "reused_conn"
			}
			Record(ctx, stage, time.Time{}, nil, i.IdleTime.Microseconds())
		},
		WroteRequest:         func(i httptrace.WroteRequestInfo) { Record(ctx, "wrote_request", time.Time{}, i.Err, 0) },
		GotFirstResponseByte: func() { Mark(ctx, "first_byte") },
	})
}
