package diag

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

func TestTraceAllowlistAndWindow(t *testing.T) {
	old := enabled
	defer func() { enabled = old }()
	enabled = false
	secret := "private-token.example"
	var buf bytes.Buffer
	Record(t.Context(), "heartbeat", time.Now(), errors.New(secret), 0)
	Flush(&buf)
	if buf.Len() != 0 {
		t.Fatal("enabled by default")
	}
	enabled = true
	ctx := Trace(Begin(Generation(context.Background(), 3)))
	tr := httptrace.ContextClientTrace(ctx)
	tr.DNSStart(httptrace.DNSStartInfo{Host: secret})
	tr.ConnectDone("tcp", secret, errors.New(secret))
	tr.GotConn(httptrace.GotConnInfo{Reused: true, IdleTime: 3 * time.Millisecond})
	tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New(secret)})
	tr.GotFirstResponseByte()
	Mark(ctx, secret)
	for range 3 * capacity {
		Mark(ctx, "heartbeat")
	}
	Flush(&buf)
	if strings.Contains(buf.String(), secret) || !strings.Contains(buf.String(), "reused_conn") || !strings.Contains(buf.String(), "first_byte") || strings.Count(buf.String(), "heartbeat") > capacity+64 {
		t.Fatal("unsafe or unbounded diagnostics")
	}
}
