package diag

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

func TestFreezeRetainsFlowAfterSuccessFlood(t *testing.T) {
	old := enabled
	enabled = true
	reset := func() { window.count = 0; window.snapshots = nil }
	reset()
	defer func() { enabled = old; reset() }()
	const secret = "https://private.invalid/sub?token=secret"
	for i := 0; i < failureSlots+2; i++ {
		flow := Flow(t.Context())
		Link(flow, secret)
		Mark(flow, "grant_3s")
		for range capacity + 1 {
			Mark(t.Context(), "heartbeat")
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(Begin(flow), time.Millisecond)
		httptrace.ContextClientTrace(Trace(ctx)).GotConn(httptrace.GotConnInfo{Reused: true})
		Record(ctx, "http_version", time.Time{}, nil, 2)
		<-ctx.Done()
		Record(ctx, "compute_360ms", start, ctx.Err(), 0)
		cancel()
		Record(flow, "wire_read", time.Time{}, io.EOF, 0)
		Mark(flow, "stream_close")
		Record(flow, secret, time.Time{}, errors.New(secret), 0)
		for range capacity * 2 {
			Mark(t.Context(), "heartbeat")
		}
	}
	var b bytes.Buffer
	Flush(&b)
	var dump struct {
		Frozen []snapshot
		Recent []event
	}
	if json.Unmarshal(b.Bytes(), &dump) != nil || len(dump.Frozen) != 2*failureSlots || len(dump.Recent) != capacity || strings.Contains(b.String(), "private.invalid") {
		t.Fatal("lossy or unsafe dump")
	}
	f := dump.Frozen[0]
	if f.Trigger.Flow == 0 || f.Trigger.ID == f.Trigger.Flow || f.Trigger.Reason != "deadline" || f.Trigger.RemainingUS == 0 {
		t.Fatal("lost attempt or budget")
	}
	var stages []string
	for _, e := range f.Events {
		if e.Flow == f.Trigger.Flow {
			stages = append(stages, e.Stage)
		}
	}
	if strings.Join(stages, ",") != "grant_link,grant_3s,reused_conn,http_version,compute_360ms,wire_read,stream_close" {
		t.Fatal(stages)
	}
	raw, _ := json.Marshal(f.Trigger)
	t.Logf("frozen trigger %s, context %v", raw, stages)
}
