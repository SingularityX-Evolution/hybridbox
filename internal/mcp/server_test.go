package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStdio(t *testing.T) {
	calls := 0
	s := Server{Version: "test", Tools: []Tool{{Name: "example", InputSchema: map[string]any{"type": "object"}, Call: func(ctx context.Context, args json.RawMessage) (any, error) {
		calls++
		if string(args) == "{}" {
			return nil, errors.New("unavailable")
		}
		return map[string]string{"stdout": "one\ntwo"}, nil
	}}}}
	in := `{"jsonrpc":"2.0","id":9007199254740993,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":"abc","method":"ping"}
{"jsonrpc":"2.0","id":3,"method":"tools/list"}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"example"}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"example","arguments":{"foo":"bar"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"example"}}
{
{"jsonrpc":"1.0","method":"ping","id":6}
{"jsonrpc":"2.0","method":"unknown","id":7}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"other"},"id":8}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"example","arguments":[]},"id":9}
{"jsonrpc":"2.0","method":"ping","id":0}
`
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	want := []string{`"protocolVersion":"2025-06-18"`, `"result":{}`, `"name":"example"`, `"isError":false`, `"isError":true`, `"code":-32700`, `"code":-32600`, `"code":-32601`, `"code":-32602`, `"code":-32602`, `"id":0`}
	if len(lines) != len(want) || calls != 2 {
		t.Fatalf("calls=%d, output %s", calls, out.String())
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) || !strings.Contains(line, `"jsonrpc":"2.0"`) || !strings.Contains(line, want[i]) {
			t.Fatalf("line %d: %s", i, line)
		}
	}
	if !strings.Contains(lines[0], `"id":9007199254740993`) || !strings.Contains(lines[0], `"capabilities":{"tools":{}}`) || !strings.Contains(lines[1], `"id":"abc"`) {
		t.Fatal(out.String())
	}
}

func TestServeCancelDuringRead(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- (Server{}).Serve(ctx, r, io.Discard) }()
	// A partial line synchronizes with Scan without closing either end.
	if _, err := io.WriteString(w, "{"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve still waiting for stdin after cancellation")
	}
}

func TestServeReadError(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	want := errors.New("read failed")
	if err := w.CloseWithError(want); err != nil {
		t.Fatal(err)
	}
	if err := (Server{}).Serve(context.Background(), r, io.Discard); !errors.Is(err, want) {
		t.Fatalf("Serve returned %v", err)
	}
}

func TestEmptyToolsAndNullArguments(t *testing.T) {
	var s Server
	ctx := context.Background()
	list := s.handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	raw, err := json.Marshal(list.Result)
	if err != nil || string(raw) != `{"tools":[]}` {
		t.Fatalf("empty list: %s, %v", raw, err)
	}
	calls := 0
	s.Tools = []Tool{{Name: "noop", Call: func(_ context.Context, args json.RawMessage) (any, error) {
		calls++
		if string(args) != "{}" {
			t.Fatalf("arguments = %q", args)
		}
		return true, nil
	}}}
	for _, params := range []string{`{"name":"noop"}`, `{"name":"noop","arguments":null}`, `{"name":"noop","arguments":{}}`} {
		reply := s.handle(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":`+params+`}`))
		if reply.Error != nil {
			t.Fatal(reply.Error)
		}
	}
	if calls != 3 {
		t.Fatalf("got %d calls", calls)
	}
}
