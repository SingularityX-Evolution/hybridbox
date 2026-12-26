package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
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
