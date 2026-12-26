// Package mcp serves line-delimited MCP requests on a private stdio stream.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
)

type Tool struct {
	Name        string                                              `json:"name"`
	Description string                                              `json:"description"`
	InputSchema map[string]any                                      `json:"inputSchema"`
	Call        func(context.Context, json.RawMessage) (any, error) `json:"-"`
}

var ErrArguments = errors.New("invalid tool arguments")

type Server struct {
	Version string
	Tools   []Tool
}

type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve processes calls in order. Only JSON-RPC responses go to out.
// The caller owns in and should close it after cancellation to release
// a reader still blocked in Read.
func (s Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	type input struct {
		line []byte
		err  error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lines := make(chan input)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(in)
		scanner.Buffer(make([]byte, 4096), 4<<20)
		for ctx.Err() == nil && scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			select {
			case lines <- input{line: bytes.Clone(line)}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case lines <- input{err: err}:
			case <-ctx.Done():
			}
		}
	}()
	enc := json.NewEncoder(out)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg, ok := <-lines:
			if err := ctx.Err(); err != nil {
				return err
			}
			if !ok || msg.err != nil {
				return msg.err
			}
			if reply := s.handle(ctx, msg.line); reply != nil {
				if err := enc.Encode(reply); err != nil {
					return err
				}
			}
		}
	}
}

func (s Server) handle(ctx context.Context, line []byte) *response {
	reply := &response{Version: "2.0"}
	fail := func(code int, message string) *response {
		reply.Error = &rpcError{code, message}
		return reply
	}
	if !json.Valid(line) {
		return fail(-32700, "Parse error")
	}
	var req request
	if json.Unmarshal(line, &req) != nil || req.Version != "2.0" || req.Method == "" {
		return fail(-32600, "Invalid Request")
	}
	// Notifications have no response and must never trigger a tool.
	if req.ID == nil {
		return nil
	}
	if c := req.ID[0]; c != '"' && c != '-' && (c < '0' || c > '9') {
		return fail(-32600, "Invalid request ID")
	}
	reply.ID = req.ID
	if len(req.Params) > 0 && req.Params[0] != '{' {
		return fail(-32602, "Expected object params")
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(req.Params, &p) != nil || p.ProtocolVersion == "" {
			return fail(-32602, "Expected protocolVersion")
		}
		switch p.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		default:
			p.ProtocolVersion = "2025-11-25"
		}
		reply.Result = map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": struct{}{}},
			"serverInfo":      map[string]string{"name": "hbx", "version": s.Version},
		}
	case "ping":
		reply.Result = struct{}{}
	case "tools/list":
		tools := s.Tools
		if tools == nil {
			tools = []Tool{}
		}
		reply.Result = map[string]any{"tools": tools}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(req.Params, &p) != nil || p.Name == "" {
			return fail(-32602, "Expected tool name and arguments")
		}
		if len(p.Arguments) == 0 || bytes.Equal(p.Arguments, []byte("null")) {
			p.Arguments = json.RawMessage("{}")
		}
		if p.Arguments[0] != '{' {
			return fail(-32602, "Expected object arguments")
		}
		for _, tool := range s.Tools {
			if p.Name != tool.Name {
				continue
			}
			result, err := tool.Call(ctx, p.Arguments)
			if errors.Is(err, ErrArguments) {
				return fail(-32602, err.Error())
			}
			var text string
			if err != nil {
				text = err.Error()
			} else {
				raw, e := json.Marshal(result)
				if e != nil {
					return fail(-32603, "Cannot encode tool result")
				}
				text = string(raw)
			}
			reply.Result = map[string]any{"content": []map[string]string{{"type": "text", "text": text}}, "isError": err != nil}
			return reply
		}
		return fail(-32602, "Unknown tool")
	default:
		return fail(-32601, "Method not found")
	}
	return reply
}
