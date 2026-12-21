package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestTerminalPayloadRequiresExecAuthorization(t *testing.T) {
	terminal := &protocol.TerminalRequest{Cols: 80, Rows: 24}
	for _, tc := range []struct {
		action string
		header protocol.ConnectHeader
		valid  bool
	}{
		{"exec", protocol.ConnectHeader{Terminal: terminal}, true},
		{"exec", protocol.ConnectHeader{Exec: &protocol.ExecRequest{}}, true},
		{"connect", protocol.ConnectHeader{}, true},
		{"exec", protocol.ConnectHeader{}, false},
		{"exec", protocol.ConnectHeader{Exec: &protocol.ExecRequest{}, Terminal: terminal}, false},
		{"connect", protocol.ConnectHeader{Terminal: terminal}, false},
		{"terminal", protocol.ConnectHeader{Terminal: terminal}, false},
	} {
		if got := validOperationPayload(tc.action, tc.header); got != tc.valid {
			t.Fatalf("%s payload=%+v got %v", tc.action, tc.header, got)
		}
	}
}

func TestTerminalFramesBoundAllocation(t *testing.T) {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(maxTerminalFrame+1))
	var m protocol.TerminalMessage
	if err := readTerminalFrame(&b, &m); err == nil {
		t.Fatal("oversize frame allowed")
	}
}

func TestTerminalStreamInputOutputResizeAndExit(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(3 * time.Second))
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	server := &Server{cfg: Config{Terminal: func(_ context.Context, _ protocol.Sandbox, request protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
		if request.Cols != 80 || request.Rows != 24 {
			return protocol.ExecResult{}, errors.New("wrong initial dimensions")
		}
		if err := send(protocol.TerminalMessage{Type: "ready"}); err != nil {
			return protocol.ExecResult{}, err
		}
		input, err := receive()
		if err != nil || input.Type != "input" || string(input.Data) != "\x03" {
			return protocol.ExecResult{}, errors.New("input changed")
		}
		resize, err := receive()
		if err != nil || resize.Type != "resize" || resize.Cols != 120 {
			return protocol.ExecResult{}, errors.New("resize changed")
		}
		if err := send(protocol.TerminalMessage{Type: "output", Data: []byte("\x1b[31mred\x1b[0m")}); err != nil {
			return protocol.ExecResult{}, err
		}
		return protocol.ExecResult{State: "completed", ExitCode: 7}, nil
	}}}
	go server.serveTerminal(context.Background(), a, protocol.Sandbox{}, protocol.TerminalRequest{Cols: 80, Rows: 24})
	var accepted response
	if err := readFrame(b, &accepted); err != nil || !accepted.OK {
		t.Fatalf("%+v %v", accepted, err)
	}
	stream := &TerminalStream{conn: b}
	if m, err := stream.Receive(); err != nil || m.Type != "ready" {
		t.Fatalf("%+v %v", m, err)
	}
	if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("\x03")}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(protocol.TerminalMessage{Type: "resize", Cols: 120, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	if m, err := stream.Receive(); err != nil || string(m.Data) != "\x1b[31mred\x1b[0m" {
		t.Fatalf("%+v %v", m, err)
	}
	if m, err := stream.Receive(); err != nil || m.Type != "exit" || m.ExitCode != 7 || m.State != "completed" {
		t.Fatalf("%+v %v", m, err)
	}
}
