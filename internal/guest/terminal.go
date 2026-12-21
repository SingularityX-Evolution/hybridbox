package guest

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// Terminal uses the same pinned host key and private guest identity as Run.
// Closing the stream closes its dedicated SSH session, never another session.
func (s *SSH) Terminal(parent context.Context, request protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
	unknown := protocol.ExecResult{State: "unknown", ExitCode: -1}
	if err := request.Validate(); err != nil {
		return unknown, err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	client, err := s.dial(ctx)
	if err != nil {
		return unknown, err
	}
	defer client.Close()
	go func() { <-ctx.Done(); _ = client.Close() }()
	session, err := client.NewSession()
	if err != nil {
		return unknown, err
	}
	defer session.Close()
	if err := session.RequestPty("xterm-256color", request.Rows, request.Cols, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}); err != nil {
		return unknown, err
	}
	input, err := session.StdinPipe()
	if err != nil {
		return unknown, err
	}
	writer := &terminalWriter{send: send, ready: make(chan struct{}), ctx: ctx}
	session.Stdout, session.Stderr = writer, writer
	if err := session.Shell(); err != nil {
		return unknown, err
	}
	if err := send(protocol.TerminalMessage{Type: "ready"}); err != nil {
		return unknown, err
	}
	close(writer.ready)
	go func() {
		defer cancel()
		for {
			message, err := receive()
			if err != nil || message.ValidateInput() != nil {
				return
			}
			switch message.Type {
			case "input":
				if _, err := input.Write(message.Data); err != nil {
					return
				}
			case "resize":
				if err := session.WindowChange(message.Rows, message.Cols); err != nil {
					return
				}
			case "close":
				return
			}
		}
	}()
	err = session.Wait()
	if ctx.Err() != nil {
		return unknown, ctx.Err()
	}
	if err == nil {
		return protocol.ExecResult{State: "completed", ExitCode: 0}, nil
	}
	var status *ssh.ExitError
	if errors.As(err, &status) && status.ExitStatus() >= 0 {
		return protocol.ExecResult{State: "completed", ExitCode: status.ExitStatus()}, nil
	}
	return unknown, err
}

type terminalWriter struct {
	mu    sync.Mutex
	send  func(protocol.TerminalMessage) error
	ready chan struct{}
	ctx   context.Context
}

func (w *terminalWriter) Write(p []byte) (int, error) {
	select {
	case <-w.ready:
	case <-w.ctx.Done():
		return 0, w.ctx.Err()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	written := 0
	for len(p) > 0 {
		n := min(len(p), 16<<10)
		if err := w.send(protocol.TerminalMessage{Type: "output", Data: p[:n]}); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

var _ io.Writer = (*terminalWriter)(nil)
