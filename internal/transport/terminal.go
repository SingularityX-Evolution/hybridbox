package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const maxTerminalFrame = 128 << 10

func validOperationPayload(action string, h protocol.ConnectHeader) bool {
	switch action {
	case "exec":
		return (h.Exec != nil) != (h.Terminal != nil) && h.StreamID == "" && h.Renew == nil
	case "connect", "node-probe", "egress":
		return h.Exec == nil && h.Terminal == nil && h.StreamID == "" && h.Renew == nil
	case protocol.ActionSSHTunnel:
		return h.Exec == nil && h.Terminal == nil && ((h.Renew == nil && protocol.ValidID(h.StreamID)) || (h.Renew != nil && h.StreamID == "" && protocol.ValidID(h.Renew.StreamID)))
	case "port-forward":
		if h.Exec != nil || h.Terminal != nil {
			return false
		}
		if h.Renew != nil {
			return h.StreamID == "" && (h.Renew.StreamID == "" || protocol.ValidID(h.Renew.StreamID))
		}
		return h.StreamID == "" || protocol.ValidID(h.StreamID)
	default:
		return false
	}
}

func readTerminalFrame(r io.Reader, message *protocol.TerminalMessage) error {
	return readTerminalWireFrame(r, message)
}

func readTerminalWireFrame(r io.Reader, message any) error {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return err
	}
	if n == 0 || n > maxTerminalFrame {
		return errors.New("terminal frame exceeds limit")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	return json.Unmarshal(raw, message)
}

func (s *Server) serveTerminal(ctx context.Context, conn net.Conn, sandbox protocol.Sandbox, request protocol.TerminalRequest) {
	s.serveTerminalSession(ctx, conn, sandbox, request, nil, 5*time.Minute)
}

// terminalControl stays inside the encrypted node transport. It is never a
// guest input or a browser TerminalMessage.
type terminalControl struct {
	Type  string                `json:"type"`
	Grant *protocol.SignedGrant `json:"grant,omitempty"`
}

func (s *Server) serveTerminalSession(parent context.Context, conn net.Conn, sandbox protocol.Sandbox, request protocol.TerminalRequest, renew func(protocol.SignedGrant) error, idle time.Duration) {
	if s.cfg.Terminal == nil || request.Validate() != nil {
		_ = writeFrame(conn, response{Error: "terminal unavailable or invalid dimensions"})
		return
	}
	if err := writeFrame(conn, response{OK: true, TerminalRenewal: renew != nil}); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	activity := newTerminalActivity(ctx, conn, cancel, idle)
	receive := func() (protocol.TerminalMessage, error) {
		for {
			var frame struct {
				protocol.TerminalMessage
				Grant *protocol.SignedGrant `json:"grant,omitempty"`
			}
			if err := readTerminalWireFrame(conn, &frame); err != nil {
				// Read and write deadlines may fire separately. Once the read
				// times out, close both directions before the shell can send
				// an exit frame through a still-writable connection.
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					cancel()
					_ = conn.Close()
				}
				return frame.TerminalMessage, err
			}
			m := frame.TerminalMessage
			if m.Type == "renew" {
				if renew == nil || frame.Grant == nil || len(m.Data) != 0 || m.Cols != 0 || m.Rows != 0 || m.State != "" || m.Error != "" || m.ExitCode != 0 {
					cancel()
					_ = conn.Close()
					return m, errors.New("invalid terminal renewal")
				}
				if err := renew(*frame.Grant); err != nil {
					cancel()
					_ = conn.Close()
					return m, err
				}
				continue
			}
			if frame.Grant != nil {
				return m, errors.New("unexpected terminal grant")
			}
			if err := m.ValidateInput(); err != nil {
				return m, err
			}
			if m.Type == "input" && !activity() {
				return m, errors.New("terminal idle timeout")
			}
			return m, nil
		}
	}
	var mu sync.Mutex
	send := func(m protocol.TerminalMessage) error {
		mu.Lock()
		defer mu.Unlock()
		if err := writeFrame(conn, m); err != nil {
			return err
		}
		if m.Type == "output" && len(m.Data) != 0 && !activity() {
			return errors.New("terminal idle timeout")
		}
		return nil
	}
	result, err := s.cfg.Terminal(ctx, sandbox, request, receive, send)
	// Cancellation can wake the shell before the idle monitor closes the
	// connection. Never race that close with a final exit frame.
	if ctx.Err() != nil {
		return
	}
	message := protocol.TerminalMessage{Type: "exit", State: result.State, ExitCode: result.ExitCode}
	if err != nil || result.State != "completed" {
		message.State, message.ExitCode = "unknown", -1
		message.Error = "terminal disconnected; execution outcome unknown; do not replay input"
	}
	_ = send(message)
}

// TerminalStream allows exactly one reader; Send serializes concurrent writes.
// Authorization may be renewed in place; renewal never replays guest input.
type TerminalStream struct {
	conn      net.Conn
	mu        sync.Mutex
	grant     protocol.Grant
	renewable bool
	done      chan struct{}
	once      sync.Once
}

func (c *Client) Terminal(ctx context.Context, grant protocol.SignedGrant, request protocol.TerminalRequest) (*TerminalStream, error) {
	if err := request.Validate(); err != nil {
		return nil, err
	}
	g, err := terminalGrant(grant, time.Now())
	if err != nil {
		return nil, err
	}
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: grant, Terminal: &request})
	if err != nil {
		return nil, err
	}
	var response response
	if err = readFrame(conn, &response); err != nil {
		conn.Close()
		return nil, err
	}
	if !response.OK {
		conn.Close()
		return nil, errors.New("terminal authorization or capability denied")
	}
	if err := conn.SetDeadline(g.ExpiresAt); err != nil {
		conn.Close()
		return nil, err
	}
	return &TerminalStream{conn: conn, grant: g, renewable: response.TerminalRenewal, done: make(chan struct{})}, nil
}
func (t *TerminalStream) Close() error {
	t.once.Do(func() {
		if t.done != nil {
			close(t.done)
		}
	})
	return t.conn.Close()
}

// Renewable reports whether the node negotiated in-place terminal renewal.
func (t *TerminalStream) Renewable() bool { return t.renewable }

// Renew sends a signed lease on the existing stream. The node independently
// verifies its signature and policy; rejection terminates this same stream.
func (t *TerminalStream) Renew(signed protocol.SignedGrant) error {
	if !t.Renewable() {
		return errors.New("node does not support terminal renewal; upgrade the node")
	}
	g, err := terminalGrant(signed, time.Now())
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := validateTerminalRenewal(t.grant, g, time.Now()); err != nil {
		return err
	}
	if err := writeFrame(t.conn, terminalControl{Type: "renew", Grant: &signed}); err != nil {
		return err
	}
	if err := t.conn.SetDeadline(g.ExpiresAt); err != nil {
		return err
	}
	t.grant = g
	return nil
}
func (t *TerminalStream) Send(message protocol.TerminalMessage) error {
	if err := message.ValidateInput(); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return writeFrame(t.conn, message)
}
func (t *TerminalStream) Receive() (protocol.TerminalMessage, error) {
	var message protocol.TerminalMessage
	err := readTerminalFrame(t.conn, &message)
	if err != nil {
		_ = t.Close()
	}
	return message, err
}

// terminalGrant checks the client-visible lease shape. Cryptographic validation
// belongs to the node, which has the control plane's signing public key.
func terminalGrant(signed protocol.SignedGrant, now time.Time) (protocol.Grant, error) {
	var g protocol.Grant
	if len(signed.Payload) > 16384 || len(signed.Signature) != 86 {
		return g, errors.New("invalid terminal grant size")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil || len(raw) > 16384 {
		return g, errors.New("invalid terminal grant payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || len(sig) != 64 {
		return g, errors.New("invalid terminal grant signature")
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return g, errors.New("noncanonical terminal grant payload")
	}
	if g.Action != "exec" || g.LinkID != "" || g.ServiceID != "" || g.SourceSandboxID != "" || g.SourceNodeID != "" || g.SourceGeneration != 0 || g.SourceLeaseEpoch != 0 || g.ProbeNonce != "" || !protocol.ValidID(g.ID) || g.Actor == "" || g.Project == "" || !ValidPeerKey(g.SourcePeerKey) || !protocol.ValidID(g.TargetNodeID) || !protocol.ValidID(g.TargetSandboxID) || g.TargetGeneration < 1 || g.TargetLeaseEpoch < 0 || g.PolicyRevision < 0 || g.IssuedAt.IsZero() || g.IssuedAt.After(now) || !g.ExpiresAt.After(now) || g.ExpiresAt.Sub(g.IssuedAt) > authz.MaxGrantTTL {
		return g, errors.New("invalid or expired terminal grant")
	}
	return g, nil
}

func validateTerminalRenewal(old, next protocol.Grant, now time.Time) error {
	if !now.Before(old.ExpiresAt) || !next.IssuedAt.After(old.IssuedAt) || !next.ExpiresAt.After(old.ExpiresAt) || next.PolicyRevision < old.PolicyRevision {
		return errors.New("terminal renewal is expired or not monotonic")
	}
	old.IssuedAt, old.ExpiresAt, old.PolicyRevision = next.IssuedAt, next.ExpiresAt, next.PolicyRevision
	if old != next || next.Action != "exec" || next.LinkID != "" {
		return errors.New("terminal renewal changed authorization scope")
	}
	return nil
}
