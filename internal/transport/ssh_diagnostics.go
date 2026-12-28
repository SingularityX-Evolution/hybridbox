package transport

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

var (
	ErrSSHDenied             = errors.New("SSH access denied or revoked")
	ErrSSHControlUnreachable = errors.New("the node could not confirm SSH access with the control plane")
)

const (
	sshDenied        = "denied"
	sshUnreachable   = "control_unreachable"
	sshStatusRequest = "ssh-status-v1"
)

// An established SSH connection is a raw byte stream. Never append a control
// frame to it. Keep a bounded, short-lived record of failures for an optional
// read-only query from the same authenticated peer after the stream closes.
type sshStop struct {
	grant, stream, reason string
	when                  time.Time
}

func (s *Server) removeSSHLocked(c net.Conn) {
	h := s.sshStreams[c]
	if h == nil {
		return
	}
	if reason := h.stopReason(); reason != "" {
		if len(s.sshStops) == 4*protocol.MaxSSHStreams {
			s.sshStops = s.sshStops[1:]
		}
		s.sshStops = append(s.sshStops, sshStop{s.active[c].ID, s.portStreams[c].id, reason, time.Now()})
	}
	delete(s.sshStreams, c)
	if len(s.sshStreams) == 0 && s.sshCancel != nil {
		s.sshCancel()
	}
}

func (h *sshGuard) stopReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failure != "" {
		return h.failure
	}
	// Socket deadlines can wake bridge before the watchdog goroutine runs.
	if !time.Now().Before(h.deadline) {
		if h.deadline.Equal(h.windowEnd) {
			return sshUnreachable
		}
		return sshDenied
	}
	return ""
}

// The otherwise invalid combination of an operation selector and a renewal
// target is never dispatched to admission or renewal, even on an old node.
// handleWithPeer has already verified the signature and grant lifetime.
func (s *Server) sshStatus(g protocol.Grant, peer string, h protocol.ConnectHeader) response {
	if !g.ValidSSHScope() || peer == "" || g.SourcePeerKey != peer || g.TargetNodeID != s.cfg.NodeID ||
		h.Exec != nil || h.Terminal != nil || !protocol.ValidID(h.Renew.StreamID) {
		return response{Denied: true}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, guard := range s.sshStreams {
		if s.active[c].ID == g.ID && s.portStreams[c].id == h.Renew.StreamID {
			return response{SSHStatus: guard.stopReason()}
		}
	}
	for i := len(s.sshStops) - 1; i >= 0; i-- {
		v := s.sshStops[i]
		if time.Since(v.when) > 10*time.Second {
			break
		}
		if v.grant == g.ID && v.stream == h.Renew.StreamID {
			return response{SSHStatus: v.reason}
		}
	}
	return response{}
}

func sshDiagnostic(status string, fallback error) error {
	switch status {
	case sshDenied:
		return ErrSSHDenied
	case sshUnreachable:
		return ErrSSHControlUnreachable
	}
	return fallback
}

func (c *Client) sshDisconnect(ctx context.Context, signed protocol.SignedGrant, id string, cause error) error {
	ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: signed, StreamID: sshStatusRequest, Renew: &protocol.StreamRenewal{StreamID: id}})
	if err != nil {
		return cause
	}
	defer conn.Close()
	var r response
	if readFrame(conn, &r) != nil {
		return cause
	}
	return sshDiagnostic(r.SSHStatus, cause)
}

// SSHDisconnect asks the node once, after data forwarding has stopped. A
// normal EOF, old node or lost diagnostic channel preserves the original result.
func (s *PortForwardSession) SSHDisconnect(ctx context.Context, c *Client, stream net.Conn, cause error) error {
	conn, ok := stream.(*PortForwardConn)
	if !ok || ctx.Err() != nil || errors.Is(cause, ErrPortForwardAuthorizationDenied) {
		return cause
	}
	s.mu.Lock()
	signed, action := s.signed, s.grant.Action
	s.mu.Unlock()
	if action != protocol.ActionSSHTunnel {
		return cause
	}
	return c.sshDisconnect(ctx, signed, conn.StreamID(), cause)
}
