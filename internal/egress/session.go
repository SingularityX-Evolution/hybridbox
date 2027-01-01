package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coder/websocket"
)

type creatorControl interface {
	OpenCreator(context.Context) (*websocket.Conn, error)
	CreatorAccepted(any, int64)
}

func loginRequired(err error) bool {
	var api *client.Error
	return errors.As(err, &api) && api.Status == 401
}

func transientSession(err error) bool {
	var api *client.Error
	if errors.As(err, &api) {
		switch api.Status {
		case 502, 503, 504:
			if api.Code == "invalid_response" || api.Code == "session_handshake" || api.Code == "" {
				return true
			}
		}
		_, retry := failureClass(err)
		return retry
	}
	switch websocket.CloseStatus(err) {
	case websocket.StatusGoingAway, websocket.StatusServiceRestart, websocket.StatusTryAgainLater, websocket.StatusAbnormalClosure:
		return true
	}
	_, retry := failureClass(err)
	return retry || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}

func retrySession(ctx context.Context, attempt int) bool {
	delay := 200 * time.Millisecond << min(attempt, 7)
	timer := time.NewTimer(delay + rand.N(delay/4))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (d *Daemon) serveSession(gen *serviceGeneration, c creatorControl, req Registration, previous *session, failed <-chan struct{}) error {
	// Both connection establishment and registration share the same deadline.
	start := time.Now()
	ctx, stop := context.WithTimeout(gen.ctx, protocol.CreatorRegisterTimeout)
	defer stop()
	ws, err := c.OpenCreator(ctx)
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4096)
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if err = ws.Write(ctx, websocket.MessageText, raw); err != nil {
		return err
	}
	kind, raw, err := ws.Read(ctx)
	diag.Record(ctx, "first_register", start, err, 0)
	if err != nil {
		return err
	}
	var receipt protocol.CreatorReceipt
	if kind != websocket.MessageText || json.Unmarshal(raw, &receipt) != nil {
		return errUnavailable
	}
	if receipt.Error != 0 {
		return &client.Error{Status: receipt.Error, Code: "session_handshake"}
	}
	var out NodeStatus
	if json.Unmarshal(receipt.Status, &out) != nil || out.NodeID != req.NodeID || out.Role != req.Role || out.ComputeQuota != 0 ||
		out.Status.State != "connected" || out.Status.ProxyKind != req.ProxyKind || out.Status.Mode != d.mode() || out.Status.Reason != "" ||
		receipt.Epoch <= previous.epoch {
		return errUnavailable
	}
	if ctx.Err() != nil || time.Since(start) >= protocol.CreatorRegisterTimeout {
		return context.DeadlineExceeded
	}
	stop()
	if !gen.acceptWithin(time.Now(), receipt.Epoch, true, protocol.CreatorRegisterTimeout, protocol.CreatorSessionTimeout) {
		return context.DeadlineExceeded
	}
	previous.peer, previous.epoch = req.PeerKey, receipt.Epoch
	notify := func() {
		c.CreatorAccepted(req, receipt.Epoch)
		if d.SessionAccepted != nil {
			d.SessionAccepted(req.InstanceID)
		} else if d.Accepted != nil {
			d.Accepted(req.InstanceID)
		}
	}
	notify()
	diag.Mark(gen.ctx, "ready")
	if d.Ready != nil {
		d.Ready(out)
	}
	// Always read, including between probes, so a peer close fences admission
	// immediately. No keepalive can extend the independent grant checks.
	acks := make(chan error)
	readCtx, cancel := context.WithCancel(gen.ctx)
	defer cancel()
	go func() {
		for {
			kind, raw, err := ws.Read(readCtx)
			if err == nil && (kind != websocket.MessageBinary || len(raw) != 0) {
				err = errUnavailable
			}
			select {
			case acks <- err:
			case <-readCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	// Pace probes from the last ACK so a delayed frame cannot bunch up
	// with the next one. The generation deadline still fences a lost ACK.
	timer := time.NewTimer(protocol.CreatorKeepalive)
	defer timer.Stop()
	pending := false
	for {
		select {
		case <-gen.ctx.Done():
			return context.Cause(gen.ctx)
		case <-failed:
			return errRecover
		case err := <-acks:
			if err != nil {
				return err
			}
			if !pending {
				return errUnavailable
			}
			if !gen.acceptWithin(time.Now(), receipt.Epoch, false, protocol.CreatorSessionTimeout, protocol.CreatorSessionTimeout) {
				return context.DeadlineExceeded
			}
			pending = false
			notify()
			timer.Reset(protocol.CreatorKeepalive)
		case <-timer.C:
			if err := ws.Write(gen.ctx, websocket.MessageBinary, nil); err != nil {
				return err
			}
			pending = true
		}
	}
}
