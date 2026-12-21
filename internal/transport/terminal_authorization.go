package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ErrTerminalAuthorizationDenied marks a permanent renewal denial. Callers
// should wrap it for authorization failures, including missing/revoked grants.
var ErrTerminalAuthorizationDenied = errors.New("terminal authorization denied")

func (s *Server) serveAuthorizedTerminal(parent context.Context, conn net.Conn, sandbox protocol.Sandbox, request protocol.TerminalRequest, initial protocol.Grant, peer string, idle time.Duration) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var mu sync.Mutex
	current := initial
	changed := make(chan struct{}, 1)
	if err := conn.SetDeadline(initial.ExpiresAt); err != nil {
		return
	}
	renew := func(signed protocol.SignedGrant) error {
		next, err := authz.Verify(s.cfg.GrantPublicKey, signed, time.Now())
		if err != nil {
			return err
		}
		mu.Lock()
		previous := current
		mu.Unlock()
		if err := validateTerminalRenewal(previous, next, time.Now()); err != nil {
			return err
		}
		if _, _, err := s.validate(ctx, next, peer); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		// Policy validation may take time: recheck the current lease immediately
		// before installing the new deadline, never reviving an expired stream.
		if err := validateTerminalRenewal(current, next, time.Now()); err != nil {
			return err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil || s.closed || s.revoked[next.ID] || s.revoked[next.LinkID] {
			return ErrTerminalAuthorizationDenied
		}
		if _, active := s.active[conn]; !active {
			return ErrTerminalAuthorizationDenied
		}
		if err := conn.SetDeadline(next.ExpiresAt); err != nil {
			return err
		}
		current, s.active[conn] = next, next
		select {
		case changed <- struct{}{}:
		default:
		}
		return nil
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		timer := time.NewTimer(time.Until(initial.ExpiresAt))
		defer timer.Stop()
		defer cancel()
		defer conn.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-timer.C:
				mu.Lock()
				expired := !time.Now().Before(current.ExpiresAt)
				mu.Unlock()
				if expired {
					return
				}
			case <-ticker.C:
				mu.Lock()
				checked := current
				mu.Unlock()
				if _, _, err := s.validate(ctx, checked, peer); err != nil {
					mu.Lock()
					unchanged := current == checked
					mu.Unlock()
					if unchanged {
						return
					}
				}
			}
			mu.Lock()
			timer.Reset(time.Until(current.ExpiresAt))
			mu.Unlock()
		}
	}()
	s.serveTerminalSession(ctx, conn, sandbox, request, renew, idle)
}

// newTerminalActivity returns a recorder for actual accepted input or delivered
// output. Control frames cannot reach it. An elapsed idle deadline is final.
func newTerminalActivity(ctx context.Context, conn net.Conn, cancel context.CancelFunc, idle time.Duration) func() bool {
	var mu sync.Mutex
	deadline := time.Now().Add(idle)
	changed := make(chan struct{}, 1)
	record := func() bool {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			cancel()
			_ = conn.Close()
			return false
		}
		deadline = time.Now().Add(idle)
		select {
		case changed <- struct{}{}:
		default:
		}
		return true
	}
	go func() {
		timer := time.NewTimer(idle)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-timer.C:
			}
			mu.Lock()
			remaining := time.Until(deadline)
			mu.Unlock()
			if remaining <= 0 {
				cancel()
				_ = conn.Close()
				return
			}
			timer.Reset(remaining)
		}
	}()
	return record
}

// MaintainTerminalAuthorization renews a terminal's existing authorization until
// cancellation or failure. It never reconnects or resends terminal input. The
// callback must honor its context and return ErrTerminalAuthorizationDenied for
// permanent denials. Other errors are retried while the current lease is valid.
func MaintainTerminalAuthorization(ctx context.Context, stream *TerminalStream, initial protocol.SignedGrant, renew func(context.Context) (protocol.SignedGrant, error)) error {
	return maintainTerminalAuthorization(ctx, stream, initial, renew, 10*time.Second)
}

func maintainTerminalAuthorization(ctx context.Context, stream *TerminalStream, initial protocol.SignedGrant, renew func(context.Context) (protocol.SignedGrant, error), requestTimeout time.Duration) error {
	defer stream.Close()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			_ = stream.Close()
		case <-stream.done:
		case <-finished:
		}
	}()
	if !stream.Renewable() {
		return errors.New("node does not support terminal renewal; upgrade the node")
	}
	current, err := terminalGrant(initial, time.Now())
	if err != nil {
		return err
	}
	if renew == nil {
		return errors.New("terminal renewal callback required")
	}
	wait := func(delay time.Duration) error {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stream.done:
			return net.ErrClosed
		case <-timer.C:
			return nil
		}
	}
	for {
		margin := min(30*time.Second, current.ExpiresAt.Sub(current.IssuedAt)/3)
		if err := wait(time.Until(current.ExpiresAt.Add(-margin))); err != nil {
			return err
		}
		for {
			if !time.Now().Before(current.ExpiresAt) {
				return errors.New("terminal authorization expired")
			}
			requestCtx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(requestTimeout), current.ExpiresAt))
			type result struct {
				signed protocol.SignedGrant
				err    error
			}
			completed := make(chan result, 1)
			go func() { signed, err := renew(requestCtx); completed <- result{signed, err} }()
			var response result
			select {
			case <-requestCtx.Done():
				requestErr := requestCtx.Err()
				cancel()
				// Do not overlap callbacks if one ignores cancellation. A cooperative
				// timeout can retry; a stuck callback remains bounded by the lease.
				expiry := time.NewTimer(time.Until(current.ExpiresAt))
				select {
				case <-completed:
					response.err = requestErr
				case <-ctx.Done():
					expiry.Stop()
					return ctx.Err()
				case <-stream.done:
					expiry.Stop()
					return net.ErrClosed
				case <-expiry.C:
					return errors.New("terminal authorization expired during renewal")
				}
				expiry.Stop()
			case <-stream.done:
				cancel()
				return net.ErrClosed
			case response = <-completed:
				cancel()
			}
			if response.err != nil {
				if errors.Is(response.err, ErrTerminalAuthorizationDenied) {
					return response.err
				}
				remaining := time.Until(current.ExpiresAt)
				if remaining <= 0 {
					return fmt.Errorf("terminal authorization expired: %w", response.err)
				}
				// Space retries even near expiry; the final wait cannot extend the lease.
				delay := min(time.Second, max(10*time.Millisecond, remaining/4), remaining)
				if err := wait(delay); err != nil {
					return err
				}
				continue
			}
			next, err := terminalGrant(response.signed, time.Now())
			if err != nil {
				return err
			}
			if err := validateTerminalRenewal(current, next, time.Now()); err != nil {
				return err
			}
			if err := stream.Renew(response.signed); err != nil {
				return err
			}
			current = next
			break
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
