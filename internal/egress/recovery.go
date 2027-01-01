package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/rand/v2"
	"net"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

var errRecover = errors.New("creator offline")

type session struct {
	peer  string
	epoch int64
}
type generationKey struct{}
type streamKey struct{}
type serviceGeneration struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	gate   *drainGate
	epoch  int64
	until  time.Time
	expiry *time.Timer
}

func (d *Daemon) setOffline() {
	g := &d.drain
	g.mu.Lock()
	defer g.mu.Unlock()
	g.offline = true
	g.changed()
}
func (d *Daemon) newGeneration(parent context.Context) *serviceGeneration {
	g := &d.drain
	gen := &serviceGeneration{gate: g}
	gen.ctx, gen.cancel = context.WithCancelCause(context.WithValue(parent, generationKey{}, gen))
	g.mu.Lock()
	g.generation = gen
	g.offline = true
	g.changed()
	g.mu.Unlock()
	return gen
}

// valid is called under the same lock as drain transitions. Registration
// must finish before admission, and no earlier context can ever reattach.
func (g *drainGate) valid(ctx context.Context, epoch int64) bool {
	gen := g.generation
	return ctx.Err() == nil && !g.offline && (gen == nil ||
		ctx.Value(generationKey{}) == gen && gen.ctx.Err() == nil && time.Now().Before(gen.until) &&
			(epoch == 0 || gen.epoch == 0 || gen.epoch == epoch))
}
func (gen *serviceGeneration) current() bool {
	g := gen.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.generation == gen && gen.ctx.Err() == nil
}
func (gen *serviceGeneration) deadline() time.Time {
	gen.gate.mu.Lock()
	defer gen.gate.mu.Unlock()
	return gen.until
}
func (gen *serviceGeneration) accept(start time.Time, epoch int64, first bool) bool {
	return gen.acceptWithin(start, epoch, first, checkTimeout, NodeTimeout)
}
func (gen *serviceGeneration) acceptWithin(start time.Time, epoch int64, first bool, budget, lifetime time.Duration) bool {
	g := gen.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.generation != gen || gen.ctx.Err() != nil || !time.Now().Before(start.Add(budget)) || !first && !time.Now().Before(gen.until) {
		return false
	}
	if gen.expiry != nil && !gen.expiry.Stop() {
		return false
	}
	gen.epoch = epoch
	gen.until = start.Add(lifetime)
	// Do not rely on the ticker, a callback, or a network operation returning.
	gen.expiry = time.AfterFunc(time.Until(gen.until), func() {
		diag.Mark(gen.ctx, "lease_timeout")
		gen.stopWithCause(context.DeadlineExceeded)
	})
	if first {
		g.offline = false
		g.changed()
	}
	return true
}
func (gen *serviceGeneration) stop() {
	gen.stopWithCause(nil)
}
func (gen *serviceGeneration) stopWithCause(cause error) {
	g := gen.gate
	g.mu.Lock()
	if g.generation != gen {
		g.mu.Unlock()
		return
	}
	if gen.expiry != nil {
		gen.expiry.Stop()
	}
	g.generation = nil
	g.offline = true
	g.changed()
	g.mu.Unlock()
	gen.cancel(cause)
	diag.Mark(gen.ctx, "offline")
}

func failureClass(err error) (string, bool) {
	var api *client.Error
	if errors.As(err, &api) {
		// An unknown or malformed code is never proof of availability loss.
		switch api.Code {
		case "timeout", "request_timeout", "rate_limited", "too_many_requests", "unavailable", "database_unavailable", "service_unavailable", "bad_gateway", "gateway_timeout", "temporarily_unavailable":
			switch api.Status {
			case 408, 429, 500, 502, 503, 504:
				return "unavailable", true
			}
		}
		return "rejected", false
	}
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var ne net.Error
	switch {
	case errors.As(err, &cert), errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &host):
		return "certificate", false
	case errors.Is(err, context.Canceled):
		return "canceled", false
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "rpc_timeout", true
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "reset", true
	case errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ECONNREFUSED):
		return "network", true
	case errors.Is(err, errUnavailable):
		return "inconsistent", false
	default:
		return "unknown", false
	}
}

// Retry GET only. Connected may mean a committed heartbeat whose reply
// was lost. The server must observe disconnection; local time is no proof.
func (d *Daemon) waitDisconnected(ctx context.Context, key string) bool {
	authAttempts := 0
	for i := 0; i < 6; i++ {
		delay := min(50*time.Millisecond<<i, 800*time.Millisecond)
		timer := time.NewTimer(delay + rand.N(delay/4))
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
		if d.DrainStats().Draining {
			return false
		}
		start := time.Now()
		read, stop := context.WithTimeout(diag.Begin(ctx), checkTimeout)
		var dir Directory
		err := d.Control.Do(read, "GET", "/v1/egress/nodes", nil, &dir, "")
		deadline, _ := read.Deadline()
		if err == nil && (read.Err() != nil || !time.Now().Before(deadline)) {
			err = context.DeadlineExceeded
		}
		diag.Record(read, "reconnect", start, err, 0)
		stop()
		if ctx.Err() != nil {
			return false
		}
		if err != nil {
			if loginRequired(err) && !d.Managed {
				if !retrySession(ctx, authAttempts) {
					return false
				}
				d.refreshLogin(ctx)
				authAttempts++
				i--
				continue
			}
			if _, retry := failureClass(err); !retry {
				return false
			}
			continue
		}
		if dir.GrantPublicKey != key {
			return false
		}
		state := ""
		for _, node := range dir.Nodes {
			if node.NodeID != d.NodeID {
				continue
			}
			if state != "" || node.Role != protocol.NodeRoleEgressOnly || node.ComputeQuota != 0 ||
				node.Status.Mode != protocol.EgressModeCreator || node.Status.ProxyKind != d.Upstream.Kind() ||
				node.Status.Reason != "" || (node.Status.State != "connected" && node.Status.State != "disconnected") {
				return false
			}
			state = node.Status.State
		}
		if state == "" {
			return false
		}
		if state == "disconnected" {
			return !d.DrainStats().Draining
		}
	}
	return false
}
