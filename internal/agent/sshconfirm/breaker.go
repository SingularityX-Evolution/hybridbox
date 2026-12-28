// Package sshconfirm implements the node-side SSH confirmation policy.
package sshconfirm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

// One breaker per node. The transport serializes admission and results under
// its stream registry lock. Neither the RPC nor the retry delay holds that lock.
type Breaker struct {
	timeout, grace, cooldown time.Duration
	failures                 int
	probeAfter               time.Time
}

func New() (*Breaker, error) {
	b := &Breaker{timeout: 750 * time.Millisecond, grace: 4 * time.Second, cooldown: 2 * time.Second}
	for _, opt := range []struct {
		name   string
		dst    *time.Duration
		lo, hi time.Duration
	}{
		{"HBX_SSH_CONFIRM_TIMEOUT", &b.timeout, 100 * time.Millisecond, 900 * time.Millisecond},
		{"HBX_SSH_CONFIRM_GRACE", &b.grace, time.Second, 10 * time.Second},
		{"HBX_SSH_CONFIRM_COOLDOWN", &b.cooldown, time.Second, 10 * time.Second},
	} {
		if raw, ok := os.LookupEnv(opt.name); ok {
			d, err := time.ParseDuration(raw)
			if err != nil || d < opt.lo || d > opt.hi {
				return nil, fmt.Errorf("%s must be a duration in [%s, %s]", opt.name, opt.lo, opt.hi)
			}
			*opt.dst = d
		}
	}
	return b, nil
}

func (b *Breaker) Window() time.Duration  { return b.grace }
func (b *Breaker) Timeout() time.Duration { return b.timeout }

// A non-empty registry reserves the half-open probe until the batch completes.
// An idle node needs no polling or dummy (invalid) grants.
func (b *Breaker) AllowOpen(idle bool) bool {
	return b.failures == 0 || idle && !time.Now().Before(b.probeAfter)
}

// OnIdle drops unused grace when the last stream leaves without extending
// a cooldown already in progress.
func (b *Breaker) OnIdle() {
	if b.failures == 0 {
		return
	}
	if limit := time.Now().Add(b.cooldown); limit.Before(b.probeAfter) {
		b.probeAfter = limit
	}
}

// Result receives the earliest confirmation watchdog deadline in the batch.
// A zero deadline means that no established session can be protected.
func (b *Breaker) Result(err error, until time.Time) (time.Duration, bool) {
	if err == nil {
		b.failures = 0
		b.probeAfter = time.Time{}
		return 0, false
	}
	if !transientSSHConfirm(err) {
		// A denial is conclusive. Never retry it as a connectivity probe.
		if b.failures != 0 {
			b.probeAfter = time.Now().Add(b.cooldown)
		}
		return 0, false
	}
	b.failures++
	if until.IsZero() {
		// An initial open without established sessions has no grace.
		until = time.Now()
	}
	// Pre-arm the cooldown even if the last watchdog fires during backoff
	// and cancels the entire loop before another result can arrive.
	b.probeAfter = until.Add(b.cooldown)
	remaining := time.Until(until)
	if remaining <= 0 {
		return 0, true
	}
	base := 500 * time.Millisecond
	switch b.failures {
	case 1:
		base = 50 * time.Millisecond
	case 2:
		base = 100 * time.Millisecond
	}
	delay := base + rand.N(base/4)
	return min(delay, remaining), true
}

// Only positively identified transient failures earn grace. A wrapped HTTP
// rejection (even an inconsistent 5xx carrying a denial code) takes priority.
func transientSSHConfirm(err error) bool {
	var api *client.Error
	if errors.As(err, &api) {
		code := strings.ReplaceAll(strings.ToLower(api.Code), "-", "_")
		if strings.Contains(code, "revok") || strings.Contains(code, "revocation") || strings.Contains(code, "denied") || strings.Contains(code, "invalid_grant") || strings.Contains(code, "grant_invalid") {
			return false
		}
		switch code {
		case "unauthorized", "forbidden", "grant_expired", "lease_conflict", "lease_required", "stale_connection":
			return false
		}
		return api.Status == http.StatusRequestTimeout || api.Status == http.StatusTooManyRequests || api.Status >= 500 && api.Status < 600
	}
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	if errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &host) || errors.Is(err, context.Canceled) {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return op.Op == "dial" || op.Op == "read" || op.Op == "write" || op.Timeout()
	}
	var dns *net.DNSError
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.As(err, &dns) || errors.As(err, &ne) && ne.Timeout()
}
