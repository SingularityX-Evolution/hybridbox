package sshconfirm

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

func TestSSHConfirmClassification(t *testing.T) {
	for _, err := range []error{
		context.Canceled, errors.New("invalid control JSON response"),
		&url.Error{Err: x509.UnknownAuthorityError{}},
		&client.Error{Status: 401}, &client.Error{Status: 403}, &client.Error{Status: 404},
		&client.Error{Status: 409}, &client.Error{Status: 400},
		&client.Error{Status: 503, Code: "access_revoked"}, &client.Error{Status: 500, Code: "invalid_grant"},
		&client.Error{Status: 502, Code: "grant_revoked"}, &client.Error{Status: 503, Code: "lease_conflict"},
	} {
		if transientSSHConfirm(fmt.Errorf("wrapped: %w", err)) {
			t.Errorf("unexpected grace for %v", err)
		}
	}
	for _, err := range []error{
		context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET,
		&url.Error{Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		&client.Error{Status: 408}, &client.Error{Status: 429}, &client.Error{Status: 500}, &client.Error{Status: 503},
	} {
		if !transientSSHConfirm(fmt.Errorf("wrapped: %w", err)) {
			t.Errorf("not transient: %v", err)
		}
	}
}

func TestSSHConfirmPolicy(t *testing.T) {
	t.Setenv("HBX_SSH_CONFIRM_TIMEOUT", "800ms")
	t.Setenv("HBX_SSH_CONFIRM_GRACE", "5s")
	t.Setenv("HBX_SSH_CONFIRM_COOLDOWN", "3s")
	b, err := New()
	if err != nil || b.Window() != 5*time.Second || b.Timeout() != 800*time.Millisecond {
		t.Fatalf("%+v %v", b, err)
	}
	synctest.Test(t, func(t *testing.T) {
		end := time.Now().Add(b.Window())
		for _, base := range []time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 500 * time.Millisecond} {
			d, retry := b.Result(context.DeadlineExceeded, end)
			if !retry || d < base || d >= base+base/4 || b.AllowOpen(true) {
				t.Fatalf("wrong retry %v", d)
			}
			time.Sleep(d)
		}
		time.Sleep(time.Until(end))
		time.Sleep(time.Millisecond) // A delayed wakeup must not restart cooldown.
		if d, transient := b.Result(io.EOF, end); d != 0 || !transient || b.AllowOpen(true) {
			t.Fatal("expected open")
		}
		b.OnIdle()
		if !b.probeAfter.Equal(end.Add(b.cooldown)) {
			t.Fatalf("idle moved exhausted grace deadline to %v", b.probeAfter)
		}
		time.Sleep(time.Until(end.Add(b.cooldown)))
		if !b.AllowOpen(true) || b.AllowOpen(false) {
			t.Fatal("expected one half-open probe")
		}
		if d, transient := b.Result(&client.Error{Status: 403}, time.Time{}); d != 0 || transient || b.AllowOpen(true) {
			t.Fatal("node denial must re-open without retry")
		}
		b.OnIdle()
		if !b.probeAfter.Equal(time.Now().Add(b.cooldown)) {
			t.Fatal("node denial did not re-arm cooldown")
		}
		time.Sleep(b.cooldown)
		b.Result(nil, time.Time{})
		if !b.AllowOpen(false) || b.failures != 0 {
			t.Fatal("success did not reset breaker")
		}
	})
	for _, raw := range []string{"0s", "60s", "bad"} {
		t.Setenv("HBX_SSH_CONFIRM_GRACE", raw)
		if _, err := New(); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
