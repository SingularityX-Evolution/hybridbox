package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestSSHProxyDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		err        error
		want, hint string
	}{
		{fmt.Errorf("open: %w", transport.ErrSSHDenied), "denied", "public key"},
		{transport.ErrPortForwardAuthorizationDenied, "denied", "permissions"},
		{&client.Error{Status: 403, Message: "private"}, "denied", "permissions"},
		{transport.ErrSSHControlUnreachable, "control_unreachable", "connectivity"},
	} {
		got := sshProxyDiagnostic(tc.err)
		if d := classify(got); d.Retryable != (tc.want == "control_unreachable") || d.Exit != map[string]int{"denied": 3, "control_unreachable": 75}[tc.want] {
			t.Errorf("exit classification: %+v", d)
		}
		if !strings.HasPrefix(got.Error(), tc.want+":") || !strings.Contains(got.Error(), tc.hint) || strings.Contains(got.Error(), "private") {
			t.Errorf("diagnostic: %v", got)
		}
	}
	for _, e := range []error{nil, io.EOF, errors.New("connection reset by peer")} {
		if sshProxyDiagnostic(e) != e {
			t.Fatal("misattributed unknown failure")
		}
	}
}
