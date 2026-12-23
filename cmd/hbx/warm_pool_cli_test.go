//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWarmPoolParentHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h", "help"} {
		t.Run(arg, func(t *testing.T) {
			var output bytes.Buffer
			err := run(t.Context(), []string{"node", "warm-pool", arg}, nil, &output, &output)
			if err != nil || !strings.Contains(output.String(), "hbx node warm-pool status") {
				t.Fatalf("output=%q err=%v", output.String(), err)
			}
		})
	}
}

func TestWarmPoolStatusFlags(t *testing.T) {
	for _, args := range [][]string{{"start"}, {"status", "extra"}, {"status", "--node", "../bad"}, {"status", "--bad"}} {
		var output bytes.Buffer
		if err := run(t.Context(), append([]string{"node", "warm-pool"}, args...), nil, &output, &output); err == nil {
			t.Fatal(args)
		}
	}
	var output bytes.Buffer
	_ = run(t.Context(), []string{"node", "warm-pool", "status", "--help"}, nil, &output, &output)
	if !strings.Contains(output.String(), "-json") || !strings.Contains(output.String(), "-node") {
		t.Fatal(output.String())
	}
}
