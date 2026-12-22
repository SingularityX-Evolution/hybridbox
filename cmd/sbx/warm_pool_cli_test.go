package main

import (
	"bytes"
	"strings"
	"testing"
)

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
