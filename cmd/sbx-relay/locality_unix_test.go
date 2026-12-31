//go:build linux || darwin

package main

import (
	"context"
	"testing"
)

func TestLocalityMissingOperatorInputs(t *testing.T) {
	for _, args := range [][]string{nil, {"--locality-local-upstream", "loc-demo=localhost:22"}, {"--locality-probe-file", "relative"}, {"--http", "localhost:0"}} {
		if localityRelay(context.Background(), args) == nil {
			t.Fatal("unsafe relay settings")
		}
	}
}
