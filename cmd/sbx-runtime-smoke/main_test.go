package main

import (
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestCleanupCannotTreatUnknownOrRunningComputeAsSuccess(t *testing.T) {
	for _, state := range []string{"", "unknown", "running", "starting"} {
		if confirmedCleanup(protocol.RuntimeState{State: state}) == nil {
			t.Fatal("unconfirmed cleanup accepted", state)
		}
	}
	for _, state := range []string{"stopped", "deleted", "absent"} {
		if err := confirmedCleanup(protocol.RuntimeState{State: state}); err != nil {
			t.Fatal(err)
		}
	}
}
