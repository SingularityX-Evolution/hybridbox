package agent

import (
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

func TestToolchainOptInSurvivesAdmission(t *testing.T) {
	for _, requested := range []bool{false, true} {
		a, rt, _, c := fixture(t)
		c.Sandbox.Toolchains = requested
		a.desired.Commands[0] = c
		a.desired.Sandboxes[0] = c.Sandbox
		if err := a.command(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if rt.creates != 1 || rt.last.Toolchains != requested || len(rt.last.Mounts) != 0 {
			t.Fatal("lost or synthesized toolchain request")
		}
		if requested && warmpool.Eligible(rt.last) {
			t.Fatal("claimed a blank without the toolchain layer")
		}
		other := rt.last
		other.Toolchains = !requested
		if runtimeutil.SameMachine(rt.last, other) {
			t.Fatal("changed immutable toolchain request")
		}
	}
}
