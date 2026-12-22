package agent

import (
	"context"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func init() {
	warmPoolClaim = func(ctx context.Context, rt protocol.Runtime, s protocol.Sandbox) (protocol.RuntimeState, bool, error) {
		if p, ok := rt.(protocol.WarmPoolRuntime); ok {
			return p.ClaimWarmVM(ctx, s)
		}
		return protocol.RuntimeState{}, false, nil
	}
}
