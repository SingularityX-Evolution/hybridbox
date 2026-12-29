//go:build !linux

package firecracker

import (
	"context"
	"errors"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *Adapter) startBridge(context.Context, protocol.Sandbox) (string, func(), error) {
	return "", nil, errors.New("BDS requires Linux Firecracker")
}
