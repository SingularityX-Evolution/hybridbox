//go:build !linux

package guest

import (
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func VerifyCapsule(protocol.CapsuleBinding) error { return errors.New("capsules require Linux") }
