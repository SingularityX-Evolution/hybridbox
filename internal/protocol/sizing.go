package protocol

import (
	"context"
	"errors"
	"fmt"
)

type VMSizing struct {
	VCPU      int `json:"vcpu"`
	MemoryMiB int `json:"memory_mib"`
}

func (r Resources) Sizing() VMSizing {
	return VMSizing{VCPU: r.VCPU, MemoryMiB: r.MemoryMiB}
}

func (v VMSizing) Apply(r Resources) Resources {
	r.VCPU, r.MemoryMiB = v.VCPU, v.MemoryMiB
	return r
}

func (v VMSizing) IsDefault() bool {
	return v.VCPU == 2 && v.MemoryMiB == 2048
}

func (v VMSizing) validateBounds() error {
	if v.VCPU < 1 || v.VCPU > 1024 {
		return errors.New("vCPU must be a positive integer up to 1024, subject to the target node limit")
	}
	if v.MemoryMiB < 512 || v.MemoryMiB > 16*1024*1024 || v.MemoryMiB%256 != 0 {
		return errors.New("RAM must be at least 512 MiB in increments of 256 MiB, subject to the target node limit")
	}
	return nil
}

func (v VMSizing) Validate(runtime string) error {
	if err := v.validateBounds(); err != nil {
		return err
	}
	switch runtime {
	case "mac-vz":
	case "linux-firecracker":
		if v.VCPU > 32 || (v.VCPU != 1 && v.VCPU%2 != 0) {
			return errors.New("Firecracker requires 1 vCPU or an even count from 2 to 32")
		}
	default:
		return fmt.Errorf("resource sizing is unavailable for runtime %q", runtime)
	}
	return nil
}

// ErrResizeRejected certifies that the runtime still has the original sizing.
// An ambiguous failure must be retried against the same machine and request.
var ErrResizeRejected = errors.New("resize rejected")

type StoppedResizer interface {
	ResizeStopped(ctx context.Context, original Sandbox, target VMSizing, recoveryOnly bool) (RuntimeState, error)
}
