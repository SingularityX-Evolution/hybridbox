package protocol

import "errors"

type CoWMode string

const (
	CoWModeAuto      CoWMode = "auto"
	CoWModeOverlayRO CoWMode = "overlay-ro"
	CoWModeReflink   CoWMode = "reflink"
	CoWModeCopy      CoWMode = "copy"
)

func ValidCoWMode(mode CoWMode) bool {
	switch mode {
	case CoWModeAuto, CoWModeOverlayRO, CoWModeReflink, CoWModeCopy:
		return true
	}
	return false
}

type WarmPoolBucket struct {
	Environment string `json:"environment"`
	VCPU        int    `json:"vcpu"`
	MemoryMiB   int    `json:"memory_mib"`
	DiskGiB     int    `json:"disk_gib"`
	Target      int    `json:"target"`
}

func (b WarmPoolBucket) Validate() error {
	if !ValidID(b.Environment) || b.DiskGiB < 1 || b.Target < 0 {
		return errors.New("invalid warm pool bucket")
	}
	// The native runtime also checks platform and aggregate host limits.
	return (VMSizing{VCPU: b.VCPU, MemoryMiB: b.MemoryMiB}).validateBounds()
}

type WarmPoolBucketStatus struct {
	WarmPoolBucket
	Ready   int `json:"ready"`
	Warming int `json:"warming"`
}

type WarmPoolStatus struct {
	Buckets []WarmPoolBucketStatus `json:"buckets"`
}

func (s WarmPoolStatus) Validate() error {
	for _, b := range s.Buckets {
		if b.WarmPoolBucket.Validate() != nil || b.Ready < 0 || b.Warming < 0 {
			return errors.New("invalid warm pool status")
		}
	}
	return nil
}
