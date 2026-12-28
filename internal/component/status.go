package component

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

type Build struct {
	Version       string   `json:"version,omitempty"`
	BuildRevision string   `json:"build_revision,omitempty"`
	ProtocolMin   int      `json:"protocol_min,omitempty"`
	ProtocolMax   int      `json:"protocol_max,omitempty"`
	Features      []string `json:"features,omitempty"`
}

// Normalize validates the reportable subset of a helper reply before it
// crosses the guest boundary or enters the persistent inventory.
func (b *Build) Normalize() bool {
	b.Version = Version(b.Version)
	if b.BuildRevision != "" && !ValidRevision(b.BuildRevision) || b.ProtocolMin < 0 || b.ProtocolMax < b.ProtocolMin || b.ProtocolMax > 65535 || b.ProtocolMin == 0 && b.ProtocolMax != 0 || len(b.Features) > 32 {
		return false
	}
	// New action names require an explicit review before persistence.
	for _, f := range b.Features {
		if !slices.Contains([]string{"component_status_v1", "ssh_access_v1", "revocation_events", "listening_ports", "proxy_public_web", "probe", "ready", "exec", "list-ports", "ssh-serve", "mount"}, f) {
			return false
		}
	}
	return true
}

type Status struct {
	Build
	NodeID          string    `json:"node_id,omitempty"`
	Role            string    `json:"role"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	ArtifactSHA256  string    `json:"artifact_sha256,omitempty"`
	ReleaseSeq      int64     `json:"release_seq"`
	InstanceID      string    `json:"instance_id,omitempty"`
	NodeLeaseEpoch  int64     `json:"node_lease_epoch,omitempty"`
	LeaseEpoch      int64     `json:"lease_epoch"`
	ObservedAt      time.Time `json:"observed_at"`
	EffectiveMode   Mode      `json:"effective_update_mode,omitempty"`
	UpdatePhase     string    `json:"update_phase,omitempty"`
	ActiveStreams   int       `json:"active_streams"`
	InflightOps     int       `json:"inflight_ops,omitempty"`
	StorageBlockers []string  `json:"storage_blockers,omitempty"`
	GuestHelpers    []Guest   `json:"guest_helpers,omitempty"`
}

type Guest struct {
	Build
	SandboxID  string `json:"sandbox_id"`
	Generation int64  `json:"generation"`
	BootID     string `json:"boot_id"`
	Expected   string `json:"expected_sha256,omitempty"`
	Measured   string `json:"measured_sha256,omitempty"`
}

var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var revision = regexp.MustCompile("^[0-9a-f]{7,64}$")

func ValidDigest(s string) bool   { return digest.MatchString(s) }
func ValidRevision(s string) bool { return revision.MatchString(s) }

func RuntimeBuild(version string, features ...string) Build {
	if version == "" {
		version = "dev"
	}
	b := Build{Version: version, ProtocolMin: 1, ProtocolMax: 1, Features: features}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && ValidRevision(s.Value) {
				b.BuildRevision = s.Value
			}
			if s.Key == "vcs.modified" && s.Value == "true" {
				b.Version = Unknown
			}
		}
	}
	return b
}

// PinExecutable starts hashing the captured executable immediately, even if
// no caller needs the result. Never reopen a replaced path on a later poll.
func PinExecutable() func() string {
	path, err := os.Executable()
	if runtime.GOOS == "linux" {
		path, err = "/proc/self/exe", nil
	}
	if err != nil {
		return func() string { return Unknown }
	}
	f, err := os.Open(path)
	if err != nil {
		return func() string { return Unknown }
	}
	once := sync.OnceValue(func() string {
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return Unknown
		}
		return hex.EncodeToString(h.Sum(nil))
	})
	go once()
	return once
}
