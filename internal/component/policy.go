// Package component defines the advisory update contract. It has no installer,
// transport, control-plane or host runtime dependencies.
package component

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const Unknown = "unknown"

var describe = regexp.MustCompile(`-[0-9]+-g[0-9a-f]+$`)

// Version deliberately excludes shortened tags, git describe, build metadata
// and dirty builds. Never pass Unknown to a SemVer comparator.
func Version(v string) string {
	if len(v) > 96 || v == "" || semver.Canonical(v) != v || describe.MatchString(v) || strings.Contains(strings.ToLower(v), "dirty") {
		return Unknown
	}
	return v
}

type Mode string

const (
	Off       Mode = "off"
	Notify    Mode = "notify"
	Security  Mode = "security-only"
	AutoMinor Mode = "auto-minor"
)

func (m Mode) Valid() bool { return m == Off || m == Notify || m == Security || m == AutoMinor }

// LocalMode has no remote inputs. A privileged installation needs its own
// setting, and simply enrolling a project device never implies delegation.
func LocalMode(setting Mode, delegated, privileged bool) (Mode, error) {
	if setting != "" {
		if !setting.Valid() {
			return Off, errors.New("invalid local update mode")
		}
		return setting, nil
	}
	if privileged {
		return Off, nil
	}
	if delegated {
		return Security, nil
	}
	return Notify, nil
}

type Policy struct {
	Schema            int      `json:"schema"`
	Revision          int64    `json:"revision"`
	Channel           string   `json:"channel"`
	ComponentStatusV1 bool     `json:"component_status_v1"`
	MinAgent          string   `json:"min_compatible_agent_version"`
	MinDaemon         string   `json:"min_compatible_daemon_version"`
	MinCLI            string   `json:"min_compatible_cli_version"`
	Targets           []Target `json:"targets"`
}
type Target struct {
	Role           string `json:"role"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Latest         string `json:"latest_version"`
	Recommended    string `json:"recommended_version"`
	Security       string `json:"security_version"`
	ProtocolMin    int    `json:"protocol_min"`
	ProtocolMax    int    `json:"protocol_max"`
	ReleaseSeq     int64  `json:"release_seq"`
	RolloutPercent int    `json:"rollout_percent"`
	DrainDeadline  string `json:"drain_deadline"`
}

func Platform(os, arch string) bool {
	return (os == "darwin" || os == "linux" || os == "windows") && (arch == "amd64" || arch == "arm64")
}

func (p Policy) minimum(role string) string {
	switch role {
	case "agent":
		return p.MinAgent
	case "daemon":
		return p.MinDaemon
	case "cli":
		return p.MinCLI
	}
	return ""
}

func (p Policy) Validate() error {
	if p.Schema != 1 || p.Revision <= 0 || !slices.Contains([]string{"stable", "beta", "preview", "canary"}, p.Channel) || len(p.Targets) == 0 || len(p.Targets) > 128 {
		return errors.New("invalid update policy header")
	}
	for _, v := range []string{p.MinAgent, p.MinDaemon, p.MinCLI} {
		if v != "" && Version(v) == Unknown {
			return errors.New("invalid compatibility floor")
		}
	}
	seen := map[[3]string]bool{}
	for _, t := range p.Targets {
		key := [3]string{t.Role, t.OS, t.Arch}
		if !slices.Contains([]string{"agent", "daemon", "cli", "host_helper", "guest_helper"}, t.Role) || !Platform(t.OS, t.Arch) || seen[key] ||
			t.ProtocolMin < 1 || t.ProtocolMax < t.ProtocolMin || t.ProtocolMax > 65535 || t.ReleaseSeq < 1 || t.RolloutPercent < 0 || t.RolloutPercent > 100 {
			return errors.New("invalid or duplicate update target")
		}
		seen[key] = true
		if Version(t.Latest) == Unknown || Version(t.Recommended) == Unknown || semver.Compare(t.Latest, t.Recommended) < 0 ||
			p.Channel == "stable" && semver.Prerelease(t.Recommended) != "" {
			return errors.New("invalid recommended release")
		}
		for _, v := range []string{t.Security, p.minimum(t.Role)} {
			if v != "" && (Version(v) == Unknown || semver.Compare(t.Recommended, v) < 0) {
				return errors.New("invalid release floor")
			}
		}
		if t.DrainDeadline != "" {
			deadline, err := time.Parse(time.RFC3339, t.DrainDeadline)
			if err != nil || deadline.IsZero() || deadline.UTC().Format(time.RFC3339) != t.DrainDeadline {
				return errors.New("expected absolute UTC drain deadline")
			}
		}
	}
	return nil
}

// Summary is the entire public projection. Never expose raw status reports.
type Summary struct {
	Running       string `json:"running_version"`
	Recommended   string `json:"recommended_version,omitempty"`
	State         string `json:"state"`
	WouldBlock    bool   `json:"would_block,omitempty"`
	DrainDeadline string `json:"drain_deadline,omitempty"`
	Digest        string `json:"digest_prefix,omitempty"`
}

func (p Policy) Assess(s Status, now time.Time) Summary {
	v := Version(s.Version)
	out := Summary{Running: v, State: Unknown}
	if v != Unknown && ValidDigest(s.ArtifactSHA256) {
		out.Digest = s.ArtifactSHA256[:12]
	}
	floor := p.minimum(s.Role)
	below := v != Unknown && floor != "" && semver.Compare(v, floor) < 0
	if below {
		out.State = "compatibility"
		out.WouldBlock = true
	}
	for _, t := range p.Targets {
		if t.Role != s.Role || t.OS != s.OS || t.Arch != s.Arch {
			continue
		}
		out.Recommended = t.Recommended
		if v == Unknown {
			break
		}
		security := t.Security != "" && semver.Compare(v, t.Security) < 0
		incompatible := below || s.ProtocolMin > 0 && (s.ProtocolMax < t.ProtocolMin || s.ProtocolMin > t.ProtocolMax)
		switch {
		case incompatible:
			out.State = "compatibility"
		case security:
			out.State = "security"
		case semver.Compare(v, t.Recommended) < 0:
			out.State = "available"
		default:
			out.State = "current"
		}
		if security || incompatible || out.State == "available" {
			out.DrainDeadline = t.DrainDeadline
		}
		deadline, err := time.Parse(time.RFC3339, t.DrainDeadline)
		out.WouldBlock = incompatible || security && err == nil && !now.Before(deadline)
		break
	}
	return out
}
