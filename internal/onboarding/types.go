// Package onboarding installs a versioned, independently verified Mac or Linux node.
package onboarding

import (
	"encoding/json"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const BootstrapPath = "/api/node-onboarding/bootstrap"
const PairPath = "/api/node-onboarding/sessions/"

// Bootstrap is received only from the administrator-selected, system-trusted
// HTTPS origin. Its release key and control CA are pinned in private node state.
type Bootstrap struct {
	SupportedTargets []string                 `json:"supported_targets,omitempty"`
	Releases         map[string]SignedRelease `json:"releases,omitempty"`
	Version          string                   `json:"version"`
	ControlURL       string                   `json:"control_url"`
	CA               string                   `json:"ca"`
	GrantPublicKey   string                   `json:"grant_public_key"`
	Release          SignedRelease            `json:"release"`
}
type SignedRelease struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	PublicKey string `json:"public_key"`
}

// Artifact names are a closed set, not arbitrary installation paths. Only lima
// may be tar.gz; its contents are confined to the release's lima directory.
type Artifact struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	Format         string `json:"format"`
	UnpackedSHA256 string `json:"unpacked_sha256,omitempty"`
	UnpackedSize   int64  `json:"unpacked_size,omitempty"`
}
type Release struct {
	Version     string               `json:"version"`
	OS          string               `json:"os"`
	Arch        string               `json:"arch"`
	Artifacts   []Artifact           `json:"artifacts"`
	Environment protocol.Environment `json:"environment"`
	RelayRegion json.RawMessage      `json:"relay_region"`
}
