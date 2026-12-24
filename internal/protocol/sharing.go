package protocol

// SandboxAccess is computed for the requesting member, never persisted with a VM.
type SandboxAccess struct {
	View   bool `json:"view"`
	Use    bool `json:"use"`
	Manage bool `json:"manage"`
	Share  bool `json:"share"`
	Delete bool `json:"delete"`
}

type Member struct {
	UserProfile
	Subject string `json:"subject"`
	Role    string `json:"role"`
}

type SandboxShare struct {
	Subject    string `json:"subject"`
	Permission string `json:"permission"`
}

type SandboxShares struct {
	Shares []SandboxShare `json:"shares"`
}
