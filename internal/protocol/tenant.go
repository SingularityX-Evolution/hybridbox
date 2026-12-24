package protocol

import (
	"errors"
	"time"
)

type RegistrationMode string

const (
	RegistrationClosed     RegistrationMode = "closed"
	RegistrationOIDCDomain RegistrationMode = "oidc-domain"
	RegistrationOpen       RegistrationMode = "open"
)

type Organization struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Personal  bool      `json:"personal"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Disabled  bool      `json:"disabled"`
}

type Project struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"org_id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Disabled  bool      `json:"disabled"`
}

// UserProfile holds display-only claims. Only Subject identifies a principal.
type UserProfile struct {
	PreferredUsername string `json:"preferred_username,omitempty"`
	Name              string `json:"name,omitempty"`
	Email             string `json:"email,omitempty"`
}

type Workspace struct {
	ProjectID string `json:"project_id"`
	OrgID     string `json:"org_id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	OrgName   string `json:"org_name"`
	Personal  bool   `json:"personal"`
	Role      string `json:"role"`
}

type ProjectMember struct {
	UserProfile
	OrgID     string    `json:"org_id"`
	ProjectID string    `json:"project_id"`
	Subject   string    `json:"subject"`
	Role      string    `json:"role"`
	AddedBy   string    `json:"added_by"`
	AddedAt   time.Time `json:"added_at"`
	Revoked   bool      `json:"revoked"`
}

// Zero limits inherit policy defaults.
type QuotaSpec struct {
	MaxActiveSandboxes int `json:"max_active_sandboxes"`
	MaxActiveVCPU      int `json:"max_active_vcpu"`
	MaxActiveMemoryMiB int `json:"max_active_memory_mib"`
	MaxDiskGiB         int `json:"max_disk_gib"`
}

func (q QuotaSpec) Validate() error {
	if q.MaxActiveSandboxes < 0 || q.MaxActiveVCPU < 0 || q.MaxActiveMemoryMiB < 0 || q.MaxDiskGiB < 0 {
		return errors.New("quota limits must be non-negative")
	}
	return nil
}

type QuotaUsage struct {
	ActiveSandboxes   int `json:"active_sandboxes"`
	ReservedSandboxes int `json:"reserved_sandboxes"`
	ActiveVCPU        int `json:"active_vcpu"`
	ReservedVCPU      int `json:"reserved_vcpu"`
	ActiveMemoryMiB   int `json:"active_memory_mib"`
	ReservedMemoryMiB int `json:"reserved_memory_mib"`
	CommittedDiskGiB  int `json:"committed_disk_gib"`
}

type IdentityInfo struct {
	Workspaces    []Workspace     `json:"workspaces,omitempty"`
	CanCreateTeam bool            `json:"can_create_team"`
	Subject       string          `json:"subject"`
	Role          string          `json:"role"`
	Project       string          `json:"project"`
	OrgID         string          `json:"org_id,omitempty"`
	Projects      []ProjectMember `json:"projects,omitempty"`
	Quota         *QuotaSpec      `json:"quota,omitempty"`
}
