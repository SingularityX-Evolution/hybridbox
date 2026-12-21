package protocol

import "time"

// Remote resources are provider-managed machines, not enrolled host runtimes.
// In particular, deleting one deletes its provider disks as well as compute.
type RemoteCreateRequest struct {
	Name                    string `json:"name"`
	TemplateID              string `json:"template_id"`
	VCPU                    int    `json:"vcpu,omitempty"`
	MemoryMiB               int    `json:"memory_mib,omitempty"`
	AutoSuspendAfterSeconds *int   `json:"auto_suspend_after_seconds,omitempty"`
}

type RemoteActionRequest struct {
	Action        string `json:"action"`
	ConfirmDelete string `json:"confirm_delete,omitempty"`
}

type RemoteSandbox struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Project         string    `json:"project"`
	Owner           string    `json:"owner"`
	Provider        string    `json:"provider"`
	MachineID       string    `json:"machine_id,omitempty"`
	TemplateID      string    `json:"template_id"`
	State           string    `json:"state"`
	Ready           bool      `json:"ready"`
	Resources       Resources `json:"resources"`
	LastOperationID string    `json:"last_operation_id,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type RemoteOperation struct {
	ID                  string    `json:"id"`
	SandboxID           string    `json:"sandbox_id"`
	Action              string    `json:"action"`
	State               string    `json:"state"`
	Error               string    `json:"error,omitempty"`
	ProviderOperationID string    `json:"provider_operation_id,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

type RemoteExecResult struct {
	ExecResult
	TimedOut    bool `json:"timed_out"`
	Truncated   bool `json:"truncated"`
	InvalidUTF8 bool `json:"invalid_utf8"`
}

// Leave room for upstream and database overhead within the control request
// deadline (30 seconds) and the existing CLI HTTP timeout (35 seconds).
const RemoteExecMaxSeconds = 20
