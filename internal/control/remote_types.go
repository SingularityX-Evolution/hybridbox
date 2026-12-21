package control

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ProviderCreateRequest describes a remote sandbox without provider credentials.
type ProviderCreateRequest struct {
	Name                    string            `json:"name"`
	TemplateID              string            `json:"templateId,omitempty"`
	TemplateVersion         string            `json:"templateVersion,omitempty"`
	SnapshotID              string            `json:"snapshotId,omitempty"`
	VCPUs                   int               `json:"vcpus,omitempty"`
	MemMiB                  int               `json:"memMiB,omitempty"`
	PersistentDiskGiB       int               `json:"persistentDiskGiB,omitempty"`
	AutoSuspendAfterSeconds *int              `json:"autoSuspendAfterSeconds,omitempty"`
	Metadata                map[string]string `json:"metadata,omitempty"`
}

type ProviderSpec struct {
	VCPUs             int `json:"vcpus"`
	MemMiB            int `json:"memMiB"`
	PersistentDiskGiB int `json:"persistentDiskGiB"`
	RootDiskGiB       int `json:"rootDiskGiB,omitempty"`
}

type ProviderTemplateRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type ProviderTemplate struct {
	ProviderTemplateRef
	Arch         string         `json:"arch"`
	Description  string         `json:"description,omitempty"`
	DefaultSpec  ProviderSpec   `json:"defaultSpec"`
	Sizes        []ProviderSpec `json:"sizes,omitempty"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Creatable    *bool          `json:"creatable,omitempty"`
	Hidden       bool           `json:"hidden,omitempty"`
	Latest       bool           `json:"latest,omitempty"`
	Default      bool           `json:"default,omitempty"`
}

type ProviderMachine struct {
	ID                      string              `json:"id"`
	Name                    string              `json:"name"`
	DesiredState            string              `json:"desiredState"`
	State                   string              `json:"state"`
	Revision                int64               `json:"revision"`
	OperationID             string              `json:"operationId,omitempty"`
	Template                ProviderTemplateRef `json:"template"`
	Spec                    ProviderSpec        `json:"spec"`
	Storage                 ProviderStorage     `json:"storage"`
	Runtime                 ProviderRuntime     `json:"runtime"`
	AutoSuspendAfterSeconds *int                `json:"autoSuspendAfterSeconds,omitempty"`
	Metadata                map[string]string   `json:"metadata,omitempty"`
	Vault                   bool                `json:"vault"`
	CreatedAt               time.Time           `json:"createdAt"`
	UpdatedAt               time.Time           `json:"updatedAt"`
}

type ProviderStorage struct {
	SizeGiB     int    `json:"sizeGiB"`
	MountPath   string `json:"mountPath"`
	Persistent  bool   `json:"persistent"`
	Synced      bool   `json:"synced"`
	SnapshotSeq int64  `json:"snapshotSeq,omitempty"`
}

type ProviderRuntime struct {
	Ready              bool `json:"ready"`
	ProcessesPreserved bool `json:"processesPreserved,omitempty"`
}

type ProviderOperation struct {
	ID        string            `json:"id"`
	MachineID string            `json:"machineId"`
	Type      string            `json:"type"`
	State     string            `json:"state"`
	Phase     string            `json:"phase,omitempty"`
	Error     *ProviderAPIError `json:"error,omitempty"`
	Machine   *ProviderMachine  `json:"machine,omitempty"`
	CreatedAt time.Time         `json:"createdAt"`
	UpdatedAt time.Time         `json:"updatedAt"`
}

type ProviderExecRequest struct {
	Argv           []string          `json:"argv,omitempty"`
	Cmd            string            `json:"cmd,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	Envs           map[string]string `json:"envs,omitempty"`
	Stdin          string            `json:"stdin,omitempty"`
	TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
}

type ProviderExecResult struct {
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	ExitCode    int    `json:"exitCode"`
	TimedOut    bool   `json:"timedOut"`
	Truncated   bool   `json:"truncated"`
	InvalidUTF8 bool   `json:"invalidUtf8,omitempty"`
	Signal      string `json:"signal,omitempty"`
	OOMKilled   bool   `json:"oomKilled,omitempty"`
}

// ProviderAPIError contains safe diagnostics only. Message never retains the upstream
// free-text body, which can echo commands, credential values or provider data.
type ProviderAPIError struct {
	Status      int    `json:"-"`
	Code        string `json:"code"`
	Message     string `json:"message"`
	RequestID   string `json:"requestId,omitempty"`
	OperationID string `json:"operationId,omitempty"`
	Retryable   bool   `json:"retryable"`
}

func (e *ProviderAPIError) Error() string {
	return fmt.Sprintf("remote provider request failed (HTTP %d, %s)", e.Status, e.Code)
}

// ProviderRequestError indicates that no usable provider result was received. Unknown
// means a mutation may have been accepted. Lifecycle retries must use their
// original idempotency key; exec must never be retried automatically.
type ProviderRequestError struct {
	Unknown bool
	Cause   error
}

func (e *ProviderRequestError) Error() string {
	if e.Unknown {
		return "remote provider request outcome is unknown"
	}
	return "remote provider response unavailable"
}
func (e *ProviderRequestError) Unwrap() error { return e.Cause }

var providerEnvName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func (input ProviderExecRequest) Validate() error {
	if (input.Cmd == "") == (len(input.Argv) == 0) || (len(input.Argv) > 0 && input.Argv[0] == "") ||
		input.TimeoutSeconds < 0 || input.TimeoutSeconds > 600 || len(input.Cmd) > 64<<10 ||
		strings.ContainsRune(input.Cmd, 0) || len(input.Cwd) > 4096 || strings.ContainsRune(input.Cwd, 0) ||
		!utf8.ValidString(input.Cmd) || !utf8.ValidString(input.Cwd) ||
		len(input.Stdin) > 1<<20 || !utf8.ValidString(input.Stdin) || len(input.Envs) > 256 {
		return errors.New("invalid remote exec request")
	}
	size := 0
	for _, arg := range input.Argv {
		size += len(arg) + 1
		if strings.ContainsRune(arg, 0) || !utf8.ValidString(arg) || size > 64<<10 {
			return errors.New("invalid remote argv")
		}
	}
	size += len(input.Cmd) + len(input.Cwd)
	for key, value := range input.Envs {
		size += len(key) + len(value)
		if !providerEnvName.MatchString(key) || strings.ContainsRune(value, 0) || !utf8.ValidString(value) || size > 128<<10 {
			return errors.New("invalid remote exec environment")
		}
	}
	return nil
}
