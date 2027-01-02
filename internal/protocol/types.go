// Package protocol defines the versioned contract shared by control, node and CLI.
package protocol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
)

const Version = "v1"

var validID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func ValidID(s string) bool { return validID.MatchString(s) }
func NewID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "-" + hex.EncodeToString(b)
}

type Capability struct {
	EphemeralWorkDiskSupported bool              `json:"ephemeral_work_disk_supported,omitempty"`
	BDSReplica                 bool              `json:"bds_replica,omitempty"`
	BDS                        bool              `json:"bds,omitempty"`
	Runtime                    string            `json:"runtime"`
	Arch                       string            `json:"arch"`
	Available                  bool              `json:"available"`
	NetworkIsolation           bool              `json:"network_isolation"`
	Reason                     string            `json:"reason,omitempty"`
	Topology                   *NodeCapabilities `json:"topology,omitempty"`
	ResourceSizing             bool              `json:"resource_sizing,omitempty"`
	ResourceLimits             *NodeLimits       `json:"resource_limits,omitempty"`
}
type Node struct {
	TrustTier      string             `json:"trust_tier,omitempty"`
	VersionSummary *component.Summary `json:"version_summary,omitempty"`

	Role             NodeRole         `json:"role,omitempty"`
	ComputeQuota     *int             `json:"compute_quota,omitempty"`
	OrgID            string           `json:"org_id,omitempty"`
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Project          string           `json:"project"`
	Owner            string           `json:"owner"`
	OwnerKind        string           `json:"owner_kind,omitempty"`
	EnrolledBy       string           `json:"enrolled_by,omitempty"`
	Limits           *NodeLimits      `json:"limits,omitempty"`
	Status           *NodeStatus      `json:"status,omitempty"`
	Setup            *NodeSetupStatus `json:"setup,omitempty"`
	AccessVerifiedAt time.Time        `json:"access_verified_at,omitempty"`
	AccessLeaseEpoch int64            `json:"access_lease_epoch,omitempty"`
	Capabilities     []Capability     `json:"capabilities"`
	Address          string           `json:"address,omitempty"`
	PeerKey          string           `json:"peer_key,omitempty"`
	LastSeen         time.Time        `json:"last_seen"`
	Revoked          bool             `json:"revoked"`
}

// Catalog is the user-scoped directory snapshot. Transport identities remain
// available only through authorized connection grants, never this inventory.
type Catalog struct {
	// A nil slice means the control plane did not report creator liveness.
	OnlineCreatorIDs []string         `json:"online_creator_ids"`
	Nodes            []Node           `json:"nodes"`
	Sandboxes        []Sandbox        `json:"sandboxes"`
	Operations       []Operation      `json:"operations"`
	Storage          []StorageProfile `json:"storage"`
	Processes        []ProcessStatus  `json:"processes,omitempty"`
}

type Resources struct {
	VCPU      int         `json:"vcpu"`
	MemoryMiB int         `json:"memory_mib"`
	DiskGiB   int         `json:"disk_gib"`
	GPU       *GPURequest `json:"gpu,omitempty"`
}
type Environment struct {
	ID           string `json:"id"`
	Arch         string `json:"arch"`
	Image        string `json:"image"`
	ImageSHA256  string `json:"image_sha256"`
	Kernel       string `json:"kernel,omitempty"`
	KernelSHA256 string `json:"kernel_sha256,omitempty"`
	HelperPath   string `json:"helper_path,omitempty"`
}
type Mount struct {
	Driver   string `json:"driver,omitempty"`
	Dataset  string `json:"dataset"`
	Target   string `json:"target"`
	Required bool   `json:"required"`
	ReadOnly bool   `json:"read_only"`
}

// CreateSandboxRequest shares the existing sandbox wire format.
type CreateSandboxRequest = Sandbox

type Sandbox struct {
	Toolchains        bool              `json:"toolchains,omitempty"`
	VolumeDurability  DurabilityMode    `json:"volume_durability,omitempty"`
	SecurityTier      string            `json:"security_tier,omitempty"`
	Capsule           *CapsuleBinding   `json:"capsule,omitempty"`
	WorkDiskPolicy    string            `json:"work_disk_policy,omitempty"`
	LeaseTTLSeconds   int64             `json:"lease_ttl_seconds,omitempty"`
	LeaseID           string            `json:"lease_id,omitempty"`
	LeaseEpoch        uint64            `json:"lease_epoch,omitempty"`
	LeaseExpiresAt    time.Time         `json:"lease_expires_at,omitzero"`
	LeaseExpired      bool              `json:"lease_expired,omitempty"`
	LeasePhase        string            `json:"lease_phase,omitempty"`
	WorkDiskState     string            `json:"work_disk_state,omitempty"`
	AlertCode         string            `json:"alert_code,omitempty"`
	TeardownReceipt   *TeardownReceipt  `json:"teardown_receipt,omitempty"`
	VolumeWriterEpoch uint64            `json:"volume_writer_epoch,omitempty"`
	VolumeID          string            `json:"volume_id,omitempty"`
	FromSnapshotID    string            `json:"from_snapshot_id,omitempty"`
	OrgID             string            `json:"org_id,omitempty"`
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Project           string            `json:"project"`
	Owner             string            `json:"owner"`
	Access            *SandboxAccess    `json:"access,omitempty"`
	NodeID            string            `json:"node_id"`
	Runtime           string            `json:"runtime"`
	Environment       Environment       `json:"environment"`
	Resources         Resources         `json:"resources"`
	NetworkPolicy     *NetworkPolicy    `json:"network_policy,omitempty"`
	WorkloadIdentity  *WorkloadIdentity `json:"workload_identity,omitempty"`
	Mounts            []Mount           `json:"mounts,omitempty"`
	TrustedLab        bool              `json:"trusted_lab"`
	AccessRevoked     bool              `json:"access_revoked"`
	Desired           string            `json:"desired"`
	Observed          string            `json:"observed"`
	Readiness         string            `json:"readiness"`
	Reason            string            `json:"reason,omitempty"`
	Revision          int64             `json:"revision"`
	Generation        int64             `json:"generation"`
	BootID            string            `json:"boot_id,omitempty"`
	WorkDiskID        string            `json:"work_disk_id"`
	ListeningPorts    []ListeningPort   `json:"listening_ports,omitempty"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

func VolumeRuntime(name string) bool { return name == "linux-firecracker" || name == "mac-vz" }

// HasLocality also catches incomplete bindings before any warm or clone path.
func (s Sandbox) HasLocality() bool {
	return s.Capsule != nil || s.NetworkPolicy != nil && s.NetworkPolicy.Locality != nil
}

func (s Sandbox) Validate() error {
	if n := s.NetworkPolicy; n != nil && n.Locality != nil {
		if !VolumeRuntime(s.Runtime) || s.TrustedLab || (s.Project != "" && s.Project != n.Locality.Project) {
			return fmt.Errorf("locality requires isolated Firecracker or Mac VZ in the bound project")
		}
		// Create requests have no writer epoch until control binds the volume.
		if s.VolumeID != "" && s.VolumeWriterEpoch != 0 && s.Capsule == nil {
			return fmt.Errorf("locality writer requires a capsule binding")
		}
	}
	if c := s.Capsule; c != nil && (c.Validate() != nil || c.VolumeID != s.VolumeID || c.Project != s.Project || s.NetworkPolicy == nil || s.NetworkPolicy.Locality == nil || *s.NetworkPolicy.Locality != c.Profile) {
		return fmt.Errorf("invalid capsule binding")
	}
	if !s.VolumeDurability.Valid() || s.VolumeDurability != "" && s.VolumeID == "" || s.VolumeID != "" && (!ValidVolumeID(s.VolumeID) || !VolumeRuntime(s.Runtime)) {
		return fmt.Errorf("a valid volume ID and a BDS runtime are required")
	}
	if s.FromSnapshotID != "" && !ValidID(s.FromSnapshotID) {
		return fmt.Errorf("invalid source snapshot ID")
	}
	if !ValidID(s.ID) || !ValidID(s.NodeID) || !ValidID(s.Name) || !ValidID(s.WorkDiskID) {
		return fmt.Errorf("invalid sandbox, node, name or disk ID")
	}
	if s.Runtime != "mac-vz" && s.Runtime != "linux-firecracker" && s.Runtime != "linux-gpu" {
		return fmt.Errorf("unsupported runtime %q", s.Runtime)
	}
	if s.Resources.VCPU < 1 || s.Resources.MemoryMiB < 256 || s.Resources.DiskGiB < 1 {
		return fmt.Errorf("invalid resource request")
	}
	if s.Resources.GPU != nil {
		if err := s.Resources.GPU.Validate(); err != nil {
			return err
		}
	}
	if s.WorkloadIdentity != nil {
		if err := s.WorkloadIdentity.Validate(); err != nil {
			return err
		}
	}
	if s.NetworkPolicy != nil {
		if err := s.NetworkPolicy.Validate(); err != nil {
			return err
		}
	}
	return nil
}

type Operation struct {
	OrgID            string    `json:"org_id,omitempty"`
	ID               string    `json:"id"`
	IdempotencyKey   string    `json:"idempotency_key"`
	Actor            string    `json:"actor"`
	Project          string    `json:"project"`
	NodeID           string    `json:"node_id"`
	SandboxID        string    `json:"sandbox_id"`
	Action           string    `json:"action"`
	Resize           *VMSizing `json:"resize,omitempty"`
	ExpectedRevision int64     `json:"expected_revision"`
	State            string    `json:"state"`
	Error            string    `json:"error,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}
type Command struct {
	BypassWarmPool     bool                    `json:"bypass_warm_pool,omitempty"`
	Snapshot           *Snapshot               `json:"snapshot,omitempty"`
	SnapshotTicket     *SnapshotTransferTicket `json:"snapshot_ticket,omitempty"`
	Operation          Operation               `json:"operation"`
	Sandbox            Sandbox                 `json:"sandbox"`
	StorageProfiles    []StorageProfile        `json:"storage_profiles,omitempty"`
	ResizeRecoveryOnly bool                    `json:"resize_recovery_only,omitempty"`
}
type RuntimeState struct {
	// Local measurements only. Keep legacy observation and operation JSON unchanged.
	ExpectedHelperSHA256 string           `json:"-"`
	MeasuredHelperSHA256 string           `json:"-"`
	HelperBuild          *component.Build `json:"-"`

	ID      string `json:"id"`
	State   string `json:"state"`
	Ready   bool   `json:"ready"`
	Reason  string `json:"reason,omitempty"`
	BootID  string `json:"boot_id,omitempty"`
	Unclean bool   `json:"unclean"`
}
type GuestEndpoint struct {
	Address        string `json:"address"`
	User           string `json:"user"`
	PrivateKeyPath string `json:"private_key_path"`
	KnownHostsPath string `json:"known_hosts_path"`
}
type Runtime interface {
	Probe(context.Context) Capability
	Create(context.Context, Sandbox) (RuntimeState, error)
	Inspect(context.Context, string) (RuntimeState, error)
	Start(context.Context, Sandbox) (RuntimeState, error)
	Stop(context.Context, string, bool) (RuntimeState, error)
	DeleteCompute(context.Context, string) error
	Endpoint(context.Context, string) (GuestEndpoint, error)
}
type ExecRequest struct {
	Argv           []string          `json:"argv"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Stdin          []byte            `json:"stdin,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	PTY            bool              `json:"pty,omitempty"`
}
type ExecResult struct {
	Stdout   []byte `json:"stdout"`
	Stderr   []byte `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
}
type Service struct {
	ID        string `json:"id"`
	SandboxID string `json:"sandbox_id"`
	Name      string `json:"name"`
	Port      int    `json:"port"`
	Project   string `json:"project"`
	Owner     string `json:"owner"`
}
type Link struct {
	ID              string `json:"id"`
	Project         string `json:"project"`
	Owner           string `json:"owner"`
	SourceSandboxID string `json:"source_sandbox_id"`
	TargetSandboxID string `json:"target_sandbox_id"`
	ServiceID       string `json:"service_id"`
	ListenPort      int    `json:"listen_port"`
	Revoked         bool   `json:"revoked"`
}
type Grant struct {
	TargetBootID     string     `json:"target_boot_id,omitempty"`
	SSHHostKeySHA256 string     `json:"ssh_host_key_sha256,omitempty"`
	SSHKeyRevision   int64      `json:"ssh_key_revision,omitempty"`
	SSHProfile       SSHProfile `json:"ssh_profile,omitempty"`
	ID               string     `json:"id"`
	Actor            string     `json:"actor"`
	Project          string     `json:"project"`
	SourcePeerKey    string     `json:"source_peer_key"`
	SourceNodeID     string     `json:"source_node_id,omitempty"`
	SourceSandboxID  string     `json:"source_sandbox_id,omitempty"`
	SourceGeneration int64      `json:"source_generation,omitempty"`
	TargetNodeID     string     `json:"target_node_id"`
	TargetSandboxID  string     `json:"target_sandbox_id"`
	TargetGeneration int64      `json:"target_generation"`
	TargetLeaseEpoch int64      `json:"target_lease_epoch,omitempty"`
	SourceLeaseEpoch int64      `json:"source_lease_epoch,omitempty"`
	ProbeNonce       string     `json:"probe_nonce,omitempty"`
	Action           string     `json:"action"`
	ServiceID        string     `json:"service_id,omitempty"`
	TargetPort       int        `json:"target_port,omitempty"`
	LinkID           string     `json:"link_id,omitempty"`
	PolicyRevision   int64      `json:"policy_revision"`
	IssuedAt         time.Time  `json:"issued_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
}
type SignedGrant struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}
type ConnectionRequest struct {
	SSHProfile    SSHProfile `json:"ssh_profile,omitempty"`
	SandboxID     string     `json:"sandbox_id"`
	Action        string     `json:"action"`
	ServiceID     string     `json:"service_id,omitempty"`
	TargetPort    int        `json:"target_port,omitempty"`
	SourcePeerKey string     `json:"source_peer_key"`
	LinkID        string     `json:"link_id,omitempty"`
}
type Connection struct {
	SSH     *SSHBinding `json:"ssh,omitempty"`
	Address string      `json:"address"`
	Grant   SignedGrant `json:"grant"`
}
type StreamRenewal struct {
	StreamID string `json:"stream_id,omitempty"`
}
type ConnectHeader struct {
	Grant    SignedGrant      `json:"grant"`
	Exec     *ExecRequest     `json:"exec,omitempty"`
	Terminal *TerminalRequest `json:"terminal,omitempty"`
	StreamID string           `json:"stream_id,omitempty"`
	Renew    *StreamRenewal   `json:"renew,omitempty"`
}
type StorageProfile struct {
	*StorageCredentialInfo
	CredentialMode string         `json:"credential_mode,omitempty"`
	SecretID       string         `json:"secret_id,omitempty"`
	ID             string         `json:"id"`
	Project        string         `json:"project"`
	Name           string         `json:"name"`
	MetaURL        string         `json:"meta_url"`
	SecretRef      string         `json:"secret_ref,omitempty"`
	ReadOnly       bool           `json:"read_only"`
	Driver         string         `json:"driver,omitempty"`
	LayerFS        *LayerFSConfig `json:"layerfs,omitempty"`
	JuiceFS        *JuiceFSConfig `json:"juicefs,omitempty"`
	SSHFS          *SSHFSConfig   `json:"sshfs,omitempty"`
	OSSFS          *OSSFSConfig   `json:"ossfs,omitempty"`
}
type Report struct {
	Status       *NodeStatus       `json:"status,omitempty"`
	LeaseEpoch   int64             `json:"lease_epoch,omitempty"`
	InstanceID   string            `json:"instance_id,omitempty"`
	Capabilities []Capability      `json:"capabilities,omitempty"`
	Address      string            `json:"address,omitempty"`
	PeerKey      string            `json:"peer_key,omitempty"`
	Results      []OperationResult `json:"results,omitempty"`
	Observations []Observation     `json:"observations,omitempty"`
}
type OperationResult struct {
	Snapshot    *SnapshotOperationResult `json:"snapshot,omitempty"`
	OperationID string                   `json:"operation_id"`
	State       string                   `json:"state"`
	Error       string                   `json:"error,omitempty"`
	Runtime     RuntimeState             `json:"runtime"`
	Resized     VMSizing                 `json:"resized,omitzero"`
}
type Observation struct {
	TeardownReceipt *TeardownReceipt     `json:"teardown_receipt,omitempty"`
	Revision        int64                `json:"revision"`
	SandboxID       string               `json:"sandbox_id"`
	Generation      int64                `json:"generation"`
	Runtime         RuntimeState         `json:"runtime"`
	Workload        *WorkloadObservation `json:"workload,omitempty"`
}
type Desired struct {
	SupportsComponentStatusV1 bool  `json:"supports_component_status_v1,omitempty"`
	UpdatePolicyRevision      int64 `json:"update_policy_revision,omitempty"`

	SupportsSSHAccessV1      bool                 `json:"supports_ssh_access_v1,omitempty"`
	SSHTargets               []string             `json:"ssh_targets,omitempty"`
	Processes                []ProcessCommand     `json:"processes,omitempty"`
	Credentials              []CredentialDelivery `json:"credentials,omitempty"`
	LeaseEpoch               int64                `json:"lease_epoch,omitempty"`
	Commands                 []Command            `json:"commands"`
	Sandboxes                []Sandbox            `json:"sandboxes"`
	Services                 []Service            `json:"services"`
	Links                    []Link               `json:"links"`
	RevokedGrants            []string             `json:"revoked_grants"`
	PolicyRevision           int64                `json:"policy_revision"`
	GrantPublicKey           string               `json:"grant_public_key"`
	SupportsListeningPorts   bool                 `json:"supports_listening_ports,omitempty"`
	SupportsRevocationEvents bool                 `json:"supports_revocation_events,omitempty"`
}

// NodeEvents carries push-notified revocations returned by GET /v1/nodes/self/events.
type NodeEvents struct {
	RevokedSandboxes []string `json:"revoked_sandboxes,omitempty"`
	Seq              uint64   `json:"seq"`
	PolicyRevision   int64    `json:"policy_revision,omitempty"`
	RevokedGrants    []string `json:"revoked_grants,omitempty"`
	RevokedLinks     []string `json:"revoked_links,omitempty"`
	StopStreams      bool     `json:"stop_streams,omitempty"`
}
type EnrollmentRequest struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	CSR   string `json:"csr"`
}
type EnrollmentResponse struct {
	Node           Node   `json:"node"`
	Certificate    string `json:"certificate"`
	CA             string `json:"ca"`
	GrantPublicKey string `json:"grant_public_key"`
}
type ActionRequest struct {
	Action           string    `json:"action"`
	ExpectedRevision int64     `json:"expected_revision"`
	Resize           *VMSizing `json:"resize,omitempty"`
}
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
