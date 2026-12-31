package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type VMLimits struct {
	MaxVCPUPerVM      int `json:"max_vcpu_per_vm,omitempty"`
	MaxMemoryMiBPerVM int `json:"max_memory_mib_per_vm,omitempty"`
	MaxDiskGiBPerVM   int `json:"max_disk_gib_per_vm,omitempty"`
}

func (v VMLimits) Validate() error {
	if v.MaxVCPUPerVM < 0 || v.MaxVCPUPerVM > 1024 ||
		v.MaxMemoryMiBPerVM < 0 || (v.MaxMemoryMiBPerVM > 0 && v.MaxMemoryMiBPerVM < 256) || v.MaxMemoryMiBPerVM > 16*1024*1024 ||
		v.MaxDiskGiBPerVM < 0 || v.MaxDiskGiBPerVM > 1024*1024 {
		return fmt.Errorf("invalid per-VM limits")
	}
	return nil
}

func (v VMLimits) Allows(r Resources) bool {
	return (v.MaxVCPUPerVM == 0 || r.VCPU <= v.MaxVCPUPerVM) &&
		(v.MaxMemoryMiBPerVM == 0 || r.MemoryMiB <= v.MaxMemoryMiBPerVM) &&
		(v.MaxDiskGiBPerVM == 0 || r.DiskGiB <= v.MaxDiskGiBPerVM)
}

func IntersectLimit(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	default:
		return min(a, b)
	}
}

func (v VMLimits) Intersect(other VMLimits) VMLimits {
	return VMLimits{
		MaxVCPUPerVM:      IntersectLimit(v.MaxVCPUPerVM, other.MaxVCPUPerVM),
		MaxMemoryMiBPerVM: IntersectLimit(v.MaxMemoryMiBPerVM, other.MaxMemoryMiBPerVM),
		MaxDiskGiBPerVM:   IntersectLimit(v.MaxDiskGiBPerVM, other.MaxDiskGiBPerVM),
	}
}

type NodeCapabilities struct {
	EgressModes []EgressMode `json:"egress_modes,omitempty"`
	VMLimits
	TotalVCPU            int                   `json:"total_vcpu"`
	AllocatableVCPU      int                   `json:"allocatable_vcpu"`
	TotalMemoryMiB       int                   `json:"total_memory_mib"`
	AllocatableMemoryMiB int                   `json:"allocatable_memory_mib"`
	NUMANodes            int                   `json:"numa_nodes"`
	VsockSupported       bool                  `json:"vsock_supported"`
	L4AllowlistSupported bool                  `json:"l4_allowlist_supported"`
	VsockEndpointKeys    []string              `json:"vsock_endpoint_keys,omitempty"`
	GPUDevices           []GPUDeviceCapability `json:"gpu_devices"`
}

type GPUDeviceCapability struct {
	Index          int      `json:"index"`
	Vendor         string   `json:"vendor"`
	Model          string   `json:"model"`
	UUID           string   `json:"uuid"`
	TotalVRAMMiB   int      `json:"total_vram_mib"`
	FreeVRAMMiB    int      `json:"free_vram_mib"`
	IsolationModes []string `json:"isolation_modes"`
	DriverVersion  string   `json:"driver_version"`
}

type GPURequest struct {
	Count      int    `json:"count"`
	Model      string `json:"model,omitempty"`
	MinVRAMMiB int    `json:"min_vram_mib,omitempty"`
	Isolation  string `json:"isolation"`
}

func ValidGPUIsolation(s string) bool { return s == "vfio" || s == "mig" || s == "cdi" }

func (g GPURequest) Validate() error {
	if g.Count < 1 || g.Count > 64 || g.MinVRAMMiB < 0 || g.MinVRAMMiB > 16*1024*1024 ||
		len(g.Model) > 128 || strings.ContainsAny(g.Model, "\x00\r\n") || !ValidGPUIsolation(g.Isolation) {
		return fmt.Errorf("invalid GPU resource request")
	}
	return nil
}

const (
	GuestSSHPort           = 22
	GuestDNSPort           = 53
	GuestEgressProxyPort   = 3128
	MaxListeningPorts      = 32
	MaxListeningProcessLen = 32
)

// IsReservedGuestPort reports whether port is an internal guest service port
// that must never be forwarded or exposed through port discovery.
func IsReservedGuestPort(port int) bool {
	switch port {
	case GuestSSHPort, GuestDNSPort, GuestEgressProxyPort:
		return true
	default:
		return false
	}
}

// IsBlockedGuestPort reports whether port is out of range, reserved by the
// platform, or assigned to a sandbox's NetworkPolicy.VsockForwards.
func IsBlockedGuestPort(port int, policy *NetworkPolicy) bool {
	if port < 1 || port > 65535 || IsReservedGuestPort(port) {
		return true
	}
	if policy != nil {
		for _, f := range policy.VsockForwards {
			if f.GuestPort == port {
				return true
			}
		}
	}
	return false
}

type NetworkPolicy struct {
	Locality            *LocalityProfile `json:"locality,omitempty"`
	ProxyPublicWeb      bool             `json:"proxy_public_web,omitempty"`
	EgressProfileID     string           `json:"egress_profile_id,omitempty"`
	EgressMode          EgressMode       `json:"egress_mode,omitempty"`
	EgressNodeID        string           `json:"egress_node_id,omitempty"`
	AllowPublicInternet bool             `json:"allow_public_internet"`
	L4Allowlist         []L4Endpoint     `json:"l4_allowlist,omitempty"`
	PreferVsock         bool             `json:"prefer_vsock,omitempty"`
	VsockForwards       []VsockForward   `json:"vsock_forwards,omitempty"`
}

type L4Endpoint struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol,omitempty"`
}

type VsockForward struct {
	GuestPort       int    `json:"guest_port"`
	HostEndpointKey string `json:"host_endpoint_key"`
}

func (p NetworkPolicy) Validate() error {
	if p.Locality != nil {
		if err := p.Locality.Check(&p); err != nil {
			return err
		}
	}
	if p.EgressMode == EgressModeRelay {
		if !ValidID(p.EgressProfileID) || !strings.HasPrefix(p.EgressProfileID, "egp-") || p.AllowPublicInternet || len(p.L4Allowlist) > 0 {
			return fmt.Errorf("relay requires an isolated profile")
		}
	} else if p.EgressProfileID != "" {
		return fmt.Errorf("profile requires relay")
	}
	if p.ProxyPublicWeb && !p.EgressMode.Tunnel() {
		return fmt.Errorf("proxy_public_web requires creator or relay")
	}
	switch p.EgressMode {
	case EgressModeCreator, EgressModeRelay:
		if !ValidID(p.EgressNodeID) {
			return fmt.Errorf("creator egress requires a valid node ID")
		}
	case "", EgressModeHost, EgressModeDisabled:
		if p.EgressMode == EgressModeDisabled && (p.AllowPublicInternet || len(p.L4Allowlist) > 0) {
			return fmt.Errorf("disabled egress cannot allow network destinations")
		}
		if p.EgressNodeID != "" {
			return fmt.Errorf("egress node requires creator mode")
		}
	default:
		return fmt.Errorf("invalid egress mode")
	}
	if len(p.L4Allowlist) > 64 || len(p.VsockForwards) > 32 {
		return fmt.Errorf("network policy exceeds endpoint limits")
	}
	seen := map[netip.AddrPort]bool{}
	for _, endpoint := range p.L4Allowlist {
		ip, err := netip.ParseAddr(endpoint.Address)
		if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() ||
			endpoint.Port < 1 || endpoint.Port > 65535 || (endpoint.Protocol != "" && endpoint.Protocol != "tcp") {
			return fmt.Errorf("L4 endpoint requires a unicast IP literal, TCP and port 1–65535")
		}
		key := netip.AddrPortFrom(ip, uint16(endpoint.Port))
		if seen[key] {
			return fmt.Errorf("duplicate L4 endpoint")
		}
		seen[key] = true
	}
	ports := map[int]bool{}
	for _, f := range p.VsockForwards {
		if !ValidID(f.HostEndpointKey) || f.GuestPort < 1 || f.GuestPort > 65535 || ports[f.GuestPort] {
			return fmt.Errorf("invalid or duplicate vsock forward")
		}
		ports[f.GuestPort] = true
	}
	return nil
}

const (
	MaxWorkloadTTLSeconds = 3600
	SecretRoot            = "/run/sbx-secrets"
)

// WorkloadIdentity labels are public certificate claims. Never include secrets.
type WorkloadIdentity struct {
	Instance   string            `json:"instance,omitempty"`
	TTLSeconds int               `json:"ttl_seconds,omitempty"`
	Labels     map[string]string `json:"labels"`
}

func (v *WorkloadIdentity) UnmarshalJSON(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("invalid workload identity encoding")
	}
	type wire WorkloadIdentity
	var raw wire
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	*v = WorkloadIdentity(raw)
	return nil
}

var workloadLabelKey = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,62}$`)

// BindingJSON is the certificate subject payload before base64url encoding.
// The caller fills any default instance before validation and issuance.
func (v WorkloadIdentity) BindingJSON() ([]byte, error) {
	v.TTLSeconds = 0
	binding, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(binding) > 4096 {
		return nil, fmt.Errorf("workload identity binding exceeds 4096 bytes")
	}
	return binding, nil
}

func (v WorkloadIdentity) Validate() error {
	valid := func(s string) bool {
		return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
	}
	if len(v.Labels) == 0 || len(v.Labels) > 32 ||
		(v.Instance != "" && !valid(v.Instance)) || v.TTLSeconds < 0 || v.TTLSeconds > MaxWorkloadTTLSeconds {
		return fmt.Errorf("invalid workload identity or TTL")
	}
	for key, value := range v.Labels {
		if !workloadLabelKey.MatchString(key) || !valid(value) {
			return fmt.Errorf("invalid workload label")
		}
		if strings.TrimSpace(value) == "" || strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return fmt.Errorf("invalid workload label value")
		}
	}
	_, err := v.BindingJSON()
	return err
}

type WorkloadCredential struct {
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type CredentialDelivery struct {
	WorkloadCredential
	SandboxID  string       `json:"sandbox_id"`
	Generation int64        `json:"generation"`
	Files      []SecretFile `json:"files"`
}

type SecretFile struct {
	TargetPath    string `json:"target_path"`
	ContentBase64 string `json:"content_base64"`
}

func (s SecretFile) Decode() ([]byte, error) {
	rel, ok := strings.CutPrefix(s.TargetPath, SecretRoot+"/")
	if !ok || rel == "" || path.Clean(rel) != rel || strings.HasPrefix(rel, "/") ||
		rel == ".." || strings.HasPrefix(rel, "../") || rel == "." || len(rel) > 512 ||
		strings.ContainsAny(rel, "\x00\r\n\\") || len(s.ContentBase64) > 384<<10 {
		return nil, fmt.Errorf("invalid guest secret path or size")
	}
	for component := range strings.SplitSeq(rel, "/") {
		if len(component) > 255 {
			return nil, fmt.Errorf("guest secret path component is too long")
		}
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s.ContentBase64)
	if err != nil || len(b) > 256<<10 {
		return nil, fmt.Errorf("invalid guest secret content")
	}
	return b, nil
}

type ProcessRequest struct {
	Name          string            `json:"name"`
	Argv          []string          `json:"argv"`
	Cwd           string            `json:"cwd,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	SecretFiles   []SecretFile      `json:"secret_files,omitempty"`
	RestartPolicy string            `json:"restart_policy,omitempty"`
}

var validEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (p ProcessRequest) Validate() error {
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 128 || strings.ContainsAny(p.Name, "\x00\r\n") || len(p.Argv) == 0 || p.Argv[0] == "" || len(p.Argv) > 256 ||
		len(p.Env) > 128 || len(p.SecretFiles) > 32 || strings.ContainsRune(p.Cwd, 0) ||
		(p.Cwd != "" && !path.IsAbs(p.Cwd)) ||
		(p.RestartPolicy != "" && p.RestartPolicy != "never" && p.RestartPolicy != "on-failure") {
		return fmt.Errorf("invalid process name, argv, cwd or restart policy")
	}
	size := len(p.Cwd)
	for _, a := range p.Argv {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("invalid argv")
		}
		size += len(a)
	}
	for k, v := range p.Env {
		if !validEnvName.MatchString(k) || strings.ContainsRune(v, 0) {
			return fmt.Errorf("invalid process environment")
		}
		size += len(k) + len(v)
	}
	seen := map[string]bool{}
	for _, secret := range p.SecretFiles {
		if _, err := secret.Decode(); err != nil {
			return err
		}
		name := secret.TargetPath
		if seen[name] || name == SecretRoot+"/mtls" || strings.HasPrefix(name, SecretRoot+"/mtls/") ||
			strings.HasPrefix(name, SecretRoot+"/.") {
			return fmt.Errorf("duplicate or reserved guest secret path")
		}
		seen[name] = true
		size += len(secret.ContentBase64) + len(name)
	}
	if size > 512<<10 {
		return fmt.Errorf("process request exceeds size limit")
	}
	return nil
}

type ProcessStatus struct {
	ID         string     `json:"id"`
	SandboxID  string     `json:"sandbox_id"`
	Name       string     `json:"name"`
	PID        int        `json:"pid"`
	Desired    string     `json:"desired"`
	State      string     `json:"state"`
	ExitCode   *int       `json:"exit_code,omitempty"`
	Signal     string     `json:"signal,omitempty"`
	OOMKilled  bool       `json:"oom_killed"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

type ProcessActionRequest struct {
	Action string `json:"action"`
}

type ProcessCommand struct {
	ID         string          `json:"id"`
	SandboxID  string          `json:"sandbox_id"`
	Generation int64           `json:"generation"`
	BootID     string          `json:"boot_id"`
	Revision   int64           `json:"revision"`
	Action     string          `json:"action"`
	Spec       *ProcessRequest `json:"spec,omitempty"`
}

type ProcessObservation struct {
	Acknowledged bool          `json:"acknowledged,omitempty"`
	ID           string        `json:"id"`
	Revision     int64         `json:"revision"`
	Status       ProcessStatus `json:"status"`
}

// ListeningPort describes a guest TCP listener discovered from /proc/net/tcp*.
// It is memory-only observation metadata and must never include command-line arguments.
type ListeningPort struct {
	Port    int    `json:"port"`
	Address string `json:"address"`
	Process string `json:"process,omitempty"`
}

func allowedListeningAddress(addr string) (string, int, bool) {
	switch addr {
	case "127.0.0.1":
		return "127.0.0.1", 1, true
	case "0.0.0.0":
		return "0.0.0.0", 2, true
	case "::1":
		return "::1", 3, true
	case "::":
		return "::", 4, true
	default:
		return "", 0, false
	}
}

func sanitizeProcessName(name string) string {
	var buf [MaxListeningProcessLen]byte
	n := 0
	for _, r := range name {
		if r < 0x20 || r > 0x7e {
			continue
		}
		if n == 0 && r == ' ' {
			continue
		}
		buf[n] = byte(r)
		n++
		if n == MaxListeningProcessLen {
			break
		}
	}
	for n > 0 && buf[n-1] == ' ' {
		n--
	}
	if n == 0 {
		return ""
	}
	return string(buf[:n])
}

// SanitizeListeningPorts filters blocked/non-loopback entries, strips unsafe
// characters from process names with bounded memory, streamingly retains at
// most the lowest MaxListeningPorts unique ports, sorts ascending, and returns
// a compact copy with no oversized backing storage.
func SanitizeListeningPorts(ports []ListeningPort, policy *NetworkPolicy) []ListeningPort {
	if len(ports) == 0 {
		return nil
	}
	type ranked struct {
		entry ListeningPort
		rank  int
	}
	byPort := make(map[int]ranked, min(len(ports), MaxListeningPorts))
	maxPort := 0
	recomputeMax := func() {
		maxPort = 0
		for port := range byPort {
			if port > maxPort {
				maxPort = port
			}
		}
	}
	for _, p := range ports {
		if IsBlockedGuestPort(p.Port, policy) {
			continue
		}
		addr, rank, ok := allowedListeningAddress(p.Address)
		if !ok {
			continue
		}
		prev, exists := byPort[p.Port]
		if !exists && len(byPort) >= MaxListeningPorts && p.Port >= maxPort {
			continue
		}
		clean := ListeningPort{
			Port:    p.Port,
			Address: addr,
			Process: strings.Clone(sanitizeProcessName(p.Process)),
		}
		if exists {
			preferNew := (prev.entry.Process == "" && clean.Process != "") ||
				((prev.entry.Process == "") == (clean.Process == "") && rank < prev.rank)
			if !preferNew {
				continue
			}
			byPort[p.Port] = ranked{entry: clean, rank: rank}
			continue
		}
		if len(byPort) >= MaxListeningPorts {
			delete(byPort, maxPort)
			byPort[p.Port] = ranked{entry: clean, rank: rank}
			recomputeMax()
		} else {
			byPort[p.Port] = ranked{entry: clean, rank: rank}
			if p.Port > maxPort {
				maxPort = p.Port
			}
		}
	}
	if len(byPort) == 0 {
		return nil
	}
	out := make([]ListeningPort, 0, len(byPort))
	for _, v := range byPort {
		out = append(out, v.entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// Observation details are indirect to keep lifecycle observations comparable
// for acknowledgement after a concurrent synchronization.
type WorkloadObservation struct {
	Processes        []ProcessObservation `json:"processes,omitempty"`
	CredentialSerial string               `json:"credential_serial,omitempty"`
	ListeningPorts   []ListeningPort      `json:"listening_ports,omitempty"`
}
