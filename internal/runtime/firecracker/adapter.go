// Package firecracker implements the node side of a narrow privileged helper.
package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

type Config struct {
	MaxVMs, MaxDiskGiB     int
	NodeLimits             *protocol.NodeLimits
	VMLimits               protocol.VMLimits
	StateDir, HelperBinary string
	PrivilegeCommand       []string
	Runner                 runtimeutil.Runner
}
type Adapter struct {
	drives sync.Map // sandbox IDs with an active bridge or deletion
	probe  atomic.Pointer[component.Status]
	cow    atomic.Value
	pool   warmpool.Manager
	cfg    Config
	run    runtimeutil.Runner
}
type Request struct {
	Bridge         string               `json:"bds_bridge,omitempty"`
	TenantCapacity bool                 `json:"tenant_capacity,omitempty"`
	CoW            protocol.CoWMode     `json:"cow,omitempty"`
	Blank          bool                 `json:"blank,omitempty"`
	BootID         string               `json:"boot_id,omitempty"`
	Limits         *protocol.NodeLimits `json:"limits,omitempty"`
	VMLimits       *protocol.VMLimits   `json:"vm_limits,omitempty"`
	Action         string               `json:"action"`
	ID             string               `json:"id,omitempty"`
	Sandbox        protocol.Sandbox     `json:"sandbox,omitempty"`
	Force          bool                 `json:"force,omitempty"`
	HelperSHA256   string               `json:"helper_sha256,omitempty"`
	Resize         *protocol.VMSizing   `json:"resize,omitempty"`
	RecoveryOnly   bool                 `json:"recovery_only,omitempty"`
}
type Response struct {
	component.Build
	ArtifactSHA256       string                 `json:"artifact_sha256,omitempty"`
	RootUpdateMode       component.Mode         `json:"root_update_mode,omitempty"`
	ExpectedHelperSHA256 string                 `json:"expected_helper_sha256,omitempty"`
	MeasuredHelperSHA256 string                 `json:"measured_helper_sha256,omitempty"`
	VerifiedHelperSHA256 string                 `json:"verified_helper_sha256,omitempty"`
	WorkspaceExists      bool                   `json:"workspace_exists,omitempty"`
	CoW                  protocol.CoWMode       `json:"cow,omitempty"`
	Capacity             protocol.NodeCapacity  `json:"capacity,omitempty"`
	State                protocol.RuntimeState  `json:"state"`
	Endpoint             protocol.GuestEndpoint `json:"endpoint"`
	Capability           protocol.Capability    `json:"capability"`
	Error                string                 `json:"error,omitempty"`
	ResizeRejected       bool                   `json:"resize_rejected,omitempty"`
}

func New(c Config) *Adapter {
	if c.NodeLimits == nil && (c.MaxVMs != 0 || c.MaxDiskGiB != 0) {
		// The helper intersects every field with host policy. Leave
		// unspecified dimensions at the protocol bounds, including disk.
		limits := protocol.NodeLimits{MaxVCPU: 1024, MaxMemoryMiB: 16 * 1024 * 1024,
			MaxVMs: 1024, MaxDiskGiB: 1024 * 1024, MinFreeDiskGiB: 1}
		if c.MaxVMs != 0 {
			limits.MaxVMs = c.MaxVMs
		}
		if c.MaxDiskGiB != 0 {
			limits.MaxDiskGiB = c.MaxDiskGiB
		}
		c.NodeLimits = &limits
	}
	if c.HelperBinary == "" {
		c.HelperBinary = "/usr/local/libexec/sbx-host-helper"
	}
	if c.PrivilegeCommand == nil {
		c.PrivilegeCommand = []string{"sudo", "-n"}
	}
	r := c.Runner
	if r == nil {
		r = runtimeutil.ExecRunner{}
	}
	return &Adapter{cfg: c, run: r}
}
func (a *Adapter) call(ctx context.Context, q Request) (Response, error) {
	var r Response
	b, e := json.Marshal(q)
	if e != nil {
		return r, e
	}
	args := append(append([]string{}, a.cfg.PrivilegeCommand...), a.cfg.HelperBinary)
	out, e := a.run.Run(ctx, nil, b, args[0], args[1:]...)
	if e != nil {
		return r, e
	}
	if e = json.Unmarshal(out, &r); e != nil {
		return r, e
	}
	if r.Error != "" {
		if q.Action == "resize" && r.ResizeRejected {
			return r, fmt.Errorf("%w: host helper: %s", protocol.ErrResizeRejected, r.Error)
		}
		return r, fmt.Errorf("host helper: %s", r.Error)
	}
	return r, nil
}
func (a *Adapter) Probe(ctx context.Context) protocol.Capability {
	c := protocol.Capability{Runtime: "linux-firecracker", Arch: runtime.GOARCH}
	if runtime.GOOS != "linux" {
		c.Reason = "Firecracker requires Linux KVM"
		return c
	}
	r, e := a.call(ctx, a.resourceRequest("probe"))
	if e != nil {
		c.Reason = e.Error()
		return c
	}
	if !r.Build.Normalize() {
		r.Build = component.Build{Version: component.Unknown}
	}
	if !component.ValidDigest(r.ArtifactSHA256) {
		r.ArtifactSHA256 = component.Unknown
	}
	if !r.RootUpdateMode.Valid() {
		r.RootUpdateMode = component.Off
	}
	a.probe.Store(&component.Status{Build: r.Build, Role: "host_helper", OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: r.ArtifactSHA256, EffectiveMode: r.RootUpdateMode})
	return r.Capability
}

func (a *Adapter) HelperStatus() *component.Status { return a.probe.Load() }
func (a *Adapter) Capacity(ctx context.Context) (protocol.NodeCapacity, error) {
	return a.capacity(ctx, len(a.pool.Status().Buckets) > 0)
}
func (a *Adapter) capacity(ctx context.Context, tenant bool) (protocol.NodeCapacity, error) {
	q := a.resourceRequest("capacity")
	q.TenantCapacity = tenant
	r, err := a.call(ctx, q)
	return r.Capacity, err
}

func (a *Adapter) Create(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	return a.foreground(ctx, "create", s)
}
func (a *Adapter) Start(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	return a.foreground(ctx, "start", s)
}
func (a *Adapter) ResizeStopped(ctx context.Context, original protocol.Sandbox, target protocol.VMSizing, recoveryOnly bool) (protocol.RuntimeState, error) {
	s := original
	s.Resources = target.Apply(s.Resources)
	resume, err := a.pool.Yield(ctx, s)
	if err != nil {
		return protocol.RuntimeState{}, err
	}
	defer resume()
	q := a.resourceRequest("resize")
	q.ID, q.Sandbox, q.Resize, q.RecoveryOnly = original.ID, original, &target, recoveryOnly
	response, err := a.call(ctx, q)
	if err == nil && (response.State.ID != original.ID || response.State.State != "stopped" || response.State.Ready) {
		err = errors.New("host helper did not confirm the stopped resize")
	}
	return response.State, err
}
func (a *Adapter) start(ctx context.Context, action string, s protocol.Sandbox, blank bool) (protocol.RuntimeState, error) {
	if e := s.Validate(); e != nil {
		return protocol.RuntimeState{}, e
	}
	helper, e := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	q := a.resourceRequest(action)
	q.ID, q.Sandbox, q.HelperSHA256 = s.ID, s, helper.SHA256
	q.Blank = blank
	if s.VolumeID != "" {
		if blank {
			return protocol.RuntimeState{}, errors.New("BDS requires cold launch")
		}
		id, closeBridge, err := a.startBridge(ctx, s)
		if err != nil {
			return protocol.RuntimeState{}, err
		}
		defer closeBridge()
		q.Bridge = id
		// A private rootfs lets us move the workspace to vdc before first boot.
		q.CoW = protocol.CoWModeCopy
	}
	r, e := a.call(ctx, q)
	seeded := q.CoW == protocol.CoWModeOverlayRO || q.CoW == protocol.CoWModeReflink
	if e == nil && seeded && r.VerifiedHelperSHA256 == helper.SHA256 && r.State.ID == s.ID &&
		r.State.State == "running" && r.State.Ready && r.State.BootID != "" {
		r.State.ExpectedHelperSHA256, r.State.MeasuredHelperSHA256 = helper.SHA256, r.VerifiedHelperSHA256
		return r.State, nil
	}
	r.State.Ready = false
	if e != nil {
		return r.State, e
	}
	if r.State.State != "running" {
		return r.State, fmt.Errorf("guest did not reach running state for helper installation")
	}
	if seeded {
		// Older host helpers do not include digest evidence in create/start.
		if state, err := a.Inspect(ctx, s.ID); err == nil && state.Ready && state.ID == s.ID && state.BootID == r.State.BootID {
			return state, nil
		}
	}
	endpoint, e := a.Endpoint(ctx, s.ID)
	if e != nil {
		return r.State, e
	}
	if e = runtimeutil.InstallGuestHelper(ctx, a.run, endpoint, helper); e != nil {
		r.State.Reason = "guest helper upgrade is not verified"
		return r.State, e
	}
	return a.Inspect(ctx, s.ID)
}
func (a *Adapter) Inspect(ctx context.Context, id string) (protocol.RuntimeState, error) {
	r, e := a.call(ctx, Request{Action: "inspect", ID: id})
	r.State.ExpectedHelperSHA256, r.State.MeasuredHelperSHA256 = r.ExpectedHelperSHA256, r.MeasuredHelperSHA256
	return r.State, e
}
func (a *Adapter) Stop(ctx context.Context, id string, force bool) (protocol.RuntimeState, error) {
	r, e := a.call(ctx, Request{Action: "stop", ID: id, Force: force})
	return r.State, e
}

// The worker lock alone cannot exclude a seal still running in this agent
// after the privileged helper died. Reserve the ID until the RPC returns.
func (a *Adapter) reserveDrive(id string) (func(), error) {
	if _, busy := a.drives.LoadOrStore(id, struct{}{}); busy {
		return nil, errors.New("BDS session still active")
	}
	return func() { a.drives.Delete(id) }, nil
}

func (a *Adapter) DeleteCompute(ctx context.Context, id string) error {
	release, err := a.reserveDrive(id)
	if err != nil {
		return err
	}
	defer release()
	_, e := a.call(ctx, Request{Action: "delete", ID: id})
	return e
}
func (a *Adapter) Endpoint(ctx context.Context, id string) (protocol.GuestEndpoint, error) {
	r, e := a.call(ctx, Request{Action: "endpoint", ID: id})
	return r.Endpoint, e
}

var _ protocol.Runtime = (*Adapter)(nil)

func (a *Adapter) resourceRequest(action string) Request {
	q := Request{Action: action, CoW: a.mode(), Limits: a.cfg.NodeLimits}
	if a.cfg.VMLimits != (protocol.VMLimits{}) {
		q.VMLimits = &a.cfg.VMLimits
	}
	return q
}
