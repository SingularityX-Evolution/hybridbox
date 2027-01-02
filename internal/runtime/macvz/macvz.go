// Package macvz manages isolated, owned Lima VZ machines. Strict networking is
// an inherited macOS Seatbelt deny policy, not a firewall inside the guest.
package macvz

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

type Config struct {
	ToolchainCache                                   func(context.Context, protocol.Environment, int) (string, error)
	StateDir, LimaBinary, LimaVZNBD, HostStorageFile string
	MaxVMs, MaxDiskGiB                               int
	MaxVCPU, MaxMemoryMiB                            int
	VMLimits                                         protocol.VMLimits
	VsockEndpointKeys                                []string
	// UnlimitedVMs removes only the node's instance-count budget. Ownership,
	// disk single-writer, resource sizes and isolation remain enforced.
	UnlimitedVMs   bool
	NodeLimits     *protocol.NodeLimits
	AccountingRoot string
	Runner         runtimeutil.Runner
	// Injectable host measurement for isolated runtime simulations.
	HostCapacity func(string) (protocol.NodeCapacity, error)
}
type Adapter struct {
	drives       sync.Map // sandbox ID to *managedDrive
	pool         warmpool.Manager
	cow          atomic.Value
	goldenMu     sync.Mutex
	cfg          Config
	run          runtimeutil.Runner
	removeLocal  func(*os.Root, string) error
	hostCapacity func(string) (protocol.NodeCapacity, error)
}
type record struct {
	ToolchainSHA256     string         `json:"toolchain_sha256,omitempty"`
	EphemeralWorkDisk   bool           `json:",omitempty"`
	WorkDiskID          string         `json:",omitempty"`
	LeaseID             string         `json:",omitempty"`
	SandboxGeneration   int64          `json:",omitempty"`
	WorkDiskState       string         `json:",omitempty"`
	OwnerInode          uint64         `json:",omitempty"`
	WALInode            uint64         `json:",omitempty"`
	ObjectsInode        uint64         `json:",omitempty"`
	Teardown            *localTeardown `json:",omitempty"`
	DiskInode           uint64         `json:",omitempty"`
	AlertCode           string         `json:",omitempty"`
	Blank, Builder      bool
	Origin, SourceLabel string
	// A reattached workspace can outlive the warm machine that named it.
	DiskOrigin          string `json:",omitempty"`
	ClonePending        bool
	VolumePending       bool `json:",omitempty"`
	LocalityInitialized bool `json:",omitempty"`
	Sandbox             protocol.Sandbox
	Name, Disk, Dir     string
	Port                int
	Deleted, Unclean    bool
	HelperSHA256        string
	HostMounts          []hoststorage.Mount `json:"host_mounts,omitempty"`
	// Allocation survives an interrupted create/start, including a transient
	// Lima Stopped observation while its host agent is still starting.
	Allocation *allocationReservation `json:",omitempty"`
}

type allocationReservation struct {
	DiskBytes int64
}

func New(c Config) *Adapter {
	if c.LimaBinary == "" {
		c.LimaBinary = "limactl"
	}
	r := c.Runner
	if r == nil {
		r = runtimeutil.ExecRunner{}
	}
	if c.LimaVZNBD == "" {
		c.LimaVZNBD = c.LimaBinary
	}
	measure := c.HostCapacity
	if measure == nil {
		measure = runtimeutil.HostCapacity
	}
	return &Adapter{cfg: c, run: r, hostCapacity: measure, removeLocal: (*os.Root).RemoveAll}
}
func (a *Adapter) home() string { return filepath.Join(a.cfg.StateDir, "lima") }
func (a *Adapter) env() []string {
	return []string{"LIMA_HOME=" + a.home()}
}
func (a *Adapter) lima(ctx context.Context, args ...string) ([]byte, error) {
	return a.run.Run(ctx, a.env(), nil, a.cfg.LimaBinary, append([]string{"--tty=false"}, args...)...)
}
func (a *Adapter) Probe(ctx context.Context) protocol.Capability {
	return a.probe(ctx, true)
}
func (a *Adapter) probe(ctx context.Context, checkBDS bool) protocol.Capability {
	c := protocol.Capability{Runtime: "mac-vz", Arch: runtime.GOARCH}
	if runtime.GOOS != "darwin" {
		c.Reason = "Apple Virtualization requires macOS"
		return c
	}
	b, e := a.lima(ctx, "--version")
	if e != nil {
		c.Reason = e.Error()
		return c
	}
	if strings.TrimSpace(string(b)) != "limactl version 2.2.1" {
		c.Reason = "Lima 2.2.1 is required"
		return c
	}
	c.Available = true
	_, e = a.run.Run(ctx, nil, nil, "/usr/bin/sandbox-exec", "-p", SeatbeltPolicy(60022), "/usr/bin/true")
	c.NetworkIsolation = e == nil
	c.BDS = checkBDS && c.NetworkIsolation && a.supportsBDS(ctx)
	c.EphemeralWorkDiskSupported = c.BDS
	if e != nil {
		c.Reason = "strict Seatbelt policy unavailable: " + e.Error()
	} else {
		c.Reason = "strict policy blocks all INET egress; service access uses host SSH/vsock"
	}
	if capacity, err := a.hostCapacity(runtimeutil.ExistingCapacityPath(a.cfg.StateDir)); err == nil {
		limits := a.limits()
		topology := runtimeutil.Topology(capacity, limits, a.vmLimits())
		topology.VsockSupported, topology.L4AllowlistSupported = c.NetworkIsolation, c.NetworkIsolation
		topology.VsockEndpointKeys = a.cfg.VsockEndpointKeys
		c.Topology = &topology
		c.ResourceSizing = c.NetworkIsolation
		c.ResourceLimits = &limits
	}
	return c
}

// SeatbeltPolicy is intentionally offline. IP/CIDR filters are not supported by
// Apple's public sandbox-exec profile parser. Never substitute an allow-all NAT.
func SeatbeltPolicy(port int) string {
	return fmt.Sprintf(`(version 1)
(allow default)
(deny network*)
(allow network* (local unix-socket) (remote unix-socket))
(allow network-inbound (local tcp "localhost:%d"))
(allow network-outbound (remote tcp "localhost:%d"))
`, port, port)
}
func (a *Adapter) begin() (func(), error) {
	if e := runtimeutil.InitRoot(a.cfg.StateDir, "hybridbox/mac-vz/v1"); e != nil {
		return nil, e
	}
	return runtimeutil.Lock(a.cfg.StateDir)
}
func (a *Adapter) recPath(id string) string {
	return filepath.Join(a.cfg.StateDir, "instances", id, "record.json")
}
func (a *Adapter) read(id string) (record, error) {
	var r record
	if !protocol.ValidID(id) {
		return r, errors.New("invalid sandbox ID")
	}
	e := runtimeutil.ReadJSON(a.recPath(id), &r)
	if e != nil {
		return r, e
	}
	return a.validateRecord(id, r)
}
func (a *Adapter) validateRecord(id string, r record) (record, error) {
	if r.Sandbox.ID != id || r.Name != runtimeutil.ShortID("s", r.machineID()) || r.Origin != "" && (!protocol.ValidID(r.Origin) || r.Disk != runtimeutil.ShortID("w", r.Origin)) || r.Dir != filepath.Dir(a.recPath(id)) {
		return r, errors.New("sandbox ownership mismatch")
	}
	if r.DiskOrigin != "" && (r.Origin != "" || r.Blank || !protocol.ValidID(r.DiskOrigin) || r.Disk != runtimeutil.ShortID("w", r.DiskOrigin)) {
		return r, errors.New("retained disk ownership mismatch")
	}
	if !r.matchesPolicy(r.Sandbox) || (!r.EphemeralWorkDisk && r.localEvidence()) {
		return r, errors.New("work disk lease binding mismatch")
	}
	if r.Allocation != nil && (r.Allocation.DiskBytes < allocationDiskBytes(r.Sandbox, false) || r.Allocation.DiskBytes > allocationDiskBytes(r.Sandbox, true)) {
		return r, errors.New("invalid persisted allocation reservation")
	}
	return r, nil
}
func (a *Adapter) write(r record) error { return runtimeutil.AtomicJSON(a.recPath(r.Sandbox.ID), r) }
func (a *Adapter) validate(ctx context.Context, s protocol.Sandbox) error {
	if err := (record{Sandbox: s}).checkLocality(); err != nil {
		return err
	}
	if s.LeaseEvidence() && (!s.HasWorkDiskLease() || s.LeasePhase != protocol.LeaseActive || s.Desired != "running" || s.AccessRevoked) {
		return errors.New("invalid active ephemeral lease")
	}
	if e := s.Validate(); e != nil {
		return e
	}
	if s.Runtime != "mac-vz" || s.Environment.Arch != runtime.GOARCH || !protocol.ValidID(s.Environment.ID) {
		return errors.New("runtime or native architecture mismatch")
	}
	if s.Resources.GPU != nil {
		return errors.New("GPU runtime unavailable")
	}
	if s.NetworkPolicy != nil && s.TrustedLab {
		return errors.New("network policy requires isolated compute")
	}
	if !a.vmLimits().Allows(s.Resources) {
		return errors.New("sandbox exceeds configured resource budget")
	}
	if !runtimeutil.ValidSHA(s.Environment.ImageSHA256) {
		return errors.New("image SHA256 required")
	}
	if !filepath.IsAbs(s.Environment.Image) {
		u, e := url.Parse(s.Environment.Image)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("image must be a local absolute path or HTTPS URL")
		}
	}
	c := a.probe(ctx, s.VolumeID != "" || s.WorkDiskPolicy == protocol.Ephemeral)
	if !c.Available {
		return errors.New(c.Reason)
	}
	if s.WorkDiskPolicy == protocol.Ephemeral && !c.EphemeralWorkDiskSupported {
		return errors.New("ephemeral workspace requires native VZ NBD")
	}
	if s.VolumeID != "" && (!c.BDS || s.VolumeWriterEpoch == 0) {
		return errors.New("managed workspace unavailable")
	}
	if !s.TrustedLab && !c.NetworkIsolation {
		return errors.New(c.Reason)
	}
	return nil
}
func (a *Adapter) Create(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	if s.WorkDiskPolicy != "" || s.Toolchains || s.VolumeID != "" || s.HasLocality() {
		return a.create(ctx, s, false, false)
	}
	resume, err := a.pool.Yield(ctx, s)
	if err != nil {
		return protocol.RuntimeState{}, err
	}
	defer resume()
	if err = a.ensureGolden(ctx, s); err != nil {
		return protocol.RuntimeState{}, err
	}
	return a.create(ctx, s, false, false)
}
func (a *Adapter) create(ctx context.Context, s protocol.Sandbox, blank, builder bool) (protocol.RuntimeState, error) {
	if err := a.checkLocalStop(s.ID, true); err != nil {
		return protocol.RuntimeState{}, err
	}
	if e := a.validate(ctx, s); e != nil {
		return protocol.RuntimeState{}, e
	}
	unlock, e := a.begin()
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	defer unlock()
	if err := a.checkLocalStop(s.ID, true); err != nil {
		return protocol.RuntimeState{}, err
	}
	helper, e := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	if old, e := a.read(s.ID); e == nil {
		if old.Deleted || blank || old.Blank {
			return protocol.RuntimeState{}, errors.New("deleted sandbox ID cannot be reused")
		}
		if !runtimeutil.SameMachine(old.Sandbox, s) || !old.matchesPolicy(s) {
			return protocol.RuntimeState{}, errors.New("create conflicts with existing sandbox")
		}
		if _, e = a.checkHostRecipe(old, s); e != nil {
			return protocol.RuntimeState{}, e
		}
		if old.VolumePending && old.Sandbox.VolumeWriterEpoch != s.VolumeWriterEpoch {
			return protocol.RuntimeState{}, errors.New("writer not retired")
		}
		old.Sandbox.VolumeWriterEpoch = s.VolumeWriterEpoch
		old.Sandbox.Environment.HelperPath = s.Environment.HelperPath
		old.HelperSHA256 = helper.SHA256
		if e = a.write(old); e != nil {
			return protocol.RuntimeState{}, e
		}
		return a.start(ctx, old, helper)
	} else if !errors.Is(e, os.ErrNotExist) {
		return protocol.RuntimeState{}, e
	}
	entries, e := os.ReadDir(filepath.Join(a.cfg.StateDir, "instances"))
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return protocol.RuntimeState{}, e
	}
	r := record{
		Blank: blank, Builder: builder, Sandbox: s, HelperSHA256: helper.SHA256,
		Name: runtimeutil.ShortID("s", s.ID), Disk: runtimeutil.ShortID("w", s.WorkDiskID),
		Dir: filepath.Dir(a.recPath(s.ID)),
	}
	if s.WorkDiskPolicy == protocol.Ephemeral {
		if blank || builder || !a.freshDisk(r) {
			return protocol.RuntimeState{}, errors.New("ephemeral workspace unavailable")
		}
		r.EphemeralWorkDisk, r.WorkDiskID, r.LeaseID, r.SandboxGeneration = true, s.WorkDiskID, s.LeaseID, s.Generation
		r.WorkDiskState = protocol.DiskProvisioning
	}
	count := 0
	for _, x := range entries {
		old, e := a.read(x.Name())
		if e != nil {
			return protocol.RuntimeState{}, fmt.Errorf("cannot verify existing workspace ownership: %w", e)
		}
		if !old.Deleted {
			count++
		}
		if old.Name == r.Name && old.Sandbox.ID != s.ID {
			return protocol.RuntimeState{}, errors.New("runtime instance-name collision")
		}
		if old.Disk == runtimeutil.ShortID("w", s.WorkDiskID) && old.Sandbox.WorkDiskID != s.WorkDiskID {
			return protocol.RuntimeState{}, errors.New("workspace name collision")
		}
		if s.VolumeID != "" && old.Sandbox.VolumeID == s.VolumeID && !old.Deleted && old.VolumePending {
			return protocol.RuntimeState{}, errors.New("writer already active")
		}
		if old.Sandbox.WorkDiskID != s.WorkDiskID {
			continue
		}
		if r.EphemeralWorkDisk || old.EphemeralWorkDisk || s.VolumeID != "" || old.Sandbox.VolumeID != "" || blank || !old.Deleted || old.Sandbox.Owner != s.Owner || old.Sandbox.Project != s.Project {
			return protocol.RuntimeState{}, errors.New("workspace disk already assigned")
		}
		if old.Disk != runtimeutil.ShortID("w", old.diskID()) || old.Sandbox.Resources.DiskGiB != s.Resources.DiskGiB ||
			(r.DiskOrigin != "" && (r.DiskOrigin != old.diskID() || r.SourceLabel != old.SourceLabel)) {
			return protocol.RuntimeState{}, errors.New("inconsistent retained workspace")
		}
		r.Disk, r.DiskOrigin, r.SourceLabel = old.Disk, old.diskID(), old.SourceLabel
	}
	// The legacy default also caps stopped records. Explicit concurrency
	// limits use the locked running + reserved count in admitLocked below.
	if a.cfg.NodeLimits == nil && !a.cfg.UnlimitedVMs && a.cfg.MaxVMs == 0 && count >= a.limits().MaxVMs {
		return protocol.RuntimeState{}, errors.New("VM budget reached")
	}
	if e := a.admitLocked(ctx, s, r.allocationBytes(true)); e != nil {
		return protocol.RuntimeState{}, e
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	hostMounts, e := hoststorage.Resolve(a.cfg.HostStorageFile, s)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	r.HostMounts, r.Port = hostMounts, port
	if (blank || r.EphemeralWorkDisk) && len(hostMounts) > 0 {
		return protocol.RuntimeState{}, errors.New("blank may not use host storage")
	}
	if r.usesBDS() {
		if blank || builder {
			return protocol.RuntimeState{}, errors.New("managed workspaces require cold launch")
		}
	} else if r.DiskOrigin != "" {
		if err := a.verifyRetainedDisk(r); err != nil {
			return protocol.RuntimeState{}, err
		}
	} else if _, err := os.Lstat(filepath.Join(a.home(), "_disks", r.Disk)); errors.Is(err, os.ErrNotExist) {
		if !builder && !s.Toolchains && !s.HasLocality() && a.cow.Load() == protocol.CoWModeReflink && len(s.Mounts) == 0 && !s.TrustedLab {
			g, err := a.golden(a.goldenKey(s, helper.SHA256))
			if err != nil {
				return protocol.RuntimeState{}, err
			}
			r.SourceLabel = g.Label
			r.ClonePending = true
		}
	} else if err != nil || blank {
		return protocol.RuntimeState{}, errors.New("workspace unavailable")
	}
	r.Allocation = &allocationReservation{DiskBytes: r.allocationBytes(true)}
	if len(filepath.Join(a.home(), r.Name, "ha.sock")) > 100 {
		return protocol.RuntimeState{}, errors.New("LIMA_HOME path too long for Unix sockets; choose shorter runtime StateDir")
	}
	if e = os.MkdirAll(r.Dir, 0700); e != nil {
		return protocol.RuntimeState{}, e
	}
	if e = a.write(r); e != nil {
		return protocol.RuntimeState{}, e
	}
	return a.start(ctx, r, helper)
}

func (a *Adapter) verifyRetainedDisk(r record) error {
	dir := filepath.Join(a.home(), "_disks", r.Disk)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errors.New("retained workspace directory unavailable")
	}
	if info, err := os.Lstat(filepath.Join(dir, "datadisk")); err != nil || !info.Mode().IsRegular() {
		return errors.New("retained workspace disk unavailable")
	}
	return nil
}

func (a *Adapter) Start(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	if s.WorkDiskPolicy == "" && s.VolumeID == "" && !s.HasLocality() {
		resume, err := a.pool.Yield(ctx, s)
		if err != nil {
			return protocol.RuntimeState{}, err
		}
		defer resume()
	}
	if err := a.checkLocalStop(s.ID, true); err != nil {
		return protocol.RuntimeState{}, err
	}
	if e := a.validate(ctx, s); e != nil {
		return protocol.RuntimeState{}, e
	}
	unlock, e := a.begin()
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	defer unlock()
	r, e := a.read(s.ID)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	if r.Blank || !r.matchesPolicy(s) || !runtimeutil.SameMachine(r.Sandbox, s) {
		return protocol.RuntimeState{}, errors.New("machine definition cannot change on restart")
	}
	if _, e = a.checkHostRecipe(r, s); e != nil {
		return protocol.RuntimeState{}, e
	}
	helper, e := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	if r.VolumePending && r.Sandbox.VolumeWriterEpoch != s.VolumeWriterEpoch {
		return protocol.RuntimeState{}, errors.New("writer not retired")
	}
	r.Sandbox.VolumeWriterEpoch = s.VolumeWriterEpoch
	r.Sandbox.Environment.HelperPath = s.Environment.HelperPath
	r.HelperSHA256 = helper.SHA256
	if e = a.write(r); e != nil {
		return protocol.RuntimeState{}, e
	}
	return a.start(ctx, r, helper)
}

// The persisted record supplies the Lima configuration on the next boot.
// Updating only this record keeps the stopped VM and both disks intact.
func (a *Adapter) ResizeStopped(ctx context.Context, original protocol.Sandbox, target protocol.VMSizing, recoveryOnly bool) (protocol.RuntimeState, error) {
	if original.LeaseEvidence() {
		return protocol.RuntimeState{}, protocol.ErrResizeRejected
	}
	request := original
	request.Resources = target.Apply(request.Resources)
	if !request.HasLocality() {
		resume, err := a.pool.Yield(ctx, request)
		if err != nil {
			return protocol.RuntimeState{}, err
		}
		defer resume()
	}
	unlock, err := a.begin()
	if err != nil {
		return protocol.RuntimeState{}, err
	}
	defer unlock()
	r, err := a.read(original.ID)
	if err != nil {
		return protocol.RuntimeState{}, err
	}
	state, err := a.inspect(ctx, r)
	if err != nil {
		return state, err
	}
	sized := original
	sized.Resources = target.Apply(original.Resources)
	applied := runtimeutil.SameMachine(r.Sandbox, sized)
	if !applied && !runtimeutil.SameMachine(r.Sandbox, original) {
		return state, errors.New("runtime machine definition matches neither resize specification")
	}
	if r.Deleted || r.Allocation != nil || state.State != "stopped" {
		err := errors.New("resize requires confirmed stopped compute without a pending allocation")
		if !applied {
			err = fmt.Errorf("%w: %v", protocol.ErrResizeRejected, err)
		}
		return state, err
	}
	if applied {
		return state, runtimeutil.SyncDir(r.Dir)
	}
	if recoveryOnly {
		return state, fmt.Errorf("%w: resize authorization changed", protocol.ErrResizeRejected)
	}
	// Lima 2.2.1 uses disk and datadisk. Older instances can still use
	// diffdisk, including via Lima's migration symlink from disk.
	instance := filepath.Join(a.home(), r.Name)
	system, err := os.Stat(filepath.Join(instance, "disk"))
	if errors.Is(err, os.ErrNotExist) {
		system, err = os.Stat(filepath.Join(instance, "diffdisk"))
	}
	if err != nil || !system.Mode().IsRegular() {
		return state, fmt.Errorf("%w: existing system disk is unavailable", protocol.ErrResizeRejected)
	}
	work, err := os.Stat(filepath.Join(a.home(), "_disks", r.Disk, "datadisk"))
	if r.Sandbox.VolumeID == "" && (r.Disk != runtimeutil.ShortID("w", r.diskID()) || err != nil || !work.Mode().IsRegular()) {
		return state, fmt.Errorf("%w: existing work disk is unavailable", protocol.ErrResizeRejected)
	}
	if err = target.Validate(sized.Runtime); err == nil {
		err = a.validate(ctx, sized)
	}
	if err == nil {
		_, err = a.checkHostRecipe(r, sized)
	}
	if err == nil {
		err = a.admitLocked(ctx, sized, allocationDiskBytes(sized, false))
	}
	if err != nil {
		return state, fmt.Errorf("%w: %v", protocol.ErrResizeRejected, err)
	}
	if err := ctx.Err(); err != nil {
		return state, err
	}
	r.Sandbox.Resources = sized.Resources
	if err = a.write(r); err != nil {
		return state, fmt.Errorf("%w: %v", protocol.ErrResizeRejected, err)
	}
	return state, runtimeutil.SyncDir(r.Dir)
}
func (a *Adapter) start(ctx context.Context, r record, helper runtimeutil.GuestHelper) (protocol.RuntimeState, error) {
	ctx, cancel := a.watchPanic(ctx, r.Sandbox.ID)
	defer cancel()
	if err := a.checkLocalStop(r.Sandbox.ID, true); err != nil {
		return protocol.RuntimeState{}, err
	}
	if r.Deleted {
		return protocol.RuntimeState{}, errors.New("sandbox compute deleted")
	}
	if _, err := a.checkHostRecipe(r, r.Sandbox); err != nil {
		return protocol.RuntimeState{}, err
	}
	if err := r.checkLocality(); err != nil {
		return protocol.RuntimeState{}, err
	}
	if r.usesBDS() || r.Sandbox.Toolchains || r.Sandbox.HasLocality() || len(r.HostMounts) > 0 || r.Blank || r.Origin != "" || r.SourceLabel != "" {
		if err := a.rejectHostOverrides(); err != nil {
			return protocol.RuntimeState{}, err
		}
	}
	if r.EphemeralWorkDisk {
		if !r.matchesPolicy(r.Sandbox) || (r.WorkDiskState != protocol.DiskProvisioning && r.WorkDiskState != protocol.DiskAllocated) {
			return protocol.RuntimeState{}, errors.New("ephemeral workspace not startable")
		}
		if r.WorkDiskState == protocol.DiskAllocated {
			disk, code := a.verifyEphemeralDisk(r)
			if code != "" {
				return protocol.RuntimeState{}, errors.New(code)
			}
			disk.Close()
		} else if !a.freshDisk(r) {
			return protocol.RuntimeState{}, errors.New("ephemeral workspace collision")
		}
	}
	state, e := a.inspect(ctx, r)
	if e == nil && state.State == "running" {
		if !a.liveDrive(r) {
			return state, errors.New("managed writer unavailable")
		}
		if e = a.clearAllocation(&r); e != nil {
			return state, e
		}
		if e = a.ensureKeys(ctx, r); e != nil {
			return state, e
		}
		if !state.Ready {
			if e = runtimeutil.InstallGuestHelper(ctx, a.run, a.endpoint(r), helper); e != nil {
				return state, e
			}
			return a.inspect(ctx, r)
		}
		return state, nil
	}
	if err := a.prepareToolchains(ctx, &r); err != nil {
		return state, err
	}
	_, statErr := os.Stat(filepath.Join(a.home(), r.Name, "lima.yaml"))
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return protocol.RuntimeState{}, statErr
	}
	if err := a.reserveAllocationLocked(ctx, &r, errors.Is(statErr, os.ErrNotExist)); err != nil {
		return protocol.RuntimeState{}, err
	}
	if e = a.ensureKeys(ctx, r); e != nil {
		return protocol.RuntimeState{}, e
	}
	diskPath := filepath.Join(a.home(), "_disks", r.Disk)
	if r.usesBDS() {
		if r.VolumePending || r.DiskOrigin != "" || r.SourceLabel != "" || r.ClonePending {
			return state, errors.New("managed workspace not retired or invalid disk layout")
		}
	} else if r.DiskOrigin != "" {
		if err := a.verifyRetainedDisk(r); err != nil {
			return protocol.RuntimeState{}, err
		}
	} else if _, e = os.Stat(diskPath); errors.Is(e, os.ErrNotExist) {
		if r.ClonePending {
			if e = os.MkdirAll(diskPath, 0700); e != nil {
				return protocol.RuntimeState{}, e
			}
		} else if _, e = a.lima(ctx, "disk", "create", r.Disk, "--size", fmt.Sprintf("%dGiB", r.Sandbox.Resources.DiskGiB), "--format", "raw"); e != nil {
			return protocol.RuntimeState{}, e
		}
	}
	template, e := a.template(r)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	path := filepath.Join(r.Dir, "lima.yaml")
	if e = runtimeutil.AtomicWrite(path, template, 0600); e != nil {
		return protocol.RuntimeState{}, e
	}
	if _, e = os.Stat(filepath.Join(a.home(), r.Name, "lima.yaml")); errors.Is(e, os.ErrNotExist) {
		if r.ClonePending {
			// Register only the stopped machine first. Lima must not create or
			// format a workspace before both template clones are in place.
			if _, err := os.Lstat(filepath.Join(a.home(), r.Name)); !errors.Is(err, os.ErrNotExist) {
				return protocol.RuntimeState{}, errors.New("clone registration requires a new instance directory")
			}
			var initial map[string]any
			if e = json.Unmarshal(template, &initial); e != nil {
				return protocol.RuntimeState{}, e
			}
			delete(initial, "additionalDisks")
			path = filepath.Join(r.Dir, "initial.yaml")
			if e = runtimeutil.AtomicJSON(path, initial); e != nil {
				return protocol.RuntimeState{}, e
			}
		}
		if _, e = a.lima(ctx, "create", "--name", r.Name, path); e != nil {
			return protocol.RuntimeState{}, e
		}
		if r.ClonePending {
			if e = a.removeRegistrationDisk(ctx, r); e != nil {
				return protocol.RuntimeState{}, e
			}
		}
	} else if e != nil {
		return protocol.RuntimeState{}, e
	} else {
		if state.State != "stopped" {
			return state, errors.New("cannot update runtime configuration unless observed stopped")
		}
		if e = runtimeutil.AtomicWrite(filepath.Join(a.home(), r.Name, "lima.yaml"), template, 0600); e != nil {
			return protocol.RuntimeState{}, e
		}
	}
	if r.ClonePending {
		if e = a.stopped(ctx, r); e != nil {
			return protocol.RuntimeState{}, e
		}
		if e = runtimeutil.AtomicWrite(filepath.Join(a.home(), r.Name, "lima.yaml"), template, 0600); e != nil {
			return protocol.RuntimeState{}, e
		}
		if e = a.cloneGolden(ctx, r); e != nil {
			return protocol.RuntimeState{}, e
		}
		r.ClonePending = false
		if e = a.write(r); e != nil {
			return protocol.RuntimeState{}, e
		}
	}
	// Lima creates missing share directories; verify the pinned mount again
	// immediately before launch so unmount cannot silently select local data.
	if _, err := a.checkHostRecipe(r, r.Sandbox); err != nil {
		return protocol.RuntimeState{}, err
	}
	if err := a.checkLocalStop(r.Sandbox.ID, true); err != nil {
		return protocol.RuntimeState{}, err
	}
	var drive *managedDrive
	launched := false
	defer func() {
		if drive != nil && !launched {
			if r.EphemeralWorkDisk {
				// Never publish or remove a partially launched local workspace.
				_ = a.closeEphemeral(r)
				return
			}
			// An interrupted start may already own a VMM. Fence and keep
			// the WAL if containment or publication cannot be proved.
			cleanup, cancel := context.WithTimeout(context.Background(), 70*time.Second)
			defer cancel()
			if _, err := a.stopManaged(cleanup, r, true); err != nil {
				if a.drives.CompareAndDelete(r.Sandbox.ID, drive) {
					drive.listener.Close()
					_ = drive.session.Close()
				}
			}
		}
	}()
	if r.Sandbox.TrustedLab && !r.usesBDS() {
		_, e = a.lima(ctx, "start", "--timeout=8m", r.Name)
	} else {
		policyPath := filepath.Join(r.Dir, "network.sb")
		policy, env := SeatbeltPolicy(r.Port), a.env()
		if r.usesBDS() {
			drive, e = a.attach(ctx, &r)
			if e != nil {
				return state, e
			}
			policy = drivePolicy(r.Port, drive.listener.Port())
			env = append(env, "HBX_VZ_NBD="+drive.listener.URL())
		}
		if e = runtimeutil.AtomicWrite(policyPath, []byte(policy), 0600); e != nil {
			return protocol.RuntimeState{}, e
		}
		launcher := a.cfg.LimaBinary
		if drive != nil {
			launcher = a.cfg.LimaVZNBD
		}
		binary, e2 := exec.LookPath(launcher)
		if e2 != nil {
			return protocol.RuntimeState{}, e2
		}
		_, e = a.run.Run(ctx, env, nil, "/usr/bin/sandbox-exec", "-f", policyPath, binary, "--tty=false", "start", "--timeout=8m", r.Name)
	}
	if e != nil {
		return protocol.RuntimeState{ID: r.Sandbox.ID, State: "unknown", Reason: "start failed; reconcile before retry"}, e
	}
	if r.Sandbox.HasLocality() {
		r.LocalityInitialized = true
		if e = a.write(r); e != nil {
			return state, e
		}
	}
	if drive != nil {
		if e = a.mountDrive(ctx, r, drive); e != nil {
			return state, fmt.Errorf("mount managed workspace: %w", e)
		}
	}
	if r.SourceLabel != "" {
		out, err := a.ssh(ctx, r, nil, runtimeutil.HelperDigestCommand)
		if err != nil || runtimeutil.CheckHelperDigest(out, helper.SHA256) != nil {
			if e = runtimeutil.InstallGuestHelper(ctx, a.run, a.endpoint(r), helper); e != nil {
				return protocol.RuntimeState{}, e
			}
		}
	} else if e = runtimeutil.InstallGuestHelper(ctx, a.run, a.endpoint(r), helper); e != nil {
		return protocol.RuntimeState{}, e
	}
	if r.Blank {
		if e = a.finishBlank(ctx, r); e != nil {
			return protocol.RuntimeState{}, e
		}
	}
	r.Unclean = false
	if e = a.write(r); e != nil {
		return protocol.RuntimeState{}, e
	}
	state, e = a.inspect(ctx, r)
	if e == nil && state.State == "running" {
		e = a.clearAllocation(&r)
		launched = e == nil && state.Ready
	}
	if drive != nil && !launched && e == nil {
		e = errors.New("managed workspace failed its readiness check")
	}
	return state, e
}

// Call only under the runtime lock after a confirmed running state or an
// explicitly completed stop/delete. A passive Stopped observation is not enough.
func (a *Adapter) clearAllocation(r *record) error {
	if r.Allocation == nil {
		return nil
	}
	r.Allocation = nil
	return a.write(*r)
}
func (a *Adapter) ensureKeys(ctx context.Context, r record) error {
	if r.Origin != "" {
		return nil
	}
	for _, key := range []string{"host_key", "user_key"} {
		path := filepath.Join(r.Dir, key)
		if _, e := os.Stat(path); errors.Is(e, os.ErrNotExist) {
			if _, e = a.run.Run(ctx, nil, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path); e != nil {
				return e
			}
		} else if e != nil {
			return e
		}
		if _, e := os.Stat(path + ".pub"); errors.Is(e, os.ErrNotExist) {
			pub, e := a.run.Run(ctx, nil, nil, "ssh-keygen", "-y", "-f", path)
			if e != nil {
				return e
			}
			if e = runtimeutil.AtomicWrite(path+".pub", pub, 0600); e != nil {
				return e
			}
		}
	}
	return nil
}
func (a *Adapter) template(r record) ([]byte, error) {
	locality, err := r.localityCommand(true)
	if err != nil {
		return nil, err
	}
	host, e := os.ReadFile(filepath.Join(r.Dir, "host_key"))
	if e != nil && r.Origin == "" {
		return nil, e
	}
	pub, e := os.ReadFile(filepath.Join(r.Dir, "user_key.pub"))
	if e != nil {
		return nil, e
	}
	hostpub, e := os.ReadFile(filepath.Join(r.Dir, "host_key.pub"))
	if e != nil {
		return nil, e
	}
	known := fmt.Sprintf("[127.0.0.1]:%d %s", r.Port, hostpub)
	if e = runtimeutil.AtomicWrite(filepath.Join(r.Dir, "known_hosts"), []byte(known), 0600); e != nil {
		return nil, e
	}
	arch := "aarch64"
	if r.Sandbox.Environment.Arch == "amd64" {
		arch = "x86_64"
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
install -d -m 700 /home/sbx/.ssh
printf '%%s' '%s' | base64 -d > /etc/ssh/ssh_host_ed25519_key
chmod 600 /etc/ssh/ssh_host_ed25519_key
ssh-keygen -y -f /etc/ssh/ssh_host_ed25519_key > /etc/ssh/ssh_host_ed25519_key.pub
printf '%%s' '%s' | base64 -d >> /home/sbx/.ssh/authorized_keys
chown -R sbx /home/sbx/.ssh
chmod 600 /home/sbx/.ssh/authorized_keys
mkdir -p /workspace /etc/hybridbox
%s
# Plain Lima skips its disk mount scripts. There is exactly one owned
# additional device in this template; verify size and filesystem before use.
test -b /dev/vdb
test "$(blockdev --getsize64 /dev/vdb)" = "%d"
fs="$(blkid -s TYPE -o value /dev/vdb || true)"
if [ -z "$fs" ]; then
  test -z "$(wipefs --noheadings --output TYPE /dev/vdb)"
  mkfs.ext4 -q -L '%s' /dev/vdb
else
  test "$fs" = ext4
  test "$(blkid -s LABEL -o value /dev/vdb)" = '%s'
fi
mountpoint -q /workspace || mount -o nodev,nosuid /dev/vdb /workspace
chown sbx /workspace
printf '%%s\n' '%s' > /etc/hybridbox/sandbox-id
printf '%%s\n' '%s' > /etc/hybridbox/environment-id
systemctl reload ssh.service
`, base64.StdEncoding.EncodeToString(host), base64.StdEncoding.EncodeToString(pub), locality, int64(r.Sandbox.Resources.DiskGiB)<<30, r.Disk, r.Disk, r.Sandbox.ID, r.Sandbox.Environment.ID)
	if r.Blank {
		// Lima still needs its bootstrap key to establish ControlMaster.
		// finishBlank removes it before publishing the one-shot marker.
		script = strings.Replace(script, fmt.Sprintf("printf '%%s\\n' '%s' > /etc/hybridbox/sandbox-id", r.Sandbox.ID), "test ! -e /etc/hybridbox/sandbox-id\nchown sbx:sbx /workspace", 1)
	}
	if r.Origin != "" {
		// The new host key only exists inside the claimed guest.
		script = "#!/bin/sh\nset -eu\ntest -s /etc/ssh/ssh_host_ed25519_key\n" + script[strings.Index(script, "mkdir -p /workspace"):]
	}
	if r.DiskOrigin != "" {
		// This workspace was already formatted by its previous machine.
		script = strings.Replace(script, `fs="$(blkid`, `test "$(blkid -s TYPE -o value /dev/vdb)" = ext4
fs="$(blkid`, 1)
	}
	if r.SourceLabel != "" {
		if !protocol.ValidID(r.SourceLabel) {
			return nil, errors.New("invalid template label")
		}
		relabel := fmt.Sprintf(`if [ "$(blkid -s LABEL -o value /dev/vdb)" = '%s' ]; then
  e2label /dev/vdb '%s'
  tune2fs -U random /dev/vdb
fi
`, r.SourceLabel, r.Disk)
		script = strings.Replace(script, `fs="$(blkid`, relabel+`fs="$(blkid`, 1)
	}
	if r.usesBDS() {
		start := strings.Index(script, "# Plain Lima skips")
		end := strings.Index(script, "chown sbx /workspace")
		if start < 0 || end < start {
			return nil, errors.New("unexpected managed workspace layout")
		}
		script = script[:start] + script[end+len("chown sbx /workspace"):]
	}
	cfg := map[string]any{"vmType": "vz", "plain": true, "arch": arch, "cpus": r.Sandbox.Resources.VCPU, "memory": fmt.Sprintf("%dMiB", r.Sandbox.Resources.MemoryMiB), "disk": "5GiB", "images": []any{map[string]any{"location": r.Sandbox.Environment.Image, "arch": arch, "digest": "sha256:" + r.Sandbox.Environment.ImageSHA256}}, "mounts": []any{}, "networks": []any{}, "containerd": map[string]any{"system": false, "user": false}, "rosetta": map[string]any{"enabled": false, "binfmt": false}, "user": map[string]any{"name": "sbx", "uid": 1000, "home": "/home/sbx", "shell": "/bin/bash"}, "ssh": map[string]any{"localPort": r.Port, "loadDotSSHPubKeys": false, "forwardAgent": false, "forwardX11": false, "overVsock": true}, "additionalDisks": []any{map[string]any{"name": r.Disk, "format": true, "fsType": "ext4"}}, "provision": []any{map[string]any{"mode": "dependency", "skipDefaultDependencyResolution": true, "script": "#!/bin/sh\nexit 0\n"}, map[string]any{"mode": "system", "script": script}}, "hostResolver": map[string]any{"enabled": false}, "dns": []string{"192.0.2.1"}}
	// JSON is a strict YAML subset and prevents template-value injection.
	if r.Sandbox.TrustedLab {
		cfg["dns"] = []string{"1.1.1.1", "8.8.8.8"}
	}
	cfg["propagateProxyEnv"] = false
	if r.SourceLabel != "" || r.DiskOrigin != "" {
		cfg["additionalDisks"] = []any{map[string]any{"name": r.Disk, "format": false, "fsType": "ext4"}}
	}
	if r.Sandbox.Toolchains {
		share, err := a.toolchainShare(r)
		if err != nil {
			return nil, err
		}
		r.HostMounts = append(slices.Clone(r.HostMounts), share)
		script += toolchainMountScript
		cfg["provision"].([]any)[1].(map[string]any)["script"] = script
	}
	if e := a.hostTemplate(r, cfg, script); e != nil {
		return nil, e
	}
	if r.usesBDS() {
		delete(cfg, "additionalDisks")
	}
	return json.MarshalIndent(cfg, "", "  ")
}
func (a *Adapter) endpoint(r record) protocol.GuestEndpoint {
	return protocol.GuestEndpoint{Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(r.Port)), User: "sbx", PrivateKeyPath: filepath.Join(r.Dir, "user_key"), KnownHostsPath: filepath.Join(r.Dir, "known_hosts")}
}
func (a *Adapter) Endpoint(ctx context.Context, id string) (protocol.GuestEndpoint, error) {
	if err := a.checkLocalStop(id, false); err != nil {
		return protocol.GuestEndpoint{}, err
	}
	r, e := a.read(id)
	if e != nil {
		return protocol.GuestEndpoint{}, e
	}
	if r.Deleted {
		return protocol.GuestEndpoint{}, os.ErrNotExist
	}
	if err := r.checkLocality(); err != nil {
		return protocol.GuestEndpoint{}, err
	}
	if !a.liveDrive(r) {
		return protocol.GuestEndpoint{}, errors.New("managed writer unavailable")
	}
	return a.endpoint(r), nil
}
func (a *Adapter) ssh(ctx context.Context, r record, input []byte, command string) ([]byte, error) {
	return a.run.Run(ctx, nil, input, "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "UserKnownHostsFile="+filepath.Join(r.Dir, "known_hosts"), "-i", filepath.Join(r.Dir, "user_key"), "-p", strconv.Itoa(r.Port), "sbx@127.0.0.1", command)
}
func (a *Adapter) Inspect(ctx context.Context, id string) (protocol.RuntimeState, error) {
	r, e := a.read(id)
	if errors.Is(e, os.ErrNotExist) {
		return protocol.RuntimeState{ID: id, State: "absent"}, nil
	}
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	return a.inspect(ctx, r)
}

func limaInstanceNotFound(output string, err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return false
	}
	// Lima 2.2.1 reports an unmatched named list query as a CLI error.
	// Require the missing-instance diagnostic without other failure output.
	found := false
	for line := range strings.SplitSeq(output+"\n"+string(exit.Stderr), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "[]" {
			continue
		}
		if _, message, ok := strings.Cut(line, " msg="); ok {
			line, _ = strconv.Unquote(message)
		}
		if line != "unmatched instances" && line != "No instance matching" && !strings.HasPrefix(line, "No instance matching ") {
			return false
		}
		found = true
	}
	return found
}

func (a *Adapter) limaState(ctx context.Context, r record) (protocol.RuntimeState, error) {
	state := protocol.RuntimeState{ID: r.Sandbox.ID, Unclean: r.Unclean}
	if r.Deleted {
		state.State = "deleted"
		return state, nil
	}
	b, e := a.lima(ctx, "list", "--json", r.Name)
	output := strings.TrimSpace(string(b))
	if e != nil && (ctx.Err() != nil || !limaInstanceNotFound(output, e)) {
		return state, e
	}
	if e != nil || output == "" || output == "[]" {
		state.State = "absent"
		if r.Allocation != nil {
			state.Reason = "AllocationPending"
		}
		return state, nil
	}
	var info struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if e = json.Unmarshal(b, &info); e != nil {
		return state, e
	}
	if info.Name != "" && info.Name != r.Name {
		return state, errors.New("Lima instance identity mismatch")
	}
	if strings.TrimSpace(info.Status) == "" {
		return state, errors.New("Lima instance status missing")
	}
	state.State = strings.ToLower(info.Status)
	if state.State != "running" {
		if r.Allocation != nil {
			state.Reason = "AllocationPending"
		}
		return state, nil
	}
	return state, nil
}

func (a *Adapter) inspect(ctx context.Context, r record) (protocol.RuntimeState, error) {
	state, e := a.limaState(ctx, r)
	if e != nil || state.State != "running" {
		return state, e
	}
	if !a.liveDrive(r) {
		state.Reason = "managed writer unavailable"
		return state, nil
	}
	if _, e := os.Stat(filepath.Join(r.Dir, "known_hosts")); e != nil {
		state.Reason = "pinned SSH host key not present"
		return state, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := "set -e; cat /etc/hybridbox/sandbox-id /proc/sys/kernel/random/boot_id; mountpoint -q /workspace; test -x /usr/local/bin/sbx-guest-helper" + hostMountHealthCommand(r.HostMounts)
	hasToolchainProbe := r.Sandbox.Toolchains && !r.Blank
	if hasToolchainProbe {
		share, err := a.toolchainShare(r)
		if err != nil {
			return state, err
		}
		command += hostMountHealthCommand([]hoststorage.Mount{share}) + runtimeutil.ToolchainHealth
	}
	locality, err := r.localityCommand(false)
	if err != nil {
		return state, err
	}
	if locality != "" {
		command += "; " + locality
	}
	if r.usesBDS() {
		command += "; " + runtimeutil.WorkspaceMounted
	}
	expected := r.Sandbox.ID
	if r.Blank {
		command = runtimeutil.BlankProbe
		expected = "blank"
	}
	if r.HelperSHA256 != "" {
		command += "; " + runtimeutil.HelperDigestCommand
	}
	b, e := a.ssh(cctx, r, nil, command)
	if e != nil {
		state.Reason = "guest identity, workspace or helper not ready"
		if len(r.HostMounts) > 0 || hasToolchainProbe {
			state.Reason = hostProbeFailure(cctx, e)
		}
		return state, nil
	}
	lines := strings.Fields(string(b))
	wantFields := 2
	if r.HelperSHA256 != "" {
		wantFields = 4
	}
	if len(lines) != wantFields || lines[0] != expected {
		state.Reason = "guest identity mismatch"
		return state, nil
	}
	if r.HelperSHA256 != "" && runtimeutil.ValidSHA(lines[2]) {
		state.ExpectedHelperSHA256, state.MeasuredHelperSHA256 = r.HelperSHA256, lines[2]
	}
	if r.HelperSHA256 != "" && runtimeutil.CheckHelperDigest([]byte(strings.Join(lines[2:], " ")), r.HelperSHA256) != nil {
		state.Reason = "guest helper upgrade is not verified"
		return state, nil
	}
	state.Ready = true
	state.BootID = lines[1]
	return state, nil
}
func (a *Adapter) Stop(ctx context.Context, id string, force bool) (protocol.RuntimeState, error) {
	ctx, cancel := a.watchPanic(ctx, id)
	defer cancel()
	unlock, e := a.begin()
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	defer unlock()
	r, e := a.read(id)
	if e != nil {
		return protocol.RuntimeState{}, e
	}
	if r.Deleted {
		return protocol.RuntimeState{ID: id, State: "deleted"}, nil
	}
	if r.EphemeralWorkDisk {
		return protocol.RuntimeState{}, errors.New("ephemeral compute requires lease teardown")
	}
	if r.Sandbox.VolumeID != "" {
		return a.stopManaged(ctx, r, force)
	}
	args := []string{"stop"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, r.Name)
	if _, e = a.lima(ctx, args...); e != nil {
		return protocol.RuntimeState{}, e
	}
	r.Unclean = force
	if e = a.write(r); e != nil {
		return protocol.RuntimeState{}, e
	}
	state, e := a.inspect(ctx, r)
	if e == nil && (state.State == "stopped" || state.State == "absent") {
		e = a.clearAllocation(&r)
	}
	return state, e
}
func (a *Adapter) DeleteCompute(ctx context.Context, id string) error {
	unlock, e := a.begin()
	if e != nil {
		return e
	}
	defer unlock()
	r, e := a.read(id)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if r.Deleted {
		return nil
	}
	if r.EphemeralWorkDisk {
		return errors.New("ephemeral compute requires lease teardown")
	}
	state, e := a.inspect(ctx, r)
	if e != nil {
		return e
	}
	if state.State != "stopped" && state.State != "absent" {
		return errors.New("sandbox must be observed stopped before deleting compute")
	}
	if r.Sandbox.VolumeID != "" {
		local, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if _, e = a.waitStopped(local, r); e != nil {
			return e
		}
		if e = a.finishDrive(ctx, &r, true); e != nil {
			return e
		}
	}
	if state.State != "absent" {
		if _, e = a.lima(ctx, "delete", r.Name); e != nil {
			return e
		}
		state, e = a.inspect(ctx, r)
		if e != nil {
			return e
		}
		if state.State != "absent" {
			return errors.New("compute deletion outcome requires reconciliation")
		}
	}
	r.Deleted = true
	r.Allocation = nil
	return a.write(r)
}

var _ protocol.Runtime = (*Adapter)(nil)

func (a *Adapter) limits() protocol.NodeLimits {
	if a.cfg.NodeLimits != nil {
		return *a.cfg.NodeLimits
	}
	limits := protocol.DefaultNodeLimits()
	limits.MaxVCPU, limits.MaxMemoryMiB = 1024, 16*1024*1024
	if a.cfg.MaxVMs != 0 {
		limits.MaxVMs = a.cfg.MaxVMs
	}
	if a.cfg.MaxDiskGiB != 0 {
		limits.MaxDiskGiB = a.cfg.MaxDiskGiB
	}
	if a.cfg.UnlimitedVMs {
		limits.MaxVMs = 1024
	}
	limits.MinFreeDiskGiB = 1
	return limits
}

func (a *Adapter) vmLimits() protocol.VMLimits {
	limits := a.limits()
	return a.cfg.VMLimits.Intersect(limits.VMLimits).
		Intersect(protocol.VMLimits{MaxVCPUPerVM: limits.MaxVCPU, MaxMemoryMiBPerVM: limits.MaxMemoryMiB, MaxDiskGiBPerVM: limits.MaxDiskGiB}).
		Intersect(protocol.VMLimits{MaxVCPUPerVM: a.cfg.MaxVCPU, MaxMemoryMiBPerVM: a.cfg.MaxMemoryMiB})
}
