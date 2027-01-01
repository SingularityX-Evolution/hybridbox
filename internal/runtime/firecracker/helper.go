package firecracker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// HostConfig is loaded from a root-owned fixed path by sbx-host-helper. Neither
// root state nor executable paths can be supplied in node requests.
type HostConfig struct {
	BDSSlots        []int               `json:"bds_slots,omitempty"`
	BDSHelperSHA256 string              `json:"bds_helper_sha256,omitempty"`
	BDSVolumes      map[string]BDSDrive `json:"bds_volumes,omitempty"`
	RootUpdateMode  component.Mode      `json:"root_update_mode,omitempty"`
	protocol.VMLimits
	SeccompLevel        *int                 `json:"seccomp_level,omitempty"`
	SeccompFilter       string               `json:"seccomp_filter,omitempty"`
	SeccompFilterSHA256 string               `json:"seccomp_filter_sha256,omitempty"`
	DiskRate            *Rate                `json:"disk_rate,omitempty"`
	NetworkRate         *Rate                `json:"network_rate,omitempty"`
	CgroupV2            CgroupPolicy         `json:"cgroup_v2,omitempty"`
	Limits              *protocol.NodeLimits `json:"limits,omitempty"`
	VsockEndpoints      map[string]string    `json:"vsock_endpoints,omitempty"`
	StateDir            string               `json:"state_dir"`
	ImageDir            string               `json:"image_dir"`
	Firecracker         string               `json:"firecracker"`
	Jailer              string               `json:"jailer"`
	UID                 int                  `json:"uid"`
	GID                 int                  `json:"gid"`
	AgentUID            int                  `json:"agent_uid"`
	MaxVMs              int                  `json:"max_vms"`
}
type Helper struct {
	bridge       string
	verifiedBase bool
	mode         protocol.CoWMode
	blank        bool
	Config       HostConfig
	Run          runtimeutil.Runner
	reserveDisk  func(*os.File, int64) error // injectable only by package tests
	kernel       kernelAccess
}
type fcRecord struct {
	CoW              protocol.CoWMode
	SeedSHA, Origin  string
	Blank            bool
	Sandbox          protocol.Sandbox
	Name             string
	Endpoint         protocol.GuestEndpoint
	Deleted, Unclean bool
	HelperSHA256     string
}

func (h *Helper) run(ctx context.Context, input []byte, bin string, args ...string) ([]byte, error) {
	r := h.Run
	if r == nil {
		r = runtimeutil.ExecRunner{}
	}
	return r.Run(ctx, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, input, bin, args...)
}
func SecurePath(path string) error {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, " \t\r\n\"\\") {
		return errors.New("host policy paths must be absolute and contain no whitespace or command quoting characters")
	}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		s, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if s.Mode()&os.ModeSymlink != 0 {
			return errors.New("host policy path may not contain symlinks")
		}
		st, ok := s.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || s.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("%s must be root-owned and not group/world writable", p)
		}
		if p == "/" {
			break
		}
	}
	return nil
}
func (h *Helper) validateConfig() error {
	c := h.Config
	if err := c.validateHardening(); err != nil {
		return err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("host helper requires root on Linux")
	}
	if c.UID < 100 || c.GID < 100 || c.AgentUID < 100 || c.MaxVMs < 1 || c.MaxVMs > 32 {
		return errors.New("invalid fixed uid/gid/max_vms policy")
	}
	if err := h.vmLimits().Validate(); err != nil {
		return err
	}
	if err := h.limits().Validate(); err != nil {
		return err
	}
	if len(c.VsockEndpoints) > 64 {
		return errors.New("too many approved vsock endpoints")
	}
	for key, path := range c.VsockEndpoints {
		if !protocol.ValidID(key) || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			return errors.New("invalid approved vsock endpoint")
		}
	}
	for _, p := range []string{c.StateDir, c.ImageDir, c.Firecracker, c.Jailer} {
		if e := SecurePath(p); e != nil {
			return e
		}
	}
	return nil
}
func (h Helper) Handle(ctx context.Context, q Request) Response {
	r := Response{}
	if e := h.validateConfig(); e != nil {
		r.Error = e.Error()
		return r
	}
	if id := q.Sandbox.ID; (q.Action == "create" || q.Action == "start") && protocol.ValidID(id) {
		if err := h.checkLocalStop(id, true); err != nil {
			r.Error = err.Error()
			return r
		}
	}
	if q.Action == "claim-blank" || q.Action == "probe" || q.Action == "create" || q.Action == "start" || q.Action == "capacity" || q.Action == "resize" {
		if err := h.restrict(q); err != nil {
			r.Error = err.Error()
			return r
		}
	}
	if q.Action == "probe" || q.Action == "create" || q.Action == "start" || q.Action == "resize" {
		if e := h.verifyVersions(ctx); e != nil {
			r.Error = e.Error()
			return r
		}
	}
	if q.Action == "probe" || q.Action == "create" || q.Action == "start" {
		if err := h.preflight(ctx); err != nil {
			r.Error = err.Error()
			return r
		}
	}
	if q.Action == "probe" {
		r.Capability = protocol.Capability{Runtime: "linux-firecracker", Arch: runtime.GOARCH}
		f, e := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
		if e != nil {
			r.Capability.Reason = e.Error()
			return r
		}
		f.Close()
		tools := []string{"ip", "nft", "mkfs.ext4", "ssh", "ssh-keygen"}
		if q.CoW == "" || q.CoW == protocol.CoWModeCopy {
			tools = append(tools, "debugfs")
		}
		for _, b := range tools {
			if _, e = exec.LookPath(b); e != nil {
				r.Capability.Reason = e.Error()
				return r
			}
		}
		r.Capability.Available = true
		r.Capability.BDS = h.remoteCapable()
		r.Capability.NetworkIsolation = true
		r.Capability.Reason = "dedicated netns with nftables default-drop"
		capacity, err := runtimeutil.HostCapacity(h.Config.StateDir)
		if err != nil {
			r.Error = err.Error()
			return r
		}
		limits := h.limits()
		topology := runtimeutil.Topology(capacity, limits, h.vmLimits())
		topology.VsockSupported, topology.L4AllowlistSupported = true, ipv4Forwarding()
		for key := range h.Config.VsockEndpoints {
			topology.VsockEndpointKeys = append(topology.VsockEndpointKeys, key)
		}
		slices.Sort(topology.VsockEndpointKeys)
		r.Capability.Topology = &topology
		r.Capability.ResourceSizing = true
		r.Capability.ResourceLimits = &limits
		return r
	}
	if e := runtimeutil.InitRoot(h.Config.StateDir, "hybridbox/firecracker/v1"); e != nil {
		r.Error = e.Error()
		return r
	}
	return h.dispatch(ctx, q)
}

// dispatch runs only after fixed host policy and request preflight.
func (h Helper) dispatch(ctx context.Context, q Request) Response {
	var r Response
	var e error
	if q.Action == "cow" {
		r.CoW, e = h.resolveCoW(q.CoW)
		if e == nil && r.CoW != protocol.CoWModeCopy {
			e = h.probeVolume()
		}
		if e != nil {
			r.Error = e.Error()
		}
		return r
	}
	if q.Action == "sweep-blanks" {
		if err := h.sweepBlanks(ctx); err != nil {
			r.Error = err.Error()
		}
		return r
	}
	if q.Action == "capacity" {
		r.Capability.ResourceLimits = h.effectiveLimits()
		r.Capacity, e = h.measureCapacity("", q.TenantCapacity)
		if e != nil {
			r.Error = e.Error()
		}
		return r
	}
	id := q.ID
	if q.Action == "create" {
		id = q.Sandbox.ID
	}
	if !protocol.ValidID(id) {
		r.Error = "invalid sandbox ID"
		return r
	}
	if q.Action == "workspace-exists" {
		r.WorkspaceExists, e = h.workspaceExists(ctx, id)
		if e != nil {
			r.Error = e.Error()
		}
		return r
	}
	if (q.Action == "create" || q.Action == "start") && !runtimeutil.ValidSHA(q.HelperSHA256) {
		r.Error = "validated guest helper SHA256 is required"
		return r
	}
	ids := []string{id}
	if q.Action == "claim-blank" {
		ids = append(ids, q.Sandbox.ID)
	}
	unlock, e := h.lockSandboxes(ctx, ids...)
	if e != nil {
		r.Error = e.Error()
		return r
	}
	defer unlock()
	var rec fcRecord
	var reservation launchReservation
	defer reservation.release()
	if q.Action == "create" || q.Action == "start" || q.Action == "endpoint" {
		if err := h.checkLocalStop(id, q.Action != "endpoint"); err != nil {
			r.Error = err.Error()
			return r
		}
	}
	if (q.Action == "create" || q.Action == "start") && q.Sandbox.VolumeID != "" {
		if q.Blank || !h.Config.remoteEnabled() || !validBridge(q.Bridge) || q.CoW != protocol.CoWModeCopy || !protocol.ValidVolumeID(q.Sandbox.VolumeID) || q.Sandbox.Runtime != "linux-firecracker" {
			return Response{Error: "invalid BDS launch policy"}
		}
		h.bridge = q.Bridge
	}
	if q.Action == "create" {
		h.mode, e = h.resolveCoW(q.CoW)
		if e == nil && q.Blank {
			h.blank = true
			e = h.validateBlank(q.Sandbox)
		}
		if e == nil {
			rec, e = h.create(ctx, q.Sandbox, &reservation)
		}
	} else {
		rec, e = h.read(id)
	}
	if errors.Is(e, os.ErrNotExist) && q.Action == "inspect" {
		r.State = protocol.RuntimeState{ID: id, State: "absent"}
		return r
	}
	if errors.Is(e, os.ErrNotExist) && (q.Action == "delete" || q.Action == "discard-blank") {
		return r
	}
	if e != nil {
		r.Error = e.Error()
		return r
	}
	switch q.Action {
	case "claim-blank":
		if _, ok := h.Config.BDSVolumes[q.Sandbox.ID]; ok || q.Sandbox.VolumeID != "" {
			e = errors.New("BDS requires a cold launch")
			break
		}
		r.State, e = h.claimBlank(ctx, rec, q)
	case "discard-blank":
		e = h.discardBlank(ctx, rec)
	case "create", "start":
		if rec.Sandbox.VolumeID != q.Sandbox.VolumeID || rec.Blank != q.Blank || q.Action == "start" && rec.Blank {
			e = errors.New("invalid pool lifecycle")
			break
		}
		// Only the hash is consumed by the privileged host. HelperPath remains
		// opaque metadata; the unprivileged adapter uploads its validated bytes.
		if rec, e = h.prepareHelperUpdate(rec, q); e == nil {
			r.State, e = h.start(ctx, rec, &reservation)
			if e == nil && rec.overlay() && r.State.Ready {
				r.VerifiedHelperSHA256 = rec.HelperSHA256
				break
			}
		}
		r.State.Ready = false
		r.State.Reason = "guest helper must be installed and digest-verified by node"
	case "inspect":
		r.State, e = h.inspect(ctx, rec)
		r.ExpectedHelperSHA256 = r.State.ExpectedHelperSHA256
		r.MeasuredHelperSHA256 = r.State.MeasuredHelperSHA256
	case "resize":
		r.State, e = h.resizeStopped(ctx, rec, q)
		r.ResizeRejected = errors.Is(e, protocol.ErrResizeRejected)
	case "stop":
		r.State, e = h.stop(ctx, rec, q.Force)
	case "delete":
		e = h.delete(ctx, rec)
	case "endpoint":
		if rec.Deleted {
			e = os.ErrNotExist
		} else if e = h.driveReady(ctx, rec); e == nil {
			r.Endpoint = rec.Endpoint
		}
	default:
		e = errors.New("unsupported helper action")
	}
	if e != nil {
		r.Error = e.Error()
	}
	return r
}

func (h *Helper) resizeStopped(ctx context.Context, rec fcRecord, q Request) (protocol.RuntimeState, error) {
	if q.Resize == nil || q.ID != q.Sandbox.ID {
		return protocol.RuntimeState{}, errors.New("resize specification and matching sandbox ID are required")
	}
	sized := q.Sandbox
	sized.Resources = q.Resize.Apply(sized.Resources)
	applied := runtimeutil.SameMachine(rec.Sandbox, sized)
	if !applied && !runtimeutil.SameMachine(rec.Sandbox, q.Sandbox) {
		return protocol.RuntimeState{}, errors.New("runtime machine definition matches neither resize specification")
	}
	state, err := h.inspect(ctx, rec)
	if err != nil {
		return state, err
	}
	// Even a paused or unstarted VMM is live. Confirm its owned process
	// is gone while holding the same lock used for start and stop.
	_, processErr := h.process(rec)
	if rec.Deleted || state.State != "stopped" || !errors.Is(processErr, os.ErrNotExist) {
		err := errors.New("resize requires stopped compute and no live VMM")
		if !applied {
			err = fmt.Errorf("%w: %v", protocol.ErrResizeRejected, err)
		}
		return state, err
	}
	if applied {
		return state, runtimeutil.SyncDir(h.dir(rec.Sandbox.ID))
	}
	if q.RecoveryOnly {
		return state, fmt.Errorf("%w: resize authorization changed", protocol.ErrResizeRejected)
	}
	root := h.root(rec)
	sys, sysErr := os.Lstat(filepath.Join(root, "rootfs.ext4"))
	work, workErr := os.Lstat(filepath.Join(h.Config.StateDir, "workdisks", rec.Sandbox.WorkDiskID+".ext4"))
	link, linkErr := os.Lstat(filepath.Join(root, "workspace.ext4"))
	if sysErr != nil || !sys.Mode().IsRegular() || rec.Sandbox.VolumeID == "" && (workErr != nil || linkErr != nil || !work.Mode().IsRegular() || !link.Mode().IsRegular() || !os.SameFile(work, link)) {
		return state, fmt.Errorf("%w: existing system disk or owned work disk is unavailable", protocol.ErrResizeRejected)
	}
	if err = q.Resize.Validate(sized.Runtime); err == nil {
		err = h.validateNetwork(sized.NetworkPolicy)
	}
	if err == nil {
		var unlock func()
		unlock, err = runtimeutil.Lock(h.Config.StateDir)
		if err == nil {
			defer unlock()
			rec.Sandbox.Resources = sized.Resources
			err = h.admit(rec)
		}
	}
	if err != nil {
		return state, fmt.Errorf("%w: %v", protocol.ErrResizeRejected, err)
	}
	if err = ctx.Err(); err != nil {
		return state, err
	}
	if err = h.save(rec); err != nil {
		return state, fmt.Errorf("%w: %v", protocol.ErrResizeRejected, err)
	}
	return state, runtimeutil.SyncDir(h.dir(rec.Sandbox.ID))
}
func (h *Helper) prepareHelperUpdate(rec fcRecord, q Request) (fcRecord, error) {
	if rec.Deleted || !runtimeutil.SameMachine(rec.Sandbox, q.Sandbox) {
		return rec, errors.New("machine definition cannot change on restart")
	}
	if !runtimeutil.ValidSHA(q.HelperSHA256) {
		return rec, errors.New("validated guest helper SHA256 is required")
	}
	rec.Sandbox.VolumeWriterEpoch = q.Sandbox.VolumeWriterEpoch
	rec.Sandbox.Environment.HelperPath = q.Sandbox.Environment.HelperPath
	rec.HelperSHA256 = q.HelperSHA256
	return rec, h.save(rec)
}
func (h *Helper) verifyVersions(ctx context.Context) error {
	for _, tool := range []struct{ path, name string }{{h.Config.Firecracker, "Firecracker"}, {h.Config.Jailer, "Jailer"}} {
		out, e := h.run(ctx, nil, tool.path, "--version")
		if e != nil {
			return e
		}
		// Firecracker v1.17.0 prints an exit log line to stdout after the version;
		// compare only the first non-empty line so both builds and newer releases work.
		version := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0])
		if version != tool.name+" v1.17.0" {
			return fmt.Errorf("%s v1.17.0 is required (got %q)", tool.name, version)
		}
	}
	return nil
}
func (h *Helper) dir(id string) string { return filepath.Join(h.Config.StateDir, "instances", id) }
func (h *Helper) root(r fcRecord) string {
	return filepath.Join(h.Config.StateDir, "jails", filepath.Base(h.Config.Firecracker), r.Name, "root")
}
func (h *Helper) read(id string) (fcRecord, error) {
	var r fcRecord
	if !protocol.ValidID(id) {
		return r, errors.New("invalid sandbox ID")
	}
	e := runtimeutil.ReadJSON(filepath.Join(h.dir(id), "record.json"), &r)
	if e == nil && (r.Sandbox.ID != id || r.Name != runtimeutil.ShortID("s", r.machineID()) || (r.Origin != "" && !protocol.ValidID(r.Origin))) {
		e = errors.New("sandbox ownership mismatch")
	}
	return r, e
}
func (h *Helper) save(r fcRecord) error {
	return runtimeutil.AtomicJSON(filepath.Join(h.dir(r.Sandbox.ID), "record.json"), r)
}
func (h *Helper) approvedImage(path, hash string) error {
	rel, e := filepath.Rel(h.Config.ImageDir, path)
	if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("image must be installed under root-owned image_dir")
	}
	if e = SecurePath(path); e != nil {
		return e
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return h.verifyImage(f, hash, verityDigest(f))
}

// fs-verity seals file contents and checks blocks on read. Its descriptor
// digest is NOT the recipe's SHA-256. Bind the two only after hashing that
// same open file and keep the binding in the root-only helper state.
func (h *Helper) verifyImage(f *os.File, hash, seal string) error {
	if !runtimeutil.ValidSHA(seal) || !runtimeutil.ValidSHA(hash) {
		return runtimeutil.VerifyOpenFile(f, hash)
	}
	path := filepath.Join(h.Config.StateDir, "verified-images", seal)
	if SecurePath(path) == nil {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() == 64 {
			if data, err := os.ReadFile(path); err == nil && string(data) == hash {
				return nil
			}
		}
	}
	if err := runtimeutil.VerifyOpenFile(f, hash); err != nil {
		return err
	}
	// A missing binding costs one full verification on the next boot.
	if os.MkdirAll(filepath.Dir(path), 0700) == nil && SecurePath(filepath.Dir(path)) == nil {
		_ = runtimeutil.AtomicWrite(path, []byte(hash), 0600)
	}
	return nil
}
func (h *Helper) create(ctx context.Context, s protocol.Sandbox, reservation *launchReservation) (fcRecord, error) {
	var r fcRecord
	if e := s.Validate(); e != nil {
		return r, e
	}
	if s.Runtime != "linux-firecracker" || s.Environment.Arch != runtime.GOARCH {
		return r, errors.New("runtime/native architecture mismatch")
	}
	if !protocol.ValidID(s.Environment.ID) || s.Resources.GPU != nil {
		return r, errors.New("invalid environment or resource budget")
	}
	if r, e := h.read(s.ID); e == nil {
		if r.Deleted || !runtimeutil.SameMachine(r.Sandbox, s) {
			return r, errors.New("conflicting existing sandbox")
		}
		return r, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return r, e
	}
	if e := h.validateNetwork(s.NetworkPolicy); e != nil {
		return r, e
	}
	if e := h.approvedImage(s.Environment.Image, s.Environment.ImageSHA256); e != nil {
		return r, e
	}
	h.verifiedBase = true
	if e := h.approvedImage(s.Environment.Kernel, s.Environment.KernelSHA256); e != nil {
		return r, e
	}
	// Allocate the subnet, workspace and record atomically, after hashing.
	if e := os.MkdirAll(h.Config.StateDir, 0700); e != nil {
		return r, e
	}
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return r, err
	}
	defer unlock()
	entries, err := os.ReadDir(filepath.Join(h.Config.StateDir, "instances"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return r, err
	}
	count := 0
	for _, x := range entries {
		o, e := h.read(x.Name())
		if e != nil {
			return r, fmt.Errorf("cannot verify existing workspace ownership: %w", e)
		}
		oldHost, _, _ := networkNames(o.Name)
		newHost, _, _ := networkNames(runtimeutil.ShortID("s", s.ID))
		if !o.Deleted && oldHost == newHost {
			return r, errors.New("management subnet collision")
		}
		if !o.Deleted {
			count++
		}
		if o.Sandbox.WorkDiskID == s.WorkDiskID && (!o.Deleted || o.Sandbox.Owner != s.Owner || o.Sandbox.Project != s.Project) {
			return r, errors.New("workspace already assigned or belongs to another owner")
		}
	}
	if count >= h.Config.MaxVMs {
		return r, errors.New("VM budget reached")
	}
	r = fcRecord{CoW: h.mode, Blank: h.blank, Sandbox: s, Name: runtimeutil.ShortID("s", s.ID)}
	if e := h.admit(r); e != nil {
		return r, e
	}
	_, guest, _ := networkNames(r.Name)
	r.Endpoint = protocol.GuestEndpoint{Address: net.JoinHostPort(guest, "2222"), User: "sbx", PrivateKeyPath: filepath.Join(h.dir(s.ID), "user_key"), KnownHostsPath: filepath.Join(h.dir(s.ID), "known_hosts")}
	// A failed record write must not leave an empty directory that breaks
	// every subsequent capacity scan.
	if err = os.MkdirAll(filepath.Dir(h.dir(s.ID)), 0700); err != nil {
		return r, err
	}
	stage, err := os.MkdirTemp(h.Config.StateDir, ".create-")
	if err != nil {
		return r, err
	}
	defer os.RemoveAll(stage)
	if err = runtimeutil.AtomicJSON(filepath.Join(stage, "record.json"), r); err != nil {
		return r, err
	}
	if err = os.Rename(stage, h.dir(s.ID)); err != nil {
		return r, err
	}
	// Inventory readers must see both the record and the reservation, or
	// neither. Roll publication back under the same lock on a flock failure.
	if err = reservation.acquire(h.dir(s.ID)); err != nil {
		return r, errors.Join(err, os.Rename(h.dir(s.ID), stage))
	}
	return r, nil
}
func (h *Helper) ensureKeys(ctx context.Context, r fcRecord) error {
	if r.Origin != "" {
		return nil
	}
	for _, key := range []string{"user_key", "host_key"} {
		p := filepath.Join(h.dir(r.Sandbox.ID), key)
		if _, e := os.Stat(p); errors.Is(e, os.ErrNotExist) {
			if _, e = os.Stat(filepath.Join(h.root(r), "rootfs.ext4")); e == nil {
				return errors.New("existing rootfs lost SSH identity; refusing rekey")
			}
			if _, e = h.run(ctx, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", p); e != nil {
				return e
			}
		} else if e != nil {
			return e
		}
		if _, e := os.Stat(p + ".pub"); errors.Is(e, os.ErrNotExist) {
			pub, e := h.run(ctx, nil, "ssh-keygen", "-y", "-f", p)
			if e != nil {
				return e
			}
			if e = runtimeutil.AtomicWrite(p+".pub", pub, 0600); e != nil {
				return e
			}
		}
	}
	pub, e := os.ReadFile(filepath.Join(h.dir(r.Sandbox.ID), "host_key.pub"))
	if e != nil {
		return e
	}
	host, _, e := net.SplitHostPort(r.Endpoint.Address)
	if e != nil {
		return e
	}
	if e = runtimeutil.AtomicWrite(r.Endpoint.KnownHostsPath, []byte("["+host+"]:2222 "+string(pub)), 0600); e != nil {
		return e
	}
	for _, p := range []string{h.Config.StateDir, filepath.Join(h.Config.StateDir, "instances"), h.dir(r.Sandbox.ID)} {
		if e = os.Chmod(p, 0711); e != nil {
			return e
		}
	}
	for _, p := range []string{r.Endpoint.PrivateKeyPath, r.Endpoint.KnownHostsPath} {
		if e = os.Chown(p, h.Config.AgentUID, -1); e != nil {
			return e
		}
	}
	return nil
}

func networkNames(name string) (host, peer, iface string) {
	sum := sha256.Sum256([]byte(name))
	slot := int(sum[0])<<6 | int(sum[1]>>2)
	third := slot >> 6
	fourth := (slot & 63) * 4
	return fmt.Sprintf("169.254.%d.%d", third, fourth+1), fmt.Sprintf("169.254.%d.%d", third, fourth+2), "h" + name
}
func (h *Helper) setupNetwork(ctx context.Context, r fcRecord) error {
	host, peer, iface := networkNames(r.Name)
	ns := r.Name
	// Journal namespace and table ownership separately. Only a completed
	// setup using the current host rules is eligible for immediate reuse.
	marker := filepath.Join(h.dir(r.Sandbox.ID), "network.ready")
	policy := r.Sandbox.NetworkPolicy
	routed := routedPolicy(policy)
	hostTable := "sbx_" + ns
	if data, e := os.ReadFile(marker); e == nil {
		if string(data) == "inet-v2:"+ns+"\n" {
			if _, e = h.run(ctx, nil, "ip", "netns", "exec", ns, "nft", "list", "table", "inet", "sbx"); e == nil {
				if _, e = h.run(ctx, nil, "nft", "list", "table", "inet", hostTable); e != nil {
					return errors.New("owned network lost host forwarding guard")
				}
				return nil
			}
			if _, e = os.Lstat("/var/run/netns/" + ns); !errors.Is(e, os.ErrNotExist) {
				return errors.New("owned network lost firewall; stop/reconcile required")
			}
		}
		// Rebuild partial and previous-generation networks only after a confirmed stop.
		if _, pe := h.process(r); !errors.Is(pe, os.ErrNotExist) {
			return errors.New("cannot rebuild network with live or uncertain VMM ownership")
		}
		if err := h.teardownNetwork(ctx, r); err != nil {
			return err
		}
		return h.setupNetwork(ctx, r)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	commands := [][]string{{"ip", "netns", "add", ns}, {"ip", "link", "add", iface, "type", "veth", "peer", "name", "uplink", "netns", ns}, {"ip", "addr", "add", host + "/30", "dev", iface}, {"ip", "link", "set", iface, "up"}, {"ip", "netns", "exec", ns, "ip", "addr", "add", peer + "/30", "dev", "uplink"}, {"ip", "netns", "exec", ns, "ip", "link", "set", "uplink", "up"}, {"ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"}, {"ip", "netns", "exec", ns, "ip", "tuntap", "add", "dev", "tap0", "mode", "tap", "user", strconv.Itoa(h.Config.UID)}, {"ip", "netns", "exec", ns, "ip", "addr", "add", "172.30.0.1/30", "dev", "tap0"}, {"ip", "netns", "exec", ns, "ip", "link", "set", "tap0", "up"}, {"ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv4.ip_forward=1"}, {"ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"}}
	writeStage := func(stage string) error {
		if err := runtimeutil.AtomicWrite(marker, []byte(stage+":"+ns+"\n"), 0600); err != nil {
			return err
		}
		return runtimeutil.SyncDir(filepath.Dir(marker))
	}
	if _, err := os.Lstat("/var/run/netns/" + ns); !errors.Is(err, os.ErrNotExist) {
		return errors.New("refusing to adopt preexisting or unverifiable namespace")
	}
	if err := writeStage("pending-ns"); err != nil {
		return err
	}
	created, hostRules := false, false
	rollback := func(cause error) error {
		interrupted := ctx.Err() != nil
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// A canceled ip/nft command may have committed in the kernel
		// before reporting success. Reconcile the journal in that case.
		if interrupted {
			return errors.Join(cause, h.teardownNetwork(ctx, r))
		}
		// Never remove an interface or table merely because its name matches.
		// Keep the marker on cleanup errors so a later owner stop can retry.
		if created {
			if _, err := h.run(ctx, nil, "ip", "netns", "delete", ns); err != nil {
				return errors.Join(cause, err)
			}
		}
		if hostRules {
			if _, err := h.run(ctx, nil, "nft", "delete", "table", "inet", hostTable); err != nil {
				return errors.Join(cause, err)
			}
		}
		return errors.Join(cause, os.Remove(marker))
	}
	for i, c := range commands {
		if i == 2 {
			// Record intent before installing the guard and bringing up the
			// veth. A preexisting table is never ours to tear down.
			exists, err := h.tableExists(ctx, "inet", hostTable)
			if err != nil || exists {
				return rollback(errors.Join(err, errors.New("host firewall table unavailable")))
			}
			if err := writeStage("pending-inet"); err != nil {
				return rollback(err)
			}
			if _, err := h.run(ctx, []byte(rootRules(ns, iface, peer, policy)), "nft", "-f", "-"); err != nil {
				return rollback(err)
			}
			hostRules = true
		}
		if _, err := h.run(ctx, nil, c[0], c[1:]...); err != nil {
			return rollback(err)
		}
		if i == 0 {
			created = true
		}
	}
	if _, err := h.run(ctx, []byte(namespaceRules(policy)), "ip", "netns", "exec", ns, "nft", "-f", "-"); err != nil {
		return rollback(err)
	}
	if routed {
		if _, err := h.run(ctx, nil, "ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", host, "dev", "uplink"); err != nil {
			return rollback(err)
		}
	}
	if err := writeStage("inet-v2"); err != nil {
		return rollback(err)
	}
	return nil
}

func (h *Helper) prepareDisks(ctx context.Context, r fcRecord) error {
	root := h.root(r)
	if info, e := os.Lstat(root); e == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("unsafe jail root")
	}
	for _, name := range []string{"rootfs.ext4", "vmlinux", "workspace.ext4"} {
		if info, e := os.Lstat(filepath.Join(root, name)); e == nil && !info.Mode().IsRegular() {
			return errors.New("unsafe jail resource")
		}
	}
	if e := os.MkdirAll(root, 0700); e != nil {
		return e
	}
	if e := os.Chown(root, h.Config.UID, h.Config.GID); e != nil {
		return e
	}
	if r.Sandbox.Toolchains {
		manifest := filepath.Join(h.Config.ImageDir, "toolchains.json")
		if err := SecurePath(manifest); err != nil {
			return err
		}
		sha, err := onboarding.HostToolchains(ctx, h.Config.StateDir, manifest, r.Sandbox.Environment, h.limits().MinFreeDiskGiB)
		if err != nil {
			return err
		}
		if err = linkToolchains(h.Config.StateDir, root, sha); err != nil {
			return err
		}
	}
	rootfs := filepath.Join(root, "rootfs.ext4")
	if r.overlay() {
		if err := h.prepareOverlay(ctx, r); err != nil {
			return err
		}
	} else if _, e := os.Stat(rootfs); errors.Is(e, os.ErrNotExist) {
		finalRootfs := rootfs
		rootfs = filepath.Join(h.dir(r.Sandbox.ID), "prepared-rootfs.partial")
		_ = os.Remove(rootfs)
		defer os.Remove(rootfs)
		image, err := os.Stat(r.Sandbox.Environment.Image)
		if err != nil {
			return err
		}
		if err := h.checkDiskSpace(rootfs, image.Size()); err != nil {
			return err
		}
		if e = runtimeutil.CopyFile(r.Sandbox.Environment.Image, rootfs); e != nil {
			return e
		}
		files := map[string]string{filepath.Join(h.dir(r.Sandbox.ID), "host_key"): "/etc/ssh/ssh_host_ed25519_key", filepath.Join(h.dir(r.Sandbox.ID), "host_key.pub"): "/etc/ssh/ssh_host_ed25519_key.pub", filepath.Join(h.dir(r.Sandbox.ID), "user_key.pub"): "/home/sbx/.ssh/authorized_keys"}
		if r.Sandbox.VolumeID != "" {
			src, err := h.workspaceTable(ctx, r, rootfs)
			if err != nil {
				return err
			}
			files[src] = "/etc/fstab"
		}
		for src, dst := range files {
			if _, e = h.run(ctx, nil, "debugfs", "-w", "-R", "rm "+dst, rootfs); e != nil {
				return e
			}
			if _, e = h.run(ctx, nil, "debugfs", "-w", "-R", "write "+src+" "+dst, rootfs); e != nil {
				return e
			}
			want, e := os.ReadFile(src)
			if e != nil {
				return e
			}
			got, e := h.run(ctx, nil, "debugfs", "-R", "cat "+dst, rootfs)
			if e != nil || !bytes.Equal(got, want) {
				return errors.New("rootfs file injection verification failed")
			}
		}
		for dst, mode := range map[string]string{"/etc/ssh/ssh_host_ed25519_key": "0100600", "/home/sbx/.ssh/authorized_keys": "0100600"} {
			if _, e = h.run(ctx, nil, "debugfs", "-w", "-R", "set_inode_field "+dst+" mode "+mode, rootfs); e != nil {
				return e
			}
		}
		for _, field := range []string{"uid", "gid"} {
			if _, e = h.run(ctx, nil, "debugfs", "-w", "-R", "set_inode_field /home/sbx/.ssh/authorized_keys "+field+" 1000", rootfs); e != nil {
				return e
			}
		}
		idfile := filepath.Join(h.dir(r.Sandbox.ID), "sandbox-id")
		if e = runtimeutil.AtomicWrite(idfile, []byte(r.Sandbox.ID+"\n"), 0644); e != nil {
			return e
		}
		if _, e = h.run(ctx, nil, "debugfs", "-w", "-R", "write "+idfile+" /etc/hybridbox/sandbox-id", rootfs); e != nil {
			return e
		}
		got, e := h.run(ctx, nil, "debugfs", "-R", "cat /etc/hybridbox/sandbox-id", rootfs)
		if e != nil || strings.TrimSpace(string(got)) != r.Sandbox.ID {
			return errors.New("rootfs identity injection verification failed")
		}
		if err := h.capsuleFiles(ctx, r, rootfs, true); err != nil {
			return err
		}
		if e = h.reserveRootFS(rootfs); e != nil {
			return e
		}
		if e = os.Rename(rootfs, finalRootfs); e != nil {
			return e
		}
		rootfs = finalRootfs
	} else if e != nil {
		return e
	} else if err := h.capsuleFiles(ctx, r, rootfs, false); err != nil {
		return err
	} else if e = h.reserveRootFS(rootfs); e != nil {
		return e
	}
	kernel := filepath.Join(root, "vmlinux")
	if _, e := os.Stat(kernel); errors.Is(e, os.ErrNotExist) {
		partial := filepath.Join(h.dir(r.Sandbox.ID), "prepared-kernel.partial")
		_ = os.Remove(partial)
		defer os.Remove(partial)
		if e = runtimeutil.CopyFile(r.Sandbox.Environment.Kernel, partial); e != nil {
			return e
		}
		if e = runtimeutil.VerifyFile(partial, r.Sandbox.Environment.KernelSHA256); e != nil {
			return e
		}
		if e = os.Rename(partial, kernel); e != nil {
			return e
		}
	}
	if r.Sandbox.VolumeID != "" {
		// Never boot a pre-migration image that could still auto-mount vdc.
		table, err := h.run(ctx, nil, "debugfs", "-R", "cat /etc/fstab", rootfs)
		if err != nil {
			return err
		}
		expected, err := workspaceFstab(table)
		if err != nil || !bytes.Equal(expected, table) {
			return errors.New("unsafe managed workspace mount table")
		}
		return errors.Join(os.Chown(rootfs, h.Config.UID, h.Config.GID), os.Chown(kernel, h.Config.UID, h.Config.GID))
	}
	work := filepath.Join(h.Config.StateDir, "workdisks", r.Sandbox.WorkDiskID+".ext4")
	if e := os.MkdirAll(filepath.Dir(work), 0700); e != nil {
		return e
	}
	if err := h.prepareWork(ctx, r, work, int64(r.Sandbox.Resources.DiskGiB)<<30); err != nil {
		return err
	}
	link := filepath.Join(root, "workspace.ext4")
	if _, e := os.Lstat(link); errors.Is(e, os.ErrNotExist) {
		if e = os.Link(work, link); e != nil {
			return e
		}
	}
	diskInfo, diskErr := os.Lstat(work)
	linkInfo, linkErr := os.Lstat(link)
	if diskErr != nil || linkErr != nil || !diskInfo.Mode().IsRegular() || !os.SameFile(diskInfo, linkInfo) {
		return errors.New("jail workspace does not reference the assigned disk")
	}
	paths := []string{kernel, work}
	if !r.overlay() {
		paths = append(paths, rootfs)
	}
	for _, p := range paths {
		if e := os.Chown(p, h.Config.UID, h.Config.GID); e != nil {
			return e
		}
	}
	return nil
}
func (h *Helper) start(ctx context.Context, r fcRecord, reservation *launchReservation) (state protocol.RuntimeState, err error) {
	ctx, cancel := h.watchPanic(ctx, r.Sandbox.ID)
	defer cancel()
	if r.Deleted {
		return protocol.RuntimeState{}, errors.New("compute deleted")
	}
	// Check the seed image's bundled helper in the first pinned SSH probe.
	// A different digest still needs the node's normal install and recheck.
	bootstrap := r
	if !r.overlay() {
		bootstrap.HelperSHA256 = ""
	}
	// Once an existing VMM is being validated or a new launch is being
	// prepared, every failed return must contain it before releasing the sandbox lock.
	state, e := h.vmmState(ctx, bootstrap)
	cleanup := e == nil && (state.State == "running" || state.State == "notstarted")
	defer func() {
		if err == nil || !cleanup {
			return
		}
		_, stopErr := h.panicStop(context.Background(), r, false)
		state = protocol.RuntimeState{ID: r.Sandbox.ID, State: "stopped", Unclean: true}
		if stopErr != nil {
			state.State = "unknown"
			err = errors.Join(err, fmt.Errorf("failed launch cleanup: %w", stopErr))
		}
	}()
	if e == nil && state.State == "running" {
		if err := h.verifyCgroup(r); err != nil {
			return state, err
		}
		if err := h.verifySeccomp(r); err != nil {
			return state, err
		}
		return h.inspect(ctx, bootstrap)
	}
	if _, pe := h.process(r); pe == nil {
		if e != nil || state.State != "notstarted" {
			return state, errors.New("owned VMM is alive with uncertain state; refusing disk or network changes")
		}
	} else if !errors.Is(pe, os.ErrNotExist) {
		return state, pe
	}
	if e = h.validateNetwork(r.Sandbox.NetworkPolicy); e != nil {
		return state, e
	}
	if reservation.dir == nil {
		if e = h.reserveLaunch(r, reservation); e != nil {
			return state, e
		}
	}
	if e = h.ensureKeys(ctx, r); e != nil {
		return state, e
	}
	if r.overlay() && !h.verifiedBase {
		// An image may have been replaced between installation and restart.
		if e = h.approvedImage(r.Sandbox.Environment.Image, r.Sandbox.Environment.ImageSHA256); e != nil {
			return state, e
		}
	}
	if r.overlay() && r.Origin == "" {
		data, err := seedImage(h.dir(r.Sandbox.ID), r.seedID())
		if err != nil {
			return state, err
		}
		r.SeedSHA = ImageDigest(data)
		if err = h.save(r); err != nil {
			return state, err
		}
	}
	if e = h.allocateDisks(ctx, r); e != nil {
		return state, e
	}
	if _, enabled, e := h.drivePolicy(r); enabled {
		if e != nil {
			return state, e
		}
		if e = h.waitDrive(ctx, r, false); e != nil {
			return state, e
		}
	}
	if e = h.setupNetwork(ctx, r); e != nil {
		return state, e
	}
	cleanup = true
	socket := filepath.Join(h.root(r), "api.sock")
	var current struct {
		State string `json:"state"`
	}
	apiExists := API(ctx, socket, "GET", "/", nil, &current) == nil
	if apiExists {
		if _, e = h.process(r); e != nil {
			return state, fmt.Errorf("API peer ownership not verified: %w", e)
		}
		if normalizeVMMState(current.State) != "notstarted" {
			return state, errors.New("unexpected live VMM state; explicit stop required")
		}
	} else {
		if _, e = h.process(r); e == nil {
			return state, errors.New("VMM is alive but API unavailable; refusing duplicate launch")
		}
		if e = h.resetJailArtifacts(r); e != nil {
			return state, e
		}
		if e = h.configureVsock(ctx, r); e != nil {
			return state, e
		}
		if e = h.prepareCgroup(r); e != nil {
			return state, e
		}
		if e = h.installFilter(r); e != nil {
			return state, e
		}
		if e = h.checkLocalStop(r.Sandbox.ID, true); e != nil {
			return state, e
		}
		_, e = h.run(ctx, nil, h.Config.Jailer, h.jailerArgs(r)...)
		if e != nil {
			return state, e
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			e = API(ctx, socket, "GET", "/", nil, nil)
			if e == nil {
				break
			}
			if time.Now().After(deadline) {
				return state, fmt.Errorf("VMM API failed to become available: %w", e)
			}
			select {
			case <-ctx.Done():
				return state, ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if e = h.verifyCgroup(r); e != nil {
		return state, e
	}
	// From this point capacity can verify the live VMM in its cgroup.
	reservation.release()
	for _, c := range h.bootCalls(r) {
		if c.path == dataDrivePath {
			if e = h.startDrive(ctx, r); e != nil {
				return state, e
			}
			continue
		}
		if e = API(ctx, socket, "PUT", c.path, c.body, nil); e != nil {
			return state, e
		}
	}
	if r.Sandbox.VolumeID == "" {
		if e = h.startDrive(ctx, r); e != nil {
			return state, e
		}
	}
	if vsock := vsockPayload(r.Sandbox.NetworkPolicy); vsock != nil {
		if e = API(ctx, socket, "PUT", "/vsock", vsock, nil); e != nil {
			return state, e
		}
	}
	if e = h.checkLocalStop(r.Sandbox.ID, true); e != nil {
		return state, e
	}
	if e = API(ctx, socket, "PUT", "/actions", map[string]any{"action_type": "InstanceStart"}, nil); e != nil {
		return state, e
	}
	if e = h.verifySeccomp(r); e != nil {
		return state, e
	}
	deadline := time.Now().Add(90 * time.Second)
	if r.Sandbox.VolumeID != "" {
		boot, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		if err = h.mountWorkspace(boot, r); err != nil {
			return state, err
		}
	}
	for {
		if err := h.checkLocalStop(r.Sandbox.ID, false); err != nil {
			return state, err
		}
		state, e = h.inspect(ctx, bootstrap)
		if state.Reason == driveUnavailable {
			return state, errors.New(driveUnavailable)
		}
		if e == nil && (state.Ready || state.BootID != "" && state.Reason == helperMismatch) {
			r.Unclean = false
			return state, h.save(r)
		}
		if time.Now().After(deadline) {
			return state, errors.New("guest SSH/workspace readiness timeout")
		}
		select {
		case <-ctx.Done():
			return state, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// Jailer uses exclusive creation for PID files and device nodes. Reset only
// its fixed runtime artifacts after proving the previous process has exited;
// the writable root disk, kernel and workspace are kept across normal boots.
func (h *Helper) resetJailArtifacts(r fcRecord) error {
	if _, e := h.process(r); e == nil {
		return errors.New("cannot reset a live jail")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	for _, name := range []string{"api.sock", "vsock.sock", "seccomp.bpf", filepath.Base(h.Config.Firecracker), filepath.Base(h.Config.Firecracker) + ".pid", "dev", "proc", "sys"} {
		if e := os.RemoveAll(filepath.Join(h.root(r), name)); e != nil {
			return e
		}
	}
	return nil
}
func (h *Helper) ssh(ctx context.Context, r fcRecord, cmd string) ([]byte, error) {
	host, port, e := net.SplitHostPort(r.Endpoint.Address)
	if e != nil {
		return nil, e
	}
	return h.run(ctx, nil, "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+r.Endpoint.KnownHostsPath, "-i", r.Endpoint.PrivateKeyPath, "-p", port, "sbx@"+host, cmd)
}

// Read VMM state without asking a guest for readiness. A reentry must
// validate host limits before an untrusted guest can stall an SSH probe.
func (h *Helper) vmmState(ctx context.Context, r fcRecord) (protocol.RuntimeState, error) {
	s := protocol.RuntimeState{ID: r.Sandbox.ID, Unclean: r.Unclean}
	if r.Deleted {
		s.State = "deleted"
		return s, nil
	}
	var info struct {
		State string `json:"state"`
	}
	if e := API(ctx, filepath.Join(h.root(r), "api.sock"), "GET", "/", nil, &info); e != nil {
		if _, pe := h.process(r); pe == nil || !errors.Is(pe, os.ErrNotExist) {
			s.State = "unknown"
			return s, e
		}
		s.State = "stopped"
		return s, nil
	}
	if _, e := h.process(r); e != nil {
		s.State = "unknown"
		return s, fmt.Errorf("VMM API process ownership not verified: %w", e)
	}
	s.State = normalizeVMMState(info.State)
	return s, nil
}

const helperMismatch = "guest helper upgrade is not verified"

func (h *Helper) inspect(ctx context.Context, r fcRecord) (protocol.RuntimeState, error) {
	s, err := h.vmmState(ctx, r)
	if err != nil || s.State != "running" {
		return s, err
	}
	if err = h.driveReady(ctx, r); err != nil {
		s.Reason = driveUnavailable
		return s, nil
	}
	command := "set -e; cat /etc/hybridbox/sandbox-id /proc/sys/kernel/random/boot_id; mountpoint -q /workspace; test -x /usr/local/bin/sbx-guest-helper"
	if r.Sandbox.Toolchains {
		command += runtimeutil.ToolchainHealth
	}
	if r.Sandbox.VolumeID != "" {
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
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, e := h.ssh(probe, r, command)
	if e != nil {
		s.Reason = "guest identity/workspace/helper not ready"
		return s, nil
	}
	parts := strings.Fields(string(b))
	wantFields := 2
	if r.HelperSHA256 != "" {
		wantFields = 4
	}
	if len(parts) != wantFields || parts[0] != expected {
		s.Reason = "guest identity mismatch"
		return s, nil
	}
	// A cold disk fault can outlive the SSH probe. Recheck the worker
	// before returning any boot evidence, including the helper upgrade path.
	if err = h.driveReady(ctx, r); err != nil {
		s.Reason = driveUnavailable
		return s, nil
	}
	s.BootID = parts[1]
	if r.HelperSHA256 != "" && runtimeutil.ValidSHA(parts[2]) {
		s.ExpectedHelperSHA256, s.MeasuredHelperSHA256 = r.HelperSHA256, parts[2]
	}
	if r.HelperSHA256 != "" && runtimeutil.CheckHelperDigest([]byte(strings.Join(parts[2:], " ")), r.HelperSHA256) != nil {
		s.Reason = helperMismatch
		return s, nil
	}
	s.Ready = true
	return s, nil
}
func normalizeVMMState(s string) string {
	switch s {
	case "Not started":
		return "notstarted"
	case "Running":
		return "running"
	case "Paused":
		return "paused"
	default:
		return "unknown"
	}
}
func (h *Helper) process(r fcRecord) (int, error) {
	pid, proc, err := h.ownedProcess(r)
	if err != nil {
		return 0, err
	}
	proc.Close()
	return pid, nil
}

var errForeignPID = errors.New("VMM pid does not belong to owned jail")

func (h *Helper) ownedProcess(r fcRecord) (int, *os.File, error) {
	pids, err := h.groupPIDs(r)
	if err != nil {
		return 0, nil, err
	}
	// Prefer a member of the root-managed cgroup. A corrupt jail file
	// cannot hide a live member from admission, inspection or cleanup.
	for _, value := range pids {
		pid, proc, err := h.openVerifiedProcess(r, value)
		if err == nil {
			return pid, proc, nil
		}
	}
	if len(pids) != 0 {
		// A graceful shutdown may have finished between the cgroup
		// snapshot and opening /proc. Fail closed if still populated.
		current, err := h.groupPIDs(r)
		if err != nil {
			return 0, nil, err
		}
		if len(current) != 0 {
			return 0, nil, errors.New("cannot verify populated VMM cgroup")
		}
	}
	value, err := h.pidFile(r)
	if err != nil {
		return 0, nil, err
	}
	pid, proc, err := h.openVerifiedProcess(r, value)
	if errors.Is(err, errForeignPID) {
		// A stopped legacy VM's old number now belongs to someone else.
		return 0, nil, os.ErrNotExist
	}
	return pid, proc, err
}

func (h *Helper) pidPath(r fcRecord) string {
	return filepath.Join(h.root(r), filepath.Base(h.Config.Firecracker)+".pid")
}

func (h *Helper) pidFile(r fcRecord) (string, error) {
	// This file lives under a VMM-writable directory. A symlink, FIFO or
	// unbounded file must never redirect or stall host recovery.
	path := h.pidPath(r)
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 32 {
		return "", errors.New("invalid VMM pid file")
	}
	b, e := io.ReadAll(io.LimitReader(f, 33))
	if e != nil || len(b) > 32 {
		return "", errors.New("cannot read VMM pid")
	}
	return strings.TrimSpace(string(b)), nil
}

func (h *Helper) openVerifiedProcess(r fcRecord, value string) (int, *os.File, error) {
	pid, e := strconv.Atoi(strings.TrimSpace(value))
	if e != nil || pid <= 1 || strconv.Itoa(pid) != value {
		return 0, nil, errors.New("invalid VMM pid")
	}
	root := "/proc"
	if h.kernel.proc != "" {
		root = h.kernel.proc
	}
	proc, e := os.Open(filepath.Join(root, strconv.Itoa(pid)))
	if e != nil {
		return 0, nil, e
	}
	// Resolve root and cmdline through the very same proc directory that
	// force-stop can signal. Reusing the numeric PID cannot replace this handle.
	procPath := h.procPath(proc)
	if e = verifyJailProcess(procPath, h.root(r), r.Name); e != nil {
		if errors.Is(e, os.ErrNotExist) {
			status, statusErr := os.ReadFile(filepath.Join(procPath, "status"))
			if errors.Is(statusErr, os.ErrNotExist) || bytes.Contains(status, []byte("\nState:\tZ ")) ||
				bytes.Contains(status, []byte("\nState:\tX ")) {
				proc.Close()
				return 0, nil, os.ErrNotExist
			}
			e = fmt.Errorf("cannot verify live VMM process identity: %v", e)
		}
		proc.Close()
		return 0, nil, e
	}
	return pid, proc, nil
}

func (h *Helper) procPath(proc *os.File) string {
	if h.kernel.proc != "" {
		return proc.Name()
	}
	return fmt.Sprintf("/proc/self/fd/%d", proc.Fd())
}

func verifyJailProcess(procPath, jailPath, expectedID string) error {
	// Jailer pivots into a private mount namespace. Linux may render its
	// proc root link as "/", even though following it reaches the jail.
	root, e := os.Stat(filepath.Join(procPath, "root"))
	if e != nil {
		return e
	}
	owned, e := os.Lstat(jailPath)
	if e != nil {
		// A live process with an unverifiable jail is not a stopped VM.
		return fmt.Errorf("cannot verify jail identity: %v", e)
	}
	if !owned.IsDir() || !os.SameFile(root, owned) {
		return errForeignPID
	}
	cmd, e := os.ReadFile(filepath.Join(procPath, "cmdline"))
	if e != nil {
		return e
	}
	if !processHasID(cmd, expectedID) {
		return fmt.Errorf("%w: VMM process identity mismatch", errForeignPID)
	}
	return nil
}
func processHasID(cmd []byte, id string) bool {
	args := strings.Split(string(cmd), "\x00")
	for i, arg := range args {
		if arg == "--id="+id || (arg == "--id" && i+1 < len(args) && args[i+1] == id) {
			return true
		}
	}
	return false
}

// x86 Firecracker exits on i8042 reset (reboot=k), not ACPI S5.
// ARM guests use PSCI SYSTEM_OFF. Both paths run the systemd shutdown units.
func shutdownCommand(arch string) string {
	if effectiveArch(arch) == "arm64" {
		return "sync && sudo systemctl poweroff --no-block"
	}
	return "sync && sudo systemctl reboot --no-block"
}

func (h *Helper) stop(ctx context.Context, r fcRecord, force bool) (protocol.RuntimeState, error) {
	if r.Deleted {
		return protocol.RuntimeState{ID: r.Sandbox.ID, State: "deleted"}, nil
	}
	if force {
		return h.forceStop(ctx, r)
	}
	return h.gracefulStop(ctx, r, 45*time.Second)
}

func (h *Helper) forceStop(ctx context.Context, r fcRecord) (protocol.RuntimeState, error) {
	outcome, err := h.panicStop(ctx, r, false)
	if err != nil {
		return protocol.RuntimeState{ID: r.Sandbox.ID, State: "unknown"}, err
	}
	return protocol.RuntimeState{ID: r.Sandbox.ID, State: "stopped", Unclean: r.Unclean || outcome == "isolated"}, nil
}

func (h *Helper) gracefulStop(parent context.Context, r fcRecord, grace time.Duration) (protocol.RuntimeState, error) {
	ctx, cancel := h.watchPanic(parent, r.Sandbox.ID)
	defer cancel()
	state := protocol.RuntimeState{ID: r.Sandbox.ID, State: "unknown", Unclean: r.Unclean}
	_, err := h.process(r)
	if errors.Is(err, os.ErrNotExist) {
		// Never declare a responding API stopped if ownership is uncertain.
		if current, checkErr := h.vmmState(ctx, r); checkErr != nil || current.State != "stopped" {
			return state, errors.Join(errors.New("cannot confirm stopped VMM"), checkErr)
		}
	} else if err != nil {
		return state, err
	} else {
		if err = h.checkLocalStop(r.Sandbox.ID, false); err != nil {
			return state, err
		}
		deadline, done := context.WithTimeout(ctx, grace)
		defer done()
		// SSH may close while systemd stops sshd. Only process exit confirms
		// shutdown. A wedged guest cannot extend the grace window via SSH.
		_, sshErr := h.ssh(deadline, r, shutdownCommand(r.Sandbox.Environment.Arch))
		for {
			if err = ctx.Err(); err != nil {
				return state, err
			}
			if err = h.checkLocalStop(r.Sandbox.ID, false); err != nil {
				return state, err
			}
			_, err = h.process(r)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				return state, err
			}
			if deadline.Err() != nil {
				forced, forceErr := h.forceStop(ctx, r)
				if forceErr != nil {
					return forced, errors.Join(errors.New("graceful shutdown timed out"), sshErr, forceErr)
				}
				return forced, nil
			}
			select {
			case <-deadline.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
		r.Unclean = false
		state.Unclean = false
	}
	state.State = "stopped"
	cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), localStopBudget)
	defer finish()
	return state, errors.Join(h.teardownNetwork(cleanup, r), h.removeVsock(r), h.retireGroup(cleanup, r), h.waitDrive(cleanup, r, false), h.save(r))
}

func (h *Helper) delete(ctx context.Context, r fcRecord) error {
	if r.Deleted {
		return nil
	}
	if _, e := h.process(r); e == nil {
		return errors.New("stop sandbox before deleting compute")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return h.deleteWithDrive(ctx, r, func() error {
		if err := errors.Join(h.teardownNetwork(ctx, r), h.removeVsock(r), h.retireGroup(ctx, r)); err != nil {
			return err
		}
		if e := os.RemoveAll(filepath.Dir(h.root(r))); e != nil {
			return e
		}
		r.Deleted = true
		return h.save(r)
	})
}

// ImageDigest is exported for the reproducible image recipe verifier.
func ImageDigest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
