package firecracker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

var _ protocol.WarmPoolRuntime = (*Adapter)(nil)

func (a *Adapter) WarmPoolStatus(context.Context) protocol.WarmPoolStatus { return a.pool.Status() }
func (a *Adapter) Close() error                                           { return a.pool.Close() }
func (a *Adapter) ClaimWarmVM(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, bool, error) {
	if s.VolumeID != "" || (s.NetworkPolicy != nil && s.NetworkPolicy.Locality != nil) {
		return protocol.RuntimeState{}, false, nil
	}
	return a.pool.Claim(ctx, s)
}
func (a *Adapter) ConfigureWarmPool(ctx context.Context, specs []protocol.WarmPoolBucket, recipes map[string]protocol.Environment) error {
	if len(specs) > 0 {
		if a.mode() == "" {
			if _, err := a.ConfigureCoW(ctx, protocol.CoWModeAuto); err != nil {
				return err
			}
		}
		if a.mode() == protocol.CoWModeCopy {
			return errors.New("warm guests require a seed-enabled image")
		}
	}
	limits := protocol.DefaultNodeLimits()
	if a.cfg.NodeLimits != nil {
		limits = *a.cfg.NodeLimits
	}
	limits.VMLimits = limits.VMLimits.Intersect(a.cfg.VMLimits)
	if len(specs) != 0 {
		r, err := a.call(ctx, a.resourceRequest("capacity"))
		if err != nil {
			return err
		}
		if r.Capability.ResourceLimits != nil {
			limits = *r.Capability.ResourceLimits
		} else if a.cfg.Runner == nil {
			return errors.New("host helper did not report effective resource limits")
		}
	}
	return a.pool.Configure(ctx, specs, recipes, warmpool.Backend{
		Runtime: "linux-firecracker", Limits: limits,
		Capacity: func(ctx context.Context) (protocol.NodeCapacity, error) { return a.capacity(ctx, false) },
		WorkspaceExists: func(ctx context.Context, id string) (bool, error) {
			r, err := a.call(ctx, Request{Action: "workspace-exists", ID: id})
			return r.WorkspaceExists, err
		},
		Recover: func(ctx context.Context) error { _, err := a.call(ctx, Request{Action: "sweep-blanks"}); return err },
		Boot: func(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
			return a.start(ctx, "create", s, true)
		},
		Claim: a.claim, Destroy: func(ctx context.Context, s protocol.Sandbox) error {
			_, err := a.call(ctx, Request{Action: "discard-blank", ID: s.ID})
			return err
		}})
}

func (a *Adapter) foreground(ctx context.Context, action string, s protocol.Sandbox) (protocol.RuntimeState, error) {
	resume, err := a.pool.Yield(ctx, s)
	if err != nil {
		return protocol.RuntimeState{}, err
	}
	defer resume()
	return a.start(ctx, action, s, false)
}
func (a *Adapter) claim(ctx context.Context, vm warmpool.VM, s protocol.Sandbox) (protocol.RuntimeState, error) {
	helper, err := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if err != nil {
		return protocol.RuntimeState{}, err
	}
	q := a.resourceRequest("claim-blank")
	q.ID, q.Sandbox, q.BootID, q.HelperSHA256 = vm.Blank.ID, s, vm.BootID, helper.SHA256
	r, err := a.call(ctx, q)
	if err != nil {
		// A lost helper reply after atomic publication is a completed handoff.
		check, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if state, e := a.Inspect(check, s.ID); e == nil && state.Ready && state.BootID == vm.BootID && state.ID == s.ID {
			return state, nil
		}
	}
	return r.State, err
}

func (r fcRecord) machineID() string {
	if r.Origin != "" {
		return r.Origin
	}
	return r.Sandbox.ID
}

func (h *Helper) workPath(id string) string {
	return filepath.Join(h.Config.StateDir, "workdisks", id+".ext4")
}

func (h *Helper) workspaceExists(ctx context.Context, id string) (bool, error) {
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return false, err
	}
	defer unlock()
	return h.workspaceExistsLocked(ctx, id)
}

func (h *Helper) workspaceExistsLocked(ctx context.Context, id string) (bool, error) {
	for _, path := range []string{h.workPath(id), h.workPath(id) + ".shared"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return err == nil, err
		}
	}
	entries, err := os.ReadDir(filepath.Join(h.Config.StateDir, "instances"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		r, err := h.read(entry.Name())
		if err != nil {
			return false, err
		}
		if r.Sandbox.WorkDiskID == id {
			return true, nil
		}
	}
	return false, nil
}

func (h *Helper) validateBlank(s protocol.Sandbox) error {
	if !protocol.ValidID(s.ID) || !strings.HasPrefix(s.ID, "warm-") || s.WorkDiskID != s.ID || s.Name != s.ID || s.Owner != "" || s.Project != "" || s.NetworkPolicy != nil || s.WorkloadIdentity != nil || s.FromSnapshotID != "" || !warmpool.Eligible(s) || h.mode == protocol.CoWModeCopy {
		return errors.New("invalid blank request")
	}
	for _, path := range []string{h.dir(s.ID), h.workPath(s.ID)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("blank must be newly allocated")
		}
	}
	return nil
}

// Only records minted as unassigned machines can be discarded here.
// Tenant workspace destruction remains restricted to local recovery.
func (h *Helper) discardBlank(ctx context.Context, r fcRecord) error {
	if !r.Blank || r.Origin != "" || r.Sandbox.ID != r.Sandbox.WorkDiskID {
		return errors.New("not an owned blank")
	}
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return err
	}
	err = h.exclusiveBlank(r)
	unlock()
	if err != nil {
		return err
	}
	if _, err := h.panicStop(ctx, r, false); err != nil {
		return err
	}
	if err := h.delete(ctx, r); err != nil {
		return err
	}
	unlock, err = runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return err
	}
	defer unlock()
	if err = h.exclusiveBlank(r); err != nil {
		return err
	}
	work := h.workPath(r.Sandbox.WorkDiskID)
	for _, path := range []string{work, work + ".shared"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.RemoveAll(h.dir(r.Sandbox.ID))
}

func (h *Helper) exclusiveBlank(r fcRecord) error {
	entries, err := os.ReadDir(filepath.Join(h.Config.StateDir, "instances"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == r.Sandbox.ID {
			continue
		}
		other, e := h.read(entry.Name())
		if e != nil || !other.Deleted && (other.Name == r.Name || other.Sandbox.WorkDiskID == r.Sandbox.WorkDiskID) {
			return errors.New("cannot prove exclusive blank ownership")
		}
	}
	return nil
}

// The VMM, cgroup, namespace and jail retain their original machine name.
// Only the binding to the tenant ID and the disk directory entry change.
func (h *Helper) claimBlank(ctx context.Context, r fcRecord, q Request) (protocol.RuntimeState, error) {
	var zero protocol.RuntimeState
	s := q.Sandbox
	if !r.Blank || r.Deleted || !warmpool.Eligible(s) || s.Runtime != r.Sandbox.Runtime || s.Environment != r.Sandbox.Environment || s.Resources != r.Sandbox.Resources || q.HelperSHA256 != r.HelperSHA256 || q.BootID == "" || !h.vmLimits().Allows(s.Resources) {
		return zero, errors.New("invalid blank binding")
	}
	if err := h.checkLocalStop(s.ID, true); err != nil {
		return zero, err
	}
	if err := h.checkLocalStop(q.ID, true); err != nil {
		return zero, err
	}
	if _, err := os.Lstat(h.dir(s.ID)); !errors.Is(err, os.ErrNotExist) {
		return zero, errors.New("target already exists")
	}
	if exists, err := h.workspaceExists(ctx, s.WorkDiskID); err != nil || exists {
		return zero, errors.Join(errors.New("workspace unavailable"), err)
	}
	state, err := h.vmmState(ctx, r)
	if err != nil || state.State != "running" {
		return zero, errors.New("blank no longer ready")
	}
	stage, err := os.MkdirTemp(h.Config.StateDir, ".claim-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(stage)
	run := h.Run
	if run == nil {
		run = runtimeutil.ExecRunner{}
	}
	if err = runtimeutil.RotateWarmKeys(ctx, run, r.Endpoint, stage, s.ID, q.BootID, q.HelperSHA256); err != nil {
		return zero, err
	}
	old := r.Sandbox.ID
	r.Sandbox, r.Origin, r.Blank, r.SeedSHA = s, old, false, ""
	r.Endpoint.PrivateKeyPath = filepath.Join(stage, "user_key")
	r.Endpoint.KnownHostsPath = filepath.Join(stage, "known_hosts")
	state, err = h.vmmState(ctx, r)
	if err != nil || state.State != "running" {
		return zero, errors.New("claimed identity not verified")
	}
	// RotateWarmKeys verified the new pin, identity, boot, workspace and helper.
	state.Ready, state.BootID = true, q.BootID
	for _, path := range []string{r.Endpoint.PrivateKeyPath, r.Endpoint.KnownHostsPath} {
		if err = os.Chown(path, h.Config.AgentUID, -1); err != nil {
			return zero, err
		}
	}
	if err = os.Chmod(stage, 0711); err != nil {
		return zero, err
	}
	r.Endpoint.PrivateKeyPath = filepath.Join(h.dir(s.ID), "user_key")
	r.Endpoint.KnownHostsPath = filepath.Join(h.dir(s.ID), "known_hosts")
	if err = runtimeutil.AtomicJSON(filepath.Join(stage, "record.json"), r); err != nil {
		return zero, err
	}
	marker, err := os.ReadFile(filepath.Join(h.dir(old), "network.ready"))
	if err != nil {
		return zero, err
	}
	if err = runtimeutil.AtomicWrite(filepath.Join(stage, "network.ready"), marker, 0600); err != nil {
		return zero, err
	}
	// Recheck the destination and source under the catalog lock after
	// guest key rotation. Admission can have allocated this workspace.
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return zero, err
	}
	defer unlock()
	if err = h.checkLocalStop(old, true); err != nil {
		return zero, err
	}
	if exists, err := h.workspaceExistsLocked(ctx, s.WorkDiskID); err != nil || exists {
		return zero, errors.Join(errors.New("workspace unavailable"), err)
	}
	if err = h.checkLocalStop(s.ID, true); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	src, dst := h.workPath(old), h.workPath(s.WorkDiskID)
	if err = os.Remove(filepath.Join(h.dir(old), "user_key")); err != nil {
		return zero, err
	}
	if err = os.Remove(filepath.Join(h.dir(old), "host_key")); err != nil {
		return zero, err
	}
	if err = os.Remove(filepath.Join(h.root(r), "seed.img")); err != nil {
		return zero, err
	}
	if err = os.Link(src, dst); err != nil {
		return zero, err
	}
	if r.CoW == protocol.CoWModeReflink {
		if err = os.Link(src+".shared", dst+".shared"); err != nil {
			_ = os.Remove(dst)
			return zero, err
		}
	}
	if err = os.Rename(stage, h.dir(s.ID)); err != nil {
		_ = os.Remove(dst)
		if r.CoW == protocol.CoWModeReflink {
			_ = os.Remove(dst + ".shared")
		}
		return zero, err
	}
	_ = os.Remove(src)
	_ = os.Remove(src + ".shared")

	_ = os.RemoveAll(h.dir(old))
	return state, nil
}

// Never adopt a blank that survived a previous node process. Complete
// interrupted publication cleanup without touching the assigned jail.
func (h *Helper) sweepBlanks(ctx context.Context) error {
	blanks, err := h.blankIDs()
	if err != nil {
		return err
	}
	for _, id := range blanks {
		if err = h.sweepBlank(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (h *Helper) blankIDs() ([]string, error) {
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	entries, err := os.ReadDir(filepath.Join(h.Config.StateDir, "instances"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, entry := range entries {
		r, err := h.read(entry.Name())
		if err != nil {
			return nil, err
		}
		if r.Blank {
			ids = append(ids, entry.Name())
		}
	}
	return ids, nil
}

func (h *Helper) sweepBlank(ctx context.Context, id string) error {
	release, err := h.LockSandbox(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	r, err := h.read(id)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !r.Blank {
		return nil
	}
	published, err := h.cleanupPublishedBlank(r)
	if err != nil || published {
		return err
	}
	return h.discardBlank(ctx, r)
}

func (h *Helper) cleanupPublishedBlank(r fcRecord) (bool, error) {
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return false, err
	}
	defer unlock()
	entries, err := os.ReadDir(filepath.Join(h.Config.StateDir, "instances"))
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		tenant, err := h.read(entry.Name())
		if err != nil {
			return false, err
		}
		if tenant.Blank || tenant.Name != r.Name {
			continue
		}
		if tenant.Origin != r.Sandbox.ID {
			return false, errors.New("ambiguous pool ownership")
		}
		// Publication may have completed before obsolete links were removed.
		for _, suffix := range []string{"", ".shared"} {
			old := h.workPath(r.Sandbox.WorkDiskID) + suffix
			if info, e := os.Lstat(old); e == nil {
				current, e := os.Lstat(h.workPath(tenant.Sandbox.WorkDiskID) + suffix)
				if e != nil || !os.SameFile(info, current) {
					return false, errors.New("unverified obsolete workspace link")
				}
				if e = os.Remove(old); e != nil {
					return false, e
				}
			} else if !errors.Is(e, os.ErrNotExist) {
				return false, e
			}
		}
		return true, os.RemoveAll(h.dir(r.Sandbox.ID))
	}
	return false, nil
}

func (a *Adapter) PauseWarmPool() (func() bool, func()) { return a.pool.PauseAndDrain() }
