package macvz

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type driveSession interface {
	ListenNBD(context.Context) (*bds.Listener, error)
	Size() uint64
	CanInitialize() bool
	Close() error
}

type RemoteSession interface {
	driveSession
	Hibernate(context.Context) error
}
type volumeKey struct{}
type volumeSource struct {
	lifetime context.Context
	sandbox  protocol.Sandbox
	open     func() (RemoteSession, error)
}

// WithVolume authorizes a single launch. Its execution lease outlives the RPC.
func WithVolume(ctx, lifetime context.Context, s protocol.Sandbox, open func() (RemoteSession, error)) context.Context {
	return context.WithValue(ctx, volumeKey{}, volumeSource{lifetime, s, open})
}

type managedDrive struct {
	session  driveSession
	local    *diskOwner
	listener *bds.Listener
	epoch    uint64
}

func (a *Adapter) supportsBDS(ctx context.Context) bool {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return false
	}
	if a.cfg.LimaVZNBD != a.cfg.LimaBinary {
		raw, err := a.run.Run(ctx, a.env(), nil, a.cfg.LimaVZNBD, "--tty=false", "--version")
		if err != nil || strings.TrimSpace(string(raw)) != "limactl version 2.2.1" {
			return false
		}
	}
	raw, err := a.run.Run(ctx, a.env(), nil, a.cfg.LimaVZNBD, "--hbx-vz-nbd")
	if err != nil || strings.TrimSpace(string(raw)) != "hbx-vz-nbd-v1" {
		return false
	}
	raw, err = a.run.Run(ctx, nil, nil, "/usr/bin/sw_vers", "-productVersion")
	major, _, _ := strings.Cut(strings.TrimSpace(string(raw)), ".")
	n, e := strconv.Atoi(major)
	return err == nil && e == nil && n >= 14
}

// Seatbelt's address grammar accepts localhost for loopback. Restrict the
// additional exception to IPv4 and the exact port of this ephemeral export.
func drivePolicy(ssh, nbd int) string {
	return SeatbeltPolicy(ssh) + fmt.Sprintf("(allow network-outbound (remote tcp4 \"localhost:%d\"))\n", nbd)
}

func (r record) usesBDS() bool { return r.EphemeralWorkDisk || r.Sandbox.VolumeID != "" }

func (a *Adapter) liveDrive(r record) bool {
	if !r.usesBDS() {
		return true
	}
	v, ok := a.drives.Load(r.Sandbox.ID)
	if !ok || !r.VolumePending {
		return false
	}
	d := v.(*managedDrive)
	select {
	case <-d.listener.Done():
		return false
	default:
		if r.EphemeralWorkDisk {
			return d.local != nil && *d.local == r.owner()
		}
		return d.local == nil && d.epoch == r.Sandbox.VolumeWriterEpoch
	}
}

func (a *Adapter) attach(ctx context.Context, r *record) (*managedDrive, error) {
	if r.EphemeralWorkDisk {
		return a.attachEphemeral(ctx, r)
	}
	source, ok := ctx.Value(volumeKey{}).(volumeSource)
	b := r.Sandbox
	if !ok || source.open == nil || source.lifetime == nil || source.lifetime.Err() != nil || source.sandbox.ID != b.ID ||
		source.sandbox.NodeID != b.NodeID || source.sandbox.Project != b.Project || source.sandbox.VolumeID != b.VolumeID || source.sandbox.VolumeDurability.Normalized() != b.VolumeDurability.Normalized() ||
		(source.sandbox.HasLocality() || b.HasLocality()) &&
			(!reflect.DeepEqual(source.sandbox.Capsule, b.Capsule) || !reflect.DeepEqual(source.sandbox.NetworkPolicy, b.NetworkPolicy)) ||
		source.sandbox.VolumeWriterEpoch != b.VolumeWriterEpoch || b.VolumeWriterEpoch == 0 || r.VolumePending {
		return nil, bds.ErrFenced
	}
	if _, exists := a.drives.Load(b.ID); exists {
		return nil, bds.ErrFenced
	}
	session, err := source.open()
	if err != nil {
		return nil, err
	}
	// The record must be durable before exposing any block I/O to a VMM.
	r.VolumePending = true
	if err := a.write(*r); err != nil {
		session.Close()
		return nil, err
	}
	listener, err := session.ListenNBD(source.lifetime)
	if err != nil {
		session.Close()
		return nil, err
	}
	d := &managedDrive{session: session, listener: listener, epoch: b.VolumeWriterEpoch}
	a.drives.Store(b.ID, d)
	go func() {
		<-listener.Done()
		// Lease loss is abandonment, never permission to publish or erase a WAL.
		if a.drives.CompareAndDelete(b.ID, d) {
			_ = session.Close()
		}
	}()
	return d, nil
}

func (a *Adapter) waitStopped(ctx context.Context, r record) (protocol.RuntimeState, error) {
	for {
		state, err := a.limaState(ctx, r)
		if err != nil {
			return state, err
		}
		if state.State == "stopped" || state.State == "absent" {
			live, err := a.hostAgentLive(ctx, r)
			if err != nil {
				return state, err
			}
			_, pidErr := os.Lstat(filepath.Join(a.home(), r.Name, "ha.pid"))
			if !live && errors.Is(pidErr, os.ErrNotExist) {
				return state, nil
			}
		}
		select {
		case <-ctx.Done():
			return state, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// The runtime lock protects the stop/delete transition. A missing live writer
// cannot prove clean publication, but must not strand a compute tombstone.
func (a *Adapter) finishDrive(ctx context.Context, r *record, deleting bool) error {
	if r.EphemeralWorkDisk {
		return bds.ErrFenced
	}
	if !r.VolumePending {
		return nil
	}
	v, ok := a.drives.LoadAndDelete(r.Sandbox.ID)
	if !ok {
		if deleting {
			return nil
		}
		return bds.ErrFenced
	}
	d := v.(*managedDrive)
	defer d.session.Close()
	select {
	case <-d.listener.Done():
		// The lease watcher may still be waiting to remove this entry.
		// A retired writer cannot publish, even if we won LoadAndDelete.
		if deleting {
			return nil
		}
		return bds.ErrFenced
	default:
	}
	d.listener.Close()
	if d.epoch != r.Sandbox.VolumeWriterEpoch {
		return bds.ErrFenced
	}
	seal, cancel := context.WithTimeout(context.WithoutCancel(ctx), 55*time.Second)
	defer cancel()
	remote, ok := d.session.(RemoteSession)
	if !ok {
		return bds.ErrFenced
	}
	if err := remote.Hibernate(seal); err != nil {
		return err
	}
	r.VolumePending = false
	return a.write(*r)
}

func (a *Adapter) stopManaged(ctx context.Context, r record, force bool) (protocol.RuntimeState, error) {
	local, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	state, err := a.limaState(local, r)
	if err != nil {
		return state, err
	}
	if state.State != "stopped" && state.State != "absent" {
		args := []string{"stop"}
		if force {
			args = append(args, "--force")
		}
		if _, err = a.lima(local, append(args, r.Name)...); err != nil {
			return state, err
		}
	}
	state, err = a.waitStopped(local, r)
	if err != nil {
		return state, err
	}
	if r.VolumePending && !a.liveDrive(r) {
		// A crashed agent cannot prove publication. Record containment
		// separately so deletion can be retried without a live writer.
		r.Unclean, r.Allocation = true, nil
		state.Unclean, state.Reason = true, "managed writer unavailable"
		return state, errors.Join(bds.ErrFenced, a.write(r))
	}
	r.Unclean = force
	if err = a.finishDrive(ctx, &r, false); err != nil {
		return state, err
	}
	r.Allocation = nil
	state.Unclean = force
	state.Reason = ""
	return state, a.write(r)
}

func (a *Adapter) mountDrive(ctx context.Context, r record, d *managedDrive) error {
	if !a.liveDrive(r) {
		return bds.ErrFenced
	}
	_, err := a.ssh(ctx, r, nil, runtimeutil.WorkspaceCommand(d.session.Size(), d.epoch == 1 && d.session.CanInitialize()))
	return err
}
