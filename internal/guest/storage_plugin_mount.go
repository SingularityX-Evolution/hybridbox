package guest

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func typedUnit(dir string) string { return "sbx-fuse-" + filepath.Base(dir) }

// A forking service finishes activation when the adapter launcher exits. The
// daemon keeps the unit's private hosts file, independently of SSH and HOME.
func scopedAdapter(dir string) func(context.Context, string, string, []string) *exec.Cmd {
	return func(ctx context.Context, home, binary string, argv []string) *exec.Cmd {
		args := []string{"--quiet", "--collect", "--expand-environment=no", "--unit=" + typedUnit(dir),
			"--property=Type=forking", "--property=TimeoutStartSec=45s", "--property=TimeoutStopSec=5s",
			"--property=StandardInput=null", "--property=StandardOutput=null", "--property=StandardError=null",
			"--property=BindReadOnlyPaths=" + filepath.Join(dir, "hosts") + ":/etc/hosts",
			"--setenv=HOME=" + home, "--", binary}
		return exec.CommandContext(ctx, "/usr/bin/systemd-run", append(args, argv...)...)
	}
}

func typedRecord(dir string, r MountRequest) (MountRequest, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, "mount.json"))
	var record MountRequest
	if err != nil || json.Unmarshal(raw, &record) != nil || record.Profile == nil || record.ID != r.ID || record.Target != r.Target ||
		record.Profile.ID != r.ID || !ValidStoragePluginDriver(record.Profile.Driver) || len(record.PluginSecrets) != 0 || len(record.Secrets) != 0 {
		return MountRequest{}, false
	}
	if r.Profile != nil && (record.Profile.Driver != r.Profile.Driver || record.ReadOnly != r.ReadOnly) {
		return MountRequest{}, false
	}
	return record, true
}

func recordTypedMount(dir string, r MountRequest) error {
	// Persist only the ownership and approved routing data needed for recovery.
	record := MountRequest{ID: r.ID, Target: r.Target, ReadOnly: r.ReadOnly, Network: r.Network,
		Profile: &protocol.StorageProfile{ID: r.ID, Driver: r.Profile.Driver}}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".record-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errors.New("cannot write ownership record")
	}
	return os.Rename(f.Name(), filepath.Join(dir, "mount.json"))
}

type typedMountOps struct {
	dir     string
	engine  *fuseplugin.Driver
	status  func(string) (bool, bool, error)
	network func(context.Context, string, []EndpointMapping) error
	publish func(context.Context, string, string, bool) (bool, error)
	stop    func(context.Context, string) error
	probe   func(context.Context, string, bool) error
}

// Check visibility under the workload identity. Mountinfo independently
// enforces the kernel read-only flag, even when the daemon runs as root.
func workloadMountProbe(ctx context.Context, target string, readOnly bool) error {
	if err := quietCommand(ctx, "/usr/bin/stat", "-f", "--", target); err != nil {
		return err
	}
	return workloadAccess(ctx, target, readOnly, quietCommand)
}

func workloadAccess(ctx context.Context, target string, readOnly bool, run func(context.Context, string, ...string) error) error {
	for _, flag := range []string{"-r", "-x", "-w"} {
		args := []string{"-u", "sbx", "--", "/usr/bin/test"}
		if flag == "-w" && readOnly {
			args = append(args, "!")
		}
		if err := run(ctx, "/usr/sbin/runuser", append(args, flag, target)...); err != nil {
			return err
		}
	}
	return nil
}

func handleTypedPluginMount(ctx context.Context, action string, r MountRequest) Reply {
	dir := mountDir(r)
	d := &fuseplugin.Driver{Name: r.Profile.Driver, Binary: StoragePluginPath(r.Profile.Driver), RuntimeDir: dir, MountRoot: "/data", FuseDevice: "/dev/fuse"}
	if len(r.Network) > 0 {
		d.Command = scopedAdapter(dir)
	}
	ops := typedMountOps{dir: dir, engine: d, status: func(target string) (bool, bool, error) { return storageMountStatus(target, true) },
		network: prepareStorageNetwork, publish: publishNamespacedMount, stop: stopOwnedUnit, probe: workloadMountProbe}
	return ops.handle(ctx, action, r)
}

func (o typedMountOps) handle(ctx context.Context, action string, r MountRequest) (reply Reply) {
	for _, document := range r.PluginSecrets {
		defer clear(document)
	}
	code := protocol.StorageMountFailed
	if action == "mount-health" {
		code = protocol.StorageMountUnavailable
	}
	if action == "unmount" {
		code = protocol.StorageUnmountFailed
	}
	defer func() {
		if reply.Error != "" && reply.ErrorCode == "" {
			reply.ErrorCode = code
		}
	}()
	record, owned := typedRecord(o.dir, r)
	if action == "unmount" && owned {
		if err := o.cleanup(ctx, record); err != nil {
			return Reply{Error: err.Error()}
		}
		return Reply{}
	}
	mounted, ro, err := o.status(r.Target)
	if err != nil {
		return Reply{Error: "cannot inspect mount table"}
	}
	if action == "unmount" {
		if _, err := os.Lstat(o.dir); !mounted && os.IsNotExist(err) {
			return Reply{}
		}
		return Reply{Error: "refusing to stop an unowned dataset"}
	}
	if mounted || action == "mount-health" {
		if !mounted || !owned || ro != r.ReadOnly {
			return Reply{Error: "mount ownership or mode does not match recorded dataset"}
		}
		if !sameStorageEndpoints(record.Network, r.Network) {
			return Reply{ErrorCode: protocol.StorageNetworkUnapproved, Error: "changing storage endpoints requires unmount"}
		}
		if len(r.Network) > 0 {
			if err := o.network(ctx, o.dir, r.Network); err != nil {
				return networkFailure()
			}
		}
		if err := o.probe(ctx, r.Target, ro); err != nil {
			return Reply{Error: "dataset unavailable to workload"}
		}
		return Reply{Mounted: true, ReadOnly: ro}
	}
	if owned {
		if err := o.cleanup(ctx, record); err != nil {
			return Reply{Error: err.Error()}
		}
	} else if _, err := os.Lstat(filepath.Join(o.dir, "mount.json")); !os.IsNotExist(err) {
		return Reply{Error: "conflicting dataset ownership record"}
	}
	if err := safeMkdir(o.dir, 0700); err != nil {
		return Reply{Error: "storage runtime directory unavailable"}
	}
	if err := recordTypedMount(o.dir, r); err != nil {
		return Reply{Error: "cannot record dataset ownership"}
	}
	credentialCleanupFailed := false
	defer func() {
		if reply.Error == "" {
			return
		}
		if !credentialCleanupFailed {
			reply.Error += "; no temporary credentials retained"
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := o.cleanup(cleanupCtx, r); err != nil {
			reply.Error += "; " + err.Error()
		} else {
			reply.Error += "; owned mount cleanup complete"
		}
	}()
	if len(r.Network) > 0 {
		if err := o.network(ctx, o.dir, r.Network); err != nil {
			return networkFailure()
		}
	}
	if err := o.engine.Mount(ctx, *r.Profile, r.toMount(), r.PluginSecrets); err != nil {
		credentialCleanupFailed = errors.Is(err, fuseplugin.ErrCredentialCleanup)
		return Reply{ErrorCode: protocol.StorageErrorCode(err, code), Error: err.Error()}
	}
	if len(r.Network) > 0 {
		if ok, err := o.publish(ctx, typedUnit(o.dir), r.Target, true); err != nil || !ok {
			return Reply{Error: "cannot publish private FUSE mount"}
		}
	}
	mounted, ro, err = o.status(r.Target)
	if err != nil || !mounted || ro != r.ReadOnly || o.probe(ctx, r.Target, ro) != nil {
		return Reply{Error: "typed storage mount did not reach the required workload mode"}
	}
	return Reply{Mounted: true, ReadOnly: ro}
}

func networkFailure() Reply {
	return Reply{ErrorCode: protocol.StorageNetworkUnreachable, Error: "approved storage network is unavailable"}
}

// A tool exit code is not evidence of detachment. Keep the record on a busy
// mount, an uncertain mount table or a failed service stop, even after restart.
func (o typedMountOps) cleanup(ctx context.Context, r MountRequest) error {
	mounted, _, err := o.status(r.Target)
	if err == nil && mounted {
		_ = o.engine.Unmount(ctx, r.toMount())
		mounted, _, err = o.status(r.Target)
	}
	if len(r.Network) > 0 {
		if err == nil && !mounted {
			err = o.stop(ctx, typedUnit(o.dir))
		}
		if stopErr := o.stop(ctx, networkUnit(o.dir)); stopErr != nil {
			err = stopErr
		}
	}
	if err != nil || mounted {
		return errors.New("owned mount cleanup incomplete")
	}
	if err := os.RemoveAll(o.dir); err != nil {
		return errors.New("runtime directory cleanup incomplete")
	}
	return nil
}

func (r MountRequest) toMount() protocol.Mount {
	return protocol.Mount{Dataset: r.ID, Target: r.Target, ReadOnly: r.ReadOnly, Required: true}
}
