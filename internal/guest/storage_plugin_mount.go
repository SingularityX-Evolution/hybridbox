package guest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func typedPluginEngine(r MountRequest, runtimeDir string) *fuseplugin.Driver {
	return &fuseplugin.Driver{
		Name:       r.Profile.Driver,
		Binary:     StoragePluginPath(r.Profile.Driver),
		RuntimeDir: runtimeDir,
		MountRoot:  "/data",
		FuseDevice: "/dev/fuse",
	}
}

func typedMountRecord(dir string, r MountRequest) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "mount.json"))
	if err != nil {
		return false
	}
	var record MountRequest
	if json.Unmarshal(raw, &record) != nil || record.Profile == nil || r.Profile == nil {
		return false
	}
	return record.ID == r.ID && record.Target == r.Target && record.Profile.Driver == r.Profile.Driver && record.ReadOnly == r.ReadOnly && len(record.PluginSecrets) == 0 && len(record.Secrets) == 0
}

func handleTypedPluginMount(ctx context.Context, action string, r MountRequest) (reply Reply) {
	dir := mountDir(r)
	engine := typedPluginEngine(r, dir)
	mounted, readOnly, err := mountStatus(r.Target)
	if err != nil {
		return Reply{Error: "cannot inspect mount table"}
	}
	if action == "mount-health" {
		if !typedMountRecord(dir, r) || recordReadOnly(dir) != readOnly {
			return Reply{Error: "mount ownership or mode does not match recorded dataset"}
		}
		if mounted {
			if err := quietCommand(ctx, "/usr/bin/stat", "-f", "--", r.Target); err != nil {
				return Reply{Error: "dataset filesystem is unresponsive"}
			}
		}
		return Reply{Mounted: mounted, ReadOnly: readOnly}
	}
	if action == "unmount" {
		if _, statErr := os.Stat(dir); statErr == nil && !typedMountRecord(dir, r) {
			return Reply{Error: "refusing to stop an unowned dataset"}
		}
		if mounted && !typedMountRecord(dir, r) {
			return Reply{Error: "refusing to unmount an unowned dataset"}
		}
		if !mounted {
			if err := os.RemoveAll(dir); err != nil {
				return Reply{Error: "temporary credential cleanup failed"}
			}
			return Reply{}
		}
		if err := engine.Unmount(ctx, r.toMount()); err != nil {
			return Reply{Error: err.Error()}
		}
		if err := os.RemoveAll(dir); err != nil {
			return Reply{Error: "temporary credential cleanup failed"}
		}
		return Reply{}
	}

	for _, document := range r.PluginSecrets {
		for key := range document {
			defer delete(document, key)
		}
	}
	if mounted {
		if !typedMountRecord(dir, r) || readOnly != r.ReadOnly {
			return Reply{Error: "existing mount does not match requested dataset"}
		}
		return Reply{Mounted: true, ReadOnly: readOnly}
	}
	if err := safeMkdir(r.Target, 0755); err != nil {
		return Reply{Error: "mount path is unsafe or inaccessible"}
	}
	if err := safeMkdir(dir, 0700); err != nil {
		return Reply{Error: "temporary credential directory unavailable"}
	}
	record := r
	record.PluginSecrets = nil
	record.Secrets = nil
	raw, _ := json.Marshal(record)
	if err := os.WriteFile(filepath.Join(dir, "mount.json"), raw, 0600); err != nil {
		return Reply{Error: "cannot record dataset ownership"}
	}
	attempted := false
	defer func() {
		if reply.Error == "" {
			return
		}
		if attempted {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cleanupEngine := typedPluginEngine(r, dir)
			if err := cleanupEngine.Unmount(cleanupCtx, r.toMount()); err != nil {
				reply.Error += "; owned mount cleanup incomplete"
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			reply.Error += "; temporary credential cleanup incomplete"
		}
	}()
	if err := engine.Preflight(); err != nil {
		return Reply{Error: err.Error()}
	}
	attempted = true
	if err := engine.Mount(ctx, *r.Profile, r.toMount(), r.PluginSecrets); err != nil {
		return Reply{Error: err.Error()}
	}
	mounted, readOnly, err = mountStatus(r.Target)
	if err != nil || !mounted || readOnly != r.ReadOnly {
		return Reply{Error: "typed storage mount did not become healthy"}
	}
	return Reply{Mounted: true, ReadOnly: readOnly}
}

func recordReadOnly(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "mount.json"))
	if err != nil {
		return false
	}
	var record MountRequest
	return json.Unmarshal(raw, &record) == nil && record.ReadOnly
}

func (r MountRequest) toMount() protocolMount {
	return protocolMount{Dataset: r.ID, Target: r.Target, ReadOnly: r.ReadOnly, Required: true}
}

// protocolMount aliases the shared protocol mount without exposing helper-only
// fields to the plugin executor.
type protocolMount = protocol.Mount
