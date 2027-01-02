package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

// StorageDriver prepares a guest for a FUSE mount. The storage manager
// retains ownership of profile, secret, endpoint and mount policy checks.
type StorageDriver interface {
	Name() string
	Installed() bool
	EnsureReady(context.Context, protocol.GuestEndpoint, string) error
}

// StorageRegistry is assembled from node-local configuration before Run
// starts reconciliation. Remote profiles can select, never install, a driver.
type StorageRegistry map[storageKey]StorageDriver

type storageKey struct {
	name          string
	legacyArchive bool
}

var legacyJuiceFS = storageKey{name: protocol.StorageDriverJuiceFS, legacyArchive: true}

func typedPlugin(name string) storageKey { return storageKey{name: name} }

func storageDrivers(c Config) StorageRegistry {
	dir := c.StoragePluginDir
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, ".hbx-node", "plugins", "bin")
		}
	}
	runtimeDir := c.StorageRuntimeDir
	if runtimeDir == "" {
		runtimeDir = filepath.Join(c.RuntimeStateDir, "storage-plugins")
	}
	fuseDevice := c.FuseDevicePath
	if fuseDevice == "" {
		fuseDevice = "/dev/fuse"
	}
	r := StorageRegistry{legacyJuiceFS: archiveDriver{path: c.JuiceFSPath}}
	for _, plugin := range protocol.StoragePlugins(false).Plugins {
		if !plugin.Instantiable {
			continue
		}
		name := plugin.Driver
		d := &fuseStorageDriver{
			name:   name,
			binary: filepath.Join(dir, name),
			Engine: &fuseplugin.Driver{Name: name, Binary: filepath.Join(dir, name), RuntimeDir: runtimeDir, MountRoot: "/data", FuseDevice: fuseDevice},
		}
		r[typedPlugin(name)] = d
	}
	return r
}

type fuseStorageDriver struct {
	name   string
	binary string
	Engine *fuseplugin.Driver
}

func (d *fuseStorageDriver) Name() string    { return d.name }
func (d *fuseStorageDriver) Installed() bool { return d.Engine.Installed() }
func (d *fuseStorageDriver) EnsureReady(ctx context.Context, ep protocol.GuestEndpoint, arch string) error {
	return storage.EnsureStoragePlugin(ctx, ep, d.name, d.binary, arch)
}

type archiveDriver struct{ path string }

func (archiveDriver) Name() string { return protocol.StorageDriverJuiceFS }
func (d archiveDriver) Installed() bool {
	st, err := os.Lstat(d.path)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}
func (d archiveDriver) EnsureReady(ctx context.Context, ep protocol.GuestEndpoint, arch string) error {
	return storage.EnsureJuiceFS(ctx, ep, d.path, arch)
}

func storagePluginError(code, message string) error {
	return &protocol.StorageDiagnostic{Code: code, Message: message}
}

// Fetch only for the guest mount call. Neither the command nor the saved
// sandbox carries credential values. Never fall back to local files.
func (a *agent) storageCredentials(ctx context.Context, b protocol.Sandbox, p protocol.StorageProfile) (map[string]map[string]string, error) {
	denied := storagePluginError(protocol.StorageMountFailed, "managed storage credentials unavailable")
	if b.LeaseEvidence() || a.control == nil || a.cfg.Client.KeyFile == "" || a.cfg.Limits == nil || b.NodeID != a.cfg.Client.NodeID || b.Project != a.cfg.Client.Project ||
		b.Project != p.Project || b.AccessRevoked || (b.SecurityTier != "s1" && b.SecurityTier != "s2") || p.CredentialMode != protocol.StorageManaged ||
		!slices.ContainsFunc(b.Mounts, func(m protocol.Mount) bool { return m.Dataset == p.ID }) {
		return nil, denied
	}
	scope := protocol.StorageCredentialRequest{Project: b.Project, NodeID: b.NodeID, SandboxID: b.ID, Generation: b.Generation, ProfileID: p.ID, SecretID: p.SecretID}
	var raw json.RawMessage
	err := a.control.Do(ctx, "POST", a.leasePath("/v1/nodes/self/storage-credentials"), scope, &raw, "")
	defer clear(raw)
	if err != nil {
		return nil, denied
	}
	return storageDocuments(p, raw)
}

func storageDocuments(p protocol.StorageProfile, raw []byte) (map[string]map[string]string, error) {
	invalid := storagePluginError(protocol.StorageMountFailed, "invalid managed storage credentials")
	var values map[string]string
	if json.Unmarshal(raw, &values) != nil {
		return nil, invalid
	}
	defer clear(values)
	keys, err := protocol.CheckStorageCredentials(p.Driver, values)
	if err != nil || p.StorageCredentialInfo == nil || !slices.Equal(keys, p.FieldKeys) {
		return nil, invalid
	}
	docs := make(map[string]map[string]string, len(keys))
	for _, key := range keys {
		docs[protocol.ManagedStorageRef(p.SecretID, key)] = map[string]string{"VALUE": values[key]}
	}
	return docs, nil
}

type storageRequirement struct {
	driver   StorageDriver
	required bool
	targets  []string
	failure  error
}

// Group first, so an optional dataset cannot hide a required user of the
// same artifact. Legacy archives and typed plugins are distinct artifacts.
func (r StorageRegistry) resolve(mounts []protocol.Mount, profiles []protocol.StorageProfile) ([]*storageRequirement, error) {
	byID := make(map[string]protocol.StorageProfile, len(profiles))
	for _, p := range profiles {
		byID[p.ID] = p
	}
	var plan []*storageRequirement
	groups := map[storageKey]*storageRequirement{}
	seenTarget := map[string]bool{}
	for _, m := range mounts {
		p, ok := byID[m.Dataset]
		if !ok || p.IsHostStorage() || protocol.ValidateStorageProfile(p) != nil {
			return nil, storagePluginError(protocol.InvalidStorageDriver, "invalid or unavailable storage profile")
		}
		if err := protocol.ValidateDatasetTarget(p, m.Target); err != nil || seenTarget[m.Target] {
			return nil, storagePluginError(protocol.InvalidMountTarget, "invalid or duplicate storage mount target")
		}
		seenTarget[m.Target] = true
		key := typedPlugin(p.Driver)
		if p.Driver == "" {
			key = legacyJuiceFS
		}
		req := groups[key]
		if req == nil {
			req = &storageRequirement{driver: r[key]}
			if req.driver == nil || req.driver.Name() != key.name || !req.driver.Installed() {
				req.failure = storagePluginError(protocol.StoragePluginNotInstalled, fmt.Sprintf("storage plugin %q is not installed on this node", key.name))
			}
			groups[key] = req
			plan = append(plan, req)
		}
		req.required = req.required || m.Required
		req.targets = append(req.targets, m.Target)
		if m.Required && req.failure != nil {
			return nil, req.failure
		}
	}
	return plan, nil
}

func installStorage(ctx context.Context, ep protocol.GuestEndpoint, arch string, plan []*storageRequirement) (map[string]error, error) {
	skipped := map[string]error{}
	for _, req := range plan {
		err := req.failure
		if err == nil {
			if e := req.driver.EnsureReady(ctx, ep, arch); e != nil {
				err = storagePluginError(protocol.StorageErrorCode(e, protocol.StorageInstallFailed), "guest storage installation failed")
			}
		}
		if err == nil {
			continue
		}
		if req.required {
			return nil, err
		}
		for _, target := range req.targets {
			skipped[target] = err
		}
	}
	return skipped, nil
}

// The following methods expose the shared executor to focused node-side tests.
// Production mounts use the same executor inside the guest helper.
func (r StorageRegistry) Mount(ctx context.Context, p protocol.StorageProfile, mount protocol.Mount, secrets map[string]map[string]string) error {
	driver, err := r.typedDriver(p)
	if err != nil {
		return err
	}
	return driver.Engine.Mount(ctx, p, mount, secrets)
}
func (r StorageRegistry) Health(ctx context.Context, p protocol.StorageProfile, mount protocol.Mount) (bool, error) {
	driver, err := r.typedDriver(p)
	if err != nil {
		return false, err
	}
	return driver.Engine.Health(mount)
}
func (r StorageRegistry) Unmount(ctx context.Context, p protocol.StorageProfile, mount protocol.Mount) error {
	driver, err := r.typedDriver(p)
	if err != nil {
		return err
	}
	return driver.Engine.Unmount(ctx, mount)
}
func (r StorageRegistry) typedDriver(p protocol.StorageProfile) (*fuseStorageDriver, error) {
	if p.Driver == "" {
		return nil, storagePluginError(protocol.InvalidStorageDriver, "typed storage profile required")
	}
	driver, ok := r[typedPlugin(p.Driver)].(*fuseStorageDriver)
	if !ok || driver.name != p.Driver {
		return nil, storagePluginError(protocol.StoragePluginNotInstalled, "requested storage plugin is unavailable")
	}
	return driver, nil
}
