package agent

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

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
type StorageRegistry map[string]StorageDriver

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
	r := make(StorageRegistry, 4)
	for _, name := range []string{protocol.StorageDriverLayerFS, protocol.StorageDriverJuiceFS, protocol.StorageDriverSSHFS, protocol.StorageDriverOSSFS} {
		d := &fuseStorageDriver{
			name:   name,
			binary: filepath.Join(dir, name),
			Engine: &fuseplugin.Driver{Name: name, Binary: filepath.Join(dir, name), RuntimeDir: runtimeDir, MountRoot: "/data", FuseDevice: fuseDevice},
		}
		if name == protocol.StorageDriverJuiceFS {
			d.archive = c.JuiceFSPath
		}
		r[name] = d
	}
	return r
}

type fuseStorageDriver struct {
	name    string
	binary  string
	archive string
	Engine  *fuseplugin.Driver
}

func (d *fuseStorageDriver) Name() string { return d.name }
func (d *fuseStorageDriver) pluginInstalled() bool {
	st, err := os.Lstat(d.binary)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 && st.Mode().Perm()&0022 == 0
}
func (d *fuseStorageDriver) Installed() bool {
	if d.archive != "" {
		st, err := os.Lstat(d.archive)
		return err == nil && st.Mode().IsRegular() && st.Size() > 0
	}
	return d.pluginInstalled()
}
func (d *fuseStorageDriver) EnsureReady(ctx context.Context, ep protocol.GuestEndpoint, arch string) error {
	if d.archive != "" {
		return storage.EnsureJuiceFS(ctx, ep, d.archive, arch)
	}
	return nil
}

// EnsureTypedReady installs the administrator-staged Linux plugin into the
// guest. The guest independently verifies its architecture and digest.
func (d *fuseStorageDriver) EnsureTypedReady(ctx context.Context, ep protocol.GuestEndpoint, arch string) error {
	return storage.EnsureStoragePlugin(ctx, ep, d.name, d.binary, arch)
}

// Preflight checks only node-local staging. The guest checks its own /dev/fuse
// immediately before mounting, which also works on macOS-hosted VMs.
func (d *fuseStorageDriver) Preflight() error {
	if !d.pluginInstalled() {
		return storagePluginError(protocol.StoragePluginNotInstalled, fmt.Sprintf("storage plugin %q is not installed on this node; install the storage plugin or run without FUSE mounts", d.name))
	}
	return nil
}

func storagePluginError(code, message string) error {
	return &protocol.StorageDiagnostic{Code: code, Message: message}
}

// The v1 wire format identifies a dataset by profile ID. Only historical
// metadata engine schemes normalize to JuiceFS; unknown schemes fail closed.
func storageDriverName(profile protocol.StorageProfile) string {
	if profile.Driver != "" {
		switch profile.Driver {
		case protocol.StorageDriverLayerFS, protocol.StorageDriverJuiceFS, protocol.StorageDriverSSHFS, protocol.StorageDriverOSSFS:
			return profile.Driver
		default:
			return ""
		}
	}
	u, err := url.Parse(profile.MetaURL)
	if err != nil {
		return ""
	}
	switch u.Scheme {
	case "", "redis", "rediss", "postgres", "postgresql", "sqlite3":
		return protocol.StorageDriverJuiceFS
	default:
		return ""
	}
}

func (r StorageRegistry) resolve(mounts []protocol.Mount, profiles []protocol.StorageProfile) ([]StorageDriver, error) {
	byID := make(map[string]protocol.StorageProfile, len(profiles))
	for _, p := range profiles {
		byID[p.ID] = p
	}
	var drivers []StorageDriver
	seen := make(map[string]bool)
	seenTarget := make(map[string]bool)
	for _, m := range mounts {
		if err := protocol.ValidateStorageMountTarget(m.Target); err != nil {
			return nil, storagePluginError(protocol.InvalidMountTarget, err.Error())
		}
		if seenTarget[m.Target] {
			return nil, storagePluginError(protocol.InvalidMountTarget, "duplicate storage mount target")
		}
		seenTarget[m.Target] = true
		profile, ok := byID[m.Dataset]
		if !ok {
			return nil, storagePluginError(protocol.InvalidStorageDriver, "storage profile is unavailable")
		}
		name := storageDriverName(profile)
		if name == "" {
			return nil, storagePluginError(protocol.InvalidStorageDriver, "invalid storage driver")
		}
		if seen[name] {
			continue
		}
		driver := r[name]
		if driver == nil || driver.Name() != name || !driver.Installed() {
			return nil, storagePluginError(protocol.StoragePluginNotInstalled, fmt.Sprintf("storage plugin %q is not installed on this node; install the storage plugin or run without FUSE mounts", name))
		}
		if profile.Driver != "" {
			if preflight, ok := driver.(interface{ Preflight() error }); ok {
				if err := preflight.Preflight(); err != nil {
					return nil, err
				}
			}
		}
		seen[name] = true
		drivers = append(drivers, driver)
	}
	return drivers, nil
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
	driver, ok := r[p.Driver].(*fuseStorageDriver)
	if !ok || driver.name != p.Driver {
		return nil, storagePluginError(protocol.StoragePluginNotInstalled, "requested storage plugin is unavailable")
	}
	return driver, nil
}

func (a *agent) ensureTypedStorageReady(ctx context.Context, ep protocol.GuestEndpoint, arch string, profiles []protocol.StorageProfile) error {
	seen := map[string]bool{}
	for _, p := range profiles {
		if p.Driver == "" || seen[p.Driver] {
			continue
		}
		driver, ok := a.storageByName[p.Driver].(interface {
			EnsureTypedReady(context.Context, protocol.GuestEndpoint, string) error
		})
		if !ok {
			return storagePluginError(protocol.StoragePluginNotInstalled, "typed storage plugin installer unavailable")
		}
		if err := driver.EnsureTypedReady(ctx, ep, arch); err != nil {
			return err
		}
		seen[p.Driver] = true
	}
	return nil
}
