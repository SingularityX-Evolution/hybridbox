package agent

import (
	"context"
	"fmt"
	"net/url"
	"os"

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
	r := make(StorageRegistry)
	if c.JuiceFSPath != "" {
		driver := juiceFSDriver{archive: c.JuiceFSPath}
		r[driver.Name()] = driver
	}
	return r
}

type juiceFSDriver struct{ archive string }

func (juiceFSDriver) Name() string { return "juicefs" }
func (d juiceFSDriver) Installed() bool {
	st, err := os.Lstat(d.archive)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}
func (d juiceFSDriver) EnsureReady(ctx context.Context, ep protocol.GuestEndpoint, arch string) error {
	return storage.EnsureJuiceFS(ctx, ep, d.archive, arch)
}

// The v1 wire format identifies a dataset by profile ID. Legacy metadata
// engine schemes all use JuiceFS. Driver-specific schemes still need explicit
// support in profile validation and the guest helper before they can mount.
func storageDriverName(profile protocol.StorageProfile) string {
	u, err := url.Parse(profile.MetaURL)
	if err != nil {
		return ""
	}
	switch u.Scheme {
	case "", "redis", "rediss", "postgres", "postgresql", "sqlite3":
		return "juicefs"
	default:
		if protocol.ValidID(u.Scheme) {
			return u.Scheme
		}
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
	for _, m := range mounts {
		name := storageDriverName(byID[m.Dataset])
		if name == "" {
			return nil, fmt.Errorf("invalid storage driver")
		}
		if seen[name] {
			continue
		}
		driver := r[name]
		if driver == nil || driver.Name() != name || !driver.Installed() {
			return nil, fmt.Errorf("storage plugin %q is not installed on this node; install the storage plugin or run without FUSE mounts", name)
		}
		seen[name] = true
		drivers = append(drivers, driver)
	}
	return drivers, nil
}
