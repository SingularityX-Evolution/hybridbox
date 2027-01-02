// Package agent reconciles owned VM state against the authenticated control plane.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"tailscale.com/tailcfg"
)

// VolumeSettings applies to managed workspaces on this agent.
type VolumeSettings struct {
	Replica                    *bds.ReplicaClient `json:"-"`
	Cache                      bds.DiskCacheOptions
	UploadInterval             *time.Duration
	SegmentBytes, SegmentLimit int
	ClassicRoots               bool
}

type Config struct {
	Volumes                                                                      VolumeSettings
	Supervisor                                                                   *Supervisor
	Build                                                                        component.Build
	DelegateUpdates                                                              bool
	UpdateMode                                                                   component.Mode
	WarmPoolConfig                                                               string
	CoWMode                                                                      protocol.CoWMode
	StateDir                                                                     string
	Client                                                                       client.Config
	HelperPath, JuiceFSPath, RuntimeStateDir, SecretDir, EnvironmentFile         string
	StorageEndpointsFile, HostStorageFile, HostHelperPath, LimaBinary, LimaVZNBD string
	StoragePluginDir, StorageRuntimeDir, FuseDevicePath                          string
	DERPMapURL                                                                   string
	DERPRegion                                                                   *tailcfg.DERPRegion
	PollInterval, CommandTimeout                                                 time.Duration
	AllowTrustedLab                                                              bool
	UnlimitedVMs                                                                 bool
	LimitsFile, SourceEnvironmentFile                                            string
	EgressPolicyFile                                                             string
	VsockEndpointsFile                                                           string
	VsockEndpoints                                                               map[string]string
	VMLimits                                                                     protocol.VMLimits
	EgressPolicy                                                                 *EgressPolicy
	Limits                                                                       *protocol.NodeLimits
	PublishedEnvironments                                                        []protocol.Environment

	// Legacy runtime overrides must never set Limits, which enables managed leases.
	MaxVMs, MaxDiskGiB int
}

func LoadConfig(path string) (Config, error) {
	c, err := client.Load(path)
	if err != nil {
		return Config{}, err
	}
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return Config{}, err
	}
	return Config{StateDir: dir, Client: c, RuntimeStateDir: filepath.Join(dir, "runtime"), PollInterval: 5 * time.Second, CommandTimeout: 5 * time.Minute}, nil
}
func readConfigJSON(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return errors.New("configuration must be a regular file under 1 MiB")
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing configuration data")
	}
	return nil
}
func normalize(c Config) (Config, map[string]protocol.Environment, map[string][]string, error) {
	fail := func(err error) (Config, map[string]protocol.Environment, map[string][]string, error) {
		return c, nil, nil, err
	}
	if !protocol.ValidID(c.Client.NodeID) || c.Client.CertFile == "" || c.Client.KeyFile == "" || c.Client.Token != "" {
		return fail(errors.New("agent requires an enrolled device identity without user bearer token"))
	}
	if c.StateDir == "" {
		return fail(errors.New("agent state directory required"))
	}
	var err error
	c.StateDir, err = filepath.Abs(c.StateDir)
	if err != nil {
		return fail(err)
	}
	if c.RuntimeStateDir == "" {
		c.RuntimeStateDir = filepath.Join(c.StateDir, "runtime")
	}
	c.RuntimeStateDir, err = filepath.Abs(c.RuntimeStateDir)
	if err != nil {
		return fail(err)
	}
	for _, configured := range []*string{&c.StoragePluginDir, &c.StorageRuntimeDir, &c.FuseDevicePath} {
		if *configured == "" {
			continue
		}
		if strings.ContainsRune(*configured, 0) {
			return fail(errors.New("invalid storage plugin path"))
		}
		*configured, err = filepath.Abs(*configured)
		if err != nil {
			return fail(errors.New("invalid storage plugin path"))
		}
	}
	if c.PollInterval == 0 {
		c.PollInterval = 5 * time.Second
	}
	if c.PollInterval < time.Second || c.PollInterval > 10*time.Second {
		return fail(errors.New("poll interval must be 1..10 seconds"))
	}
	if c.CommandTimeout == 0 {
		c.CommandTimeout = 5 * time.Minute
	}
	if c.CommandTimeout < time.Second || c.CommandTimeout > 10*time.Minute {
		return fail(errors.New("command timeout must be 1 second..10 minutes"))
	}
	if c.HelperPath == "" || c.EnvironmentFile == "" {
		return fail(errors.New("node-approved helper and environment catalog required"))
	}
	c.HelperPath, err = filepath.Abs(c.HelperPath)
	if err != nil {
		return fail(err)
	}
	c.HelperPath, err = filepath.EvalSymlinks(c.HelperPath)
	if err != nil {
		return fail(errors.New("guest helper target is unavailable"))
	}
	info, err := os.Lstat(c.HelperPath)
	if err != nil || !info.Mode().IsRegular() {
		return fail(errors.New("guest helper must be an administrator-staged regular file"))
	}
	var list []protocol.Environment
	if err = readConfigJSON(c.EnvironmentFile, &list); err != nil {
		return fail(fmt.Errorf("environment catalog: %w", err))
	}
	recipes := map[string]protocol.Environment{}
	for _, e := range list {
		if !protocol.ValidID(e.ID) || e.Image == "" || !runtimeutil.ValidSHA(e.ImageSHA256) || (e.Arch != "arm64" && e.Arch != "amd64") {
			return fail(errors.New("invalid approved environment"))
		}
		if _, ok := recipes[e.ID]; ok {
			return fail(errors.New("duplicate approved environment ID"))
		}
		if e.Kernel != "" && !runtimeutil.ValidSHA(e.KernelSHA256) {
			return fail(errors.New("approved kernel digest required"))
		}
		e.HelperPath = c.HelperPath
		recipes[e.ID] = e
	}
	if len(recipes) == 0 {
		return fail(errors.New("environment catalog is empty"))
	}
	if c.Limits != nil {
		if err := c.Limits.Validate(); err != nil {
			return fail(err)
		}
	}
	if c.LimitsFile != "" {
		info, err := os.Lstat(c.LimitsFile)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return fail(errors.New("node limits must be a private regular file"))
		}
		var limits protocol.NodeLimits
		if err := readConfigJSON(c.LimitsFile, &limits); err != nil {
			return fail(err)
		}
		if err := limits.Validate(); err != nil {
			return fail(err)
		}
		c.Limits = &limits
		if c.SourceEnvironmentFile == "" {
			return fail(errors.New("managed node requires public source environment catalog"))
		}
	}
	if c.SourceEnvironmentFile != "" {
		if err := readConfigJSON(c.SourceEnvironmentFile, &c.PublishedEnvironments); err != nil {
			return fail(err)
		}
		if len(c.PublishedEnvironments) != len(recipes) {
			return fail(errors.New("source environment catalog differs from installed catalog"))
		}
		seen := map[string]bool{}
		for _, source := range c.PublishedEnvironments {
			local, ok := recipes[source.ID]
			if !ok || seen[source.ID] || source.Arch != local.Arch || source.ImageSHA256 != local.ImageSHA256 || !sameKernel(source, local) || source.KernelSHA256 != local.KernelSHA256 || source.HelperPath != "" {
				return fail(errors.New("source environment recipe does not match installed recipe"))
			}
			if !strings.HasPrefix(source.Image, "https://") {
				return fail(errors.New("public source image must use HTTPS"))
			}
			seen[source.ID] = true
		}
	}
	if err := c.VMLimits.Validate(); err != nil {
		return fail(err)
	}
	if c.VsockEndpointsFile != "" {
		info, err := os.Lstat(c.VsockEndpointsFile)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return fail(errors.New("vsock registry must be a private regular file"))
		}
		if err := readConfigJSON(c.VsockEndpointsFile, &c.VsockEndpoints); err != nil {
			return fail(err)
		}
	}
	if len(c.VsockEndpoints) > 64 {
		return fail(errors.New("too many approved vsock endpoints"))
	}
	for key, path := range c.VsockEndpoints {
		if !protocol.ValidID(key) || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			return fail(errors.New("invalid approved vsock endpoint"))
		}
	}
	endpoints := map[string][]string{}
	if c.EgressPolicyFile != "" {
		p, err := loadEgressPolicy(c.EgressPolicyFile)
		if err != nil {
			return fail(err)
		}
		c.EgressPolicy = p
	}
	if c.StorageEndpointsFile != "" {
		if err = readConfigJSON(c.StorageEndpointsFile, &endpoints); err != nil {
			return fail(fmt.Errorf("storage endpoint catalog: %w", err))
		}
		for id, list := range endpoints {
			if !protocol.ValidID(id) || len(list) > 32 {
				return fail(errors.New("invalid storage endpoint catalog"))
			}
		}
	}
	if c.DelegateUpdates && c.Limits == nil {
		return fail(errors.New("update delegation requires a leased project node"))
	}
	if c.UpdateMode, err = component.LocalMode(c.UpdateMode, c.DelegateUpdates, false); err != nil {
		return fail(err)
	}
	if c.Build.Version == "" {
		c.Build = component.RuntimeBuild("dev", "component_status_v1")
	}
	return c, recipes, endpoints, nil
}
func sameKernel(source, local protocol.Environment) bool {
	if source.Kernel == local.Kernel {
		return true
	}
	kernel := onboarding.LinuxKernelURL(source.Image, source.Arch)
	if local.Kernel == onboarding.LinuxSlimKernelPath && local.ID == "debian-slim-"+local.Arch {
		return kernel != "" && (source.Kernel == kernel || source.Kernel == kernel+".zst")
	}
	return false
}

func approvedSandbox(c Config, recipes map[string]protocol.Environment, s protocol.Sandbox) (protocol.Sandbox, error) {
	if s.NodeID != c.Client.NodeID || s.Project != c.Client.Project {
		return s, errors.New("sandbox belongs to another node or project")
	}
	if err := s.Validate(); err != nil {
		return s, err
	}
	local, ok := recipes[s.Environment.ID]
	if !ok {
		return s, errors.New("environment is not approved on this node")
	}
	incoming := s.Environment
	incoming.HelperPath = c.HelperPath
	for _, source := range c.PublishedEnvironments {
		if source.ID == incoming.ID && incoming.Image == source.Image && incoming.ImageSHA256 == source.ImageSHA256 {
			incoming.Image = local.Image
			if incoming.Kernel == source.Kernel && sameKernel(source, local) {
				incoming.Kernel = local.Kernel
			}
		}
	}
	if incoming != local {
		return s, errors.New("environment differs from node-approved recipe")
	}
	limits := c.VMLimits
	if c.Limits != nil {
		limits = limits.Intersect(c.Limits.VMLimits).Intersect(protocol.VMLimits{MaxVCPUPerVM: c.Limits.MaxVCPU, MaxMemoryMiBPerVM: c.Limits.MaxMemoryMiB, MaxDiskGiBPerVM: c.Limits.MaxDiskGiB})
	}
	if !limits.Allows(s.Resources) {
		return s, errors.New("sandbox exceeds node configured limits")
	}
	if s.Resources.GPU != nil || s.Runtime == "linux-gpu" {
		return s, errors.New("GPU runtime unavailable on this agent")
	}
	if s.NetworkPolicy != nil && s.TrustedLab {
		return s, errors.New("network policy requires isolated compute")
	}
	if s.NetworkPolicy != nil && s.Runtime == "mac-vz" {
		for _, f := range s.NetworkPolicy.VsockForwards {
			if c.VsockEndpoints[f.HostEndpointKey] == "" || f.GuestPort == protocol.GuestEgressProxyPort {
				return s, errors.New("vsock endpoint or port is not approved")
			}
		}
	}
	if s.TrustedLab && !c.AllowTrustedLab {
		return s, errors.New("trusted lab execution is disabled")
	}
	s.Environment = local
	return s, nil
}
