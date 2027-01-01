package onboarding

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Called only under the connect lock. A release upgrade never makes a claim,
// renews credentials, changes limits or takes a server from the command line.
func (host nodeHost) upgrade(ctx context.Context, o Options) (Result, error) {
	platform, arch := host.platform, host.arch
	var result Result
	if !o.Upgrade || o.PairID != "" || o.Server != "" || o.Name != "" || o.Foreground {
		return result, errors.New("upgrade requires an enrolled node, without pairing or foreground options")
	}
	state := o.StateDir
	config := filepath.Join(state, "node.json")
	cfg, err := client.Load(config)
	if err != nil {
		return result, fmt.Errorf("upgrade requires completed enrollment: %w", err)
	}
	var a Attempt
	var current Bootstrap
	var limits, approved protocol.NodeLimits
	for name, dst := range map[string]any{
		"enrollment-attempt.json": &a, "bootstrap.json": &current,
		"limits.json": &limits, "approved-limits.json": &approved,
	} {
		if err := readPrivate(filepath.Join(state, name), dst); err != nil {
			return result, err
		}
	}
	if a.NeedsApproval || !protocol.ValidID(cfg.NodeID) || cfg.URL != a.ControlURL || cfg.Token != "" || cfg.SystemRoots ||
		cfg.CertFile != filepath.Join(state, "device.pem") || cfg.KeyFile != filepath.Join(state, "device-key.pem") || cfg.CAFile != filepath.Join(state, "ca.pem") {
		return result, errors.New("upgrade requires the original approved node identity")
	}
	if _, err := HTTPSOrigin(a.Server); err != nil {
		return result, err
	}
	old, err := hostRelease(current.Release, platform, arch)
	if err != nil {
		return result, err
	}
	if err = checkPinned(a, current, old); err != nil {
		return result, err
	}
	for path, expected := range map[string]string{
		cfg.CAFile: current.CA, cfg.KeyFile: a.PrivateKey, filepath.Join(state, "grant-public-key"): current.GrantPublicKey,
	} {
		raw, err := client.ReadPrivateFile(path, 1<<20)
		if err != nil || string(raw) != expected {
			return result, errors.New("existing node credentials do not match pinned enrollment")
		}
	}
	if limits.Validate() != nil || approved.Validate() != nil || lowerLimits(approved, limits) != limits {
		return result, errors.New("invalid or unapproved node limits")
	}
	var prior Installation
	if err := readPrivate(filepath.Join(state, "installation.json"), &prior); err == nil {
		if prior.NodeID != cfg.NodeID || prior.Version != old.Version || prior.Server != a.Server {
			return result, errors.New("installed node does not match pinned identity and release")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}

	next, err := fetchBootstrap(ctx, o, a.Server, platform, arch)
	if err != nil {
		return result, err
	}
	r, err := hostRelease(next.Release, platform, arch)
	if err != nil {
		return result, err
	}
	// Change only the candidate version in memory. The original attempt
	// remains authoritative until the complete release has been verified.
	a.ReleaseVersion = r.Version
	if err := checkPinned(a, next, r); err != nil {
		return result, err
	}
	if next.GrantPublicKey != current.GrantPublicKey || r.Version == old.Version {
		return result, errors.New("upgrade requires a distinct version with the original grant key")
	}
	if r.Environment.ID != old.Environment.ID && r.Environment.ID != "debian-slim-"+arch {
		return result, errors.New("unsupported environment transition")
	}
	cc, err := authorizedNode(ctx, cfg)
	if err != nil {
		return result, err
	}
	defer cc.Close()
	if err := reserveRelease(state, r.Version, next.Release); err != nil {
		return result, err
	}

	stage, err := os.MkdirTemp(state, generationPrefix)
	if err != nil {
		return result, err
	}
	defer func() {
		if stage != "" {
			os.RemoveAll(stage)
		}
	}()
	for _, name := range []string{"environments.json", "source-environments.json"} {
		var entries []protocol.Environment
		if err := readPrivate(filepath.Join(state, name), &entries); err != nil {
			return result, err
		}
		if len(entries) == 0 || entries[0].ID != old.Environment.ID || entries[0].ImageSHA256 != old.Environment.ImageSHA256 || entries[0].KernelSHA256 != old.Environment.KernelSHA256 {
			return result, errors.New("current catalog does not match the installed release")
		}
		if err := savePrivate(filepath.Join(stage, name), entries); err != nil {
			return result, err
		}
	}
	for name, value := range map[string]any{"bootstrap.json": next, "enrollment-attempt.json": a} {
		if err := savePrivate(filepath.Join(stage, name), value); err != nil {
			return result, err
		}
	}
	progress(o.Progress, "正在校验节点 %s 的新版本 %s…", cfg.NodeID, r.Version)
	inst, err := host.install(ctx, o, a, r, cfg.NodeID, limits, setupReporter(ctx, cc), stage)
	if err != nil {
		return result, err
	}
	if err := host.retireService(ctx, state, prior, inst); err != nil {
		return result, err
	}
	if err := activateRelease(state, stage); err != nil {
		return result, fmt.Errorf("upgrade not activated, restore the old service with node service install: %w", err)
	}
	stage = ""
	if err := host.start(ctx, inst); err != nil {
		return result, fmt.Errorf("release activated, retry node service install with the same --state: %w", err)
	}
	return Result{NodeID: cfg.NodeID, Name: a.Name, StateDir: state, ConfigPath: config, Service: inst.ServiceLabel, Phase: "upgraded", Message: r.Version}, nil
}

// A retry may reuse a partial download only for the exact signed envelope.
// Never overwrite a pre-existing installation or its extracted Lima tree.
func reserveRelease(state, version string, envelope SignedRelease) error {
	root := filepath.Join(state, "releases")
	if err := privateDir(root); err != nil {
		return err
	}
	dir := filepath.Join(root, version)
	path := filepath.Join(dir, ".upgrade.json")
	if err := os.Mkdir(dir, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		var pinned SignedRelease
		if privateDir(dir) != nil || readPrivate(path, &pinned) != nil || pinned != envelope {
			return errors.New("release directory already exists without a matching upgrade pin")
		}
		return nil
	}
	return savePrivate(path, envelope)
}
