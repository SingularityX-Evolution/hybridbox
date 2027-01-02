//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/tailcfg"
)

func privateFile(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	return e
}
func (a *app) node(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "rollback" {
		return a.rollback(ctx, true, args)
	}
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return a.list(ctx, "nodes", args[1:])
		case "warm-pool":
			return warmStatus(a, ctx, args[1:])
		case "panic-stop", "drain":
			return a.nodeEmergency(ctx, args[0], args[1:])
		case "connect":
			return a.nodeConnect(ctx, args[1:])
		case "status":
			return a.nodeStatus(ctx, args[1:], false)
		case "doctor":
			return a.nodeStatus(ctx, args[1:], true)
		case "service":
			return a.nodeService(ctx, args[1:])
		}
	}
	if len(args) == 0 {
		return errors.New("node requires connect, status, doctor, service, warm-pool status, panic-stop, drain, enrollment create or join")
	}
	if args[0] == "enrollment" && len(args) > 1 && args[1] == "create" {
		fs := a.flags("node enrollment create")
		project := fs.String("project", "", "project")
		ttl := fs.Duration("ttl", 10*time.Minute, "enrollment lifetime")
		owner := fs.String("owner", "", "registered member subject; defaults to issuer")
		if e := parse(fs, args[2:]); e != nil {
			return e
		}
		if *ttl < time.Second || *ttl > time.Hour {
			return errors.New("enrollment lifetime must be between one second and one hour")
		}
		c, cfg, e := a.open()
		if e != nil {
			return e
		}
		defer c.Close()
		if *project == "" {
			*project = cfg.Project
		}
		var out any
		if e = c.Do(ctx, "POST", "/v1/enrollments", map[string]any{"project": *project, "ttl_seconds": int(ttl.Seconds()), "owner": *owner}, &out, ""); e != nil {
			return e
		}
		return a.print(out)
	}
	if args[0] != "join" {
		return errors.New("node requires connect, status, doctor, service, warm-pool status, panic-stop, drain, enrollment create or join")
	}
	fs := a.flags("node join")
	stdin := fs.Bool("token-stdin", false, "read the one-use enrollment token from stdin")
	name := fs.String("name", "", "node name")
	state := fs.String("state", ".hbx/node", "new device state directory")
	server := fs.String("url", "", "control HTTPS origin; overrides client config")
	ca := fs.String("ca", "", "pinned CA file; overrides client config")
	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	if !*stdin || !protocol.ValidID(*name) {
		return errors.New("node join requires --token-stdin and --name")
	}
	cfg, e := a.loadConfig()
	if e != nil && (*server == "" || *ca == "") {
		return e
	}
	if *server != "" {
		cfg.URL = *server
	}
	if *ca != "" {
		cfg.CAFile = *ca
	}
	cfg.Token, cfg.RefreshToken = "", ""
	cfg.NodeID = ""
	cfg.CertFile = ""
	cfg.KeyFile = ""
	c, e := client.NewCLI(cfg, version)
	if e != nil {
		return e
	}
	defer c.Close()
	raw, e := io.ReadAll(io.LimitReader(a.in, 4097))
	if e != nil {
		return e
	}
	token := strings.TrimSpace(string(raw))
	if len(raw) > 4096 || len(token) < 32 {
		return errors.New("invalid enrollment token input")
	}
	dir, e := filepath.Abs(*state)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if _, e = os.Lstat(filepath.Join(dir, "node.json")); e == nil {
		return errors.New("node state already enrolled; use existing identity")
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return e
	}
	keyPath := filepath.Join(dir, "device-key.pem")
	if e = privateFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); e != nil {
		return errors.New("node identity key already exists or cannot be written; preserve existing state")
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		return e
	}
	var enrolled protocol.EnrollmentResponse
	e = c.Do(ctx, "POST", "/v1/nodes/enroll", protocol.EnrollmentRequest{Name: *name, Token: token, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}, &enrolled, "")
	if e != nil {
		return e
	}
	if e = privateFile(filepath.Join(dir, "ca.pem"), []byte(enrolled.CA)); e != nil {
		return e
	}
	if e = privateFile(filepath.Join(dir, "device.pem"), []byte(enrolled.Certificate)); e != nil {
		return e
	}
	cfg.NodeID = enrolled.Node.ID
	cfg.Project = enrolled.Node.Project
	cfg.CAFile = filepath.Join(dir, "ca.pem")
	cfg.CertFile = filepath.Join(dir, "device.pem")
	cfg.KeyFile = keyPath
	if e = client.Save(filepath.Join(dir, "node.json"), cfg); e != nil {
		return e
	}
	if e = privateFile(filepath.Join(dir, "grant-public-key"), []byte(enrolled.GrantPublicKey)); e != nil {
		return e
	}
	return a.print(map[string]string{"node_id": cfg.NodeID, "config": filepath.Join(dir, "node.json"), "project": cfg.Project})
}
func (a *app) agent(ctx context.Context, args []string) error {
	var supervised []string
	cfg, err := a.parseAgent(args, &supervised)
	if err != nil {
		return err
	}
	if supervised != nil {
		return a.updateV2(ctx, updateOptions{agent: true, watchdog: true}, supervised)
	}
	if nonce := os.Getenv(childNonce); nonce != "" {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cfg.Supervisor, err = a.agentSupervisor(ctx, cancel, nonce)
		if err != nil {
			return err
		}
		return agent.Run(ctx, cfg)
	}
	return agent.Run(ctx, cfg)
}

func (a *app) agentConfig(args []string) (agent.Config, error) {
	return a.parseAgent(args, nil)
}
func (a *app) parseAgent(args []string, supervised *[]string) (agent.Config, error) {
	fs := a.flags("agent")
	volumeCache := volumeCacheFlags(fs)
	replicaFlags := bindReplicaFlags(fs)
	volumeInterval := fs.Duration("bds-wal-upload-interval", 1500*time.Millisecond, "background BDS log upload interval (zero disables)")
	segmentBytes := fs.Int("bds-wal-segment-bytes", 2<<20, "maximum encoded BDS recovery object size (1 to 4 MiB)")
	segmentLimit := fs.Int("bds-wal-segment-limit", bds.MaxRecoverySegments, "consolidate after this many recovery objects")
	classicRoots := fs.Bool("bds-classic-roots", false, "write BDSIDX01 roots for older readers")
	supervise := fs.Bool("supervise", false, "supervise the enrolled user agent")
	a.updateGlobals(fs)
	updateMode := fs.String("update-mode", os.Getenv("HBX_UPDATE_MODE"), "local preference: off, notify, security-only or auto-minor")
	delegated := fs.Bool("delegate-updates", os.Getenv("HBX_DELEGATE_UPDATES") == "1", "explicitly delegate project node updates (default preference security-only)")
	warmConfig := fs.String("warm-pool-config", "", "node warm pool bucket array JSON file")
	cowMode := fs.String("cow-mode", "", "auto, overlay-ro, reflink or copy")

	helper := fs.String("helper", "", "verified guest helper binary")
	juice := fs.String("juicefs", "", "optional official JuiceFS 1.3.1 archive (pinned SHA256)")
	pluginDir := fs.String("storage-plugin-dir", "", "administrator-staged FUSE plugin directory")
	runtimeState := fs.String("runtime-state", "", "short runtime state path")
	secrets := fs.String("secrets", "", "node secret directory")
	envs := fs.String("environments", "", "allowed environment manifests JSON array")
	sourceEnvs := fs.String("source-environments", "", "signed public environment recipes matching local images")
	limitsFile := fs.String("limits-file", "", "private installation-wide resource limits JSON")
	endpoints := fs.String("storage-endpoints", "", "administrator-approved profile-to-endpoint JSON map")
	hostStorage := fs.String("host-storage", "", "private node-owned read-only host dataset policy JSON")
	egressPolicy := fs.String("egress-policy", "", "private controlled HTTP/HTTPS egress policy JSON")
	vsock := fs.String("vsock-endpoints", "", "private Mac host endpoint key to Unix socket map")
	maxVMs := fs.Int("max-vms", 0, "concurrent VMs (0 uses platform default, Mac 2, maximum 1024). Positive values conflict with --unlimited-vms and --limits-file")
	maxDisk := fs.Int("max-disk-gib", 0, "total node disk budget in GiB (0 uses platform default, Mac 20, maximum 1048576). Positive values conflict with --limits-file")
	vmCPU := fs.Int("max-vcpu-per-vm", 0, "per-VM vCPU cap; zero uses node default")
	vmMem := fs.Int("max-memory-mib-per-vm", 0, "per-VM memory cap; zero uses node default")
	vmDisk := fs.Int("max-disk-gib-per-vm", 0, "per-VM disk cap; zero uses node default")
	hostHelper := fs.String("host-helper", "", "privileged Firecracker host helper binary")
	lima := fs.String("lima", "", "Lima 2.2.1 executable")
	vzNBD := fs.String("lima-vz-nbd", "", "Lima 2.2.1 with Hybridbox VZ NBD support for managed starts (defaults to --lima)")
	unlimitedVMs := fs.Bool("unlimited-vms", false, "raise the unmanaged Mac VM cap to 1024, retaining disk, per-VM and isolation checks")
	relay := fs.String("relay-json", "", "DERP region JSON file")
	derpMap := fs.String("derp-map", "", "explicit DERP map URL")
	lab := fs.Bool("allow-trusted-lab", false, "allow explicitly unisolated lab sandboxes")
	poll := fs.Duration("poll", 10*time.Second, "control synchronization interval")
	if e := parse(fs, args); e != nil {
		return agent.Config{}, e
	}
	if *cowMode != "" && !protocol.ValidCoWMode(protocol.CoWMode(*cowMode)) {
		return agent.Config{}, errors.New("invalid --cow-mode")
	}
	switch {
	case *volumeInterval < 0 || *segmentBytes < 1<<20 || *segmentBytes > 4<<20 || *segmentLimit < 1 || *segmentLimit > bds.MaxRecoverySegments:
		return agent.Config{}, usageError("invalid BDS recovery interval, segment size or segment limit")
	case *maxVMs < 0 || *maxVMs > 1024:
		return agent.Config{}, usageError("--max-vms must be between 0 and 1024")
	case *maxDisk < 0 || *maxDisk > 1024*1024:
		return agent.Config{}, usageError("--max-disk-gib must be between 0 and 1048576")
	case *maxVMs > 0 && *unlimitedVMs:
		return agent.Config{}, usageError("--max-vms cannot be combined with --unlimited-vms")
	case *limitsFile != "" && (*maxVMs > 0 || *maxDisk > 0):
		return agent.Config{}, usageError("positive --max-vms or --max-disk-gib cannot be combined with --limits-file")
	case *maxDisk > 0 && *vmDisk > *maxDisk:
		return agent.Config{}, usageError("--max-disk-gib-per-vm cannot exceed --max-disk-gib")
	}
	if fs.NArg() != 0 {
		return agent.Config{}, usageError("unexpected agent arguments")
	}
	replica, err := replicaFlags.client()
	if err != nil {
		return agent.Config{}, err
	}
	if *supervise {
		if supervised == nil || os.Getenv(childNonce) != "" {
			return agent.Config{}, usageError("nested supervision denied")
		}
		*supervised = append([]string{}, daemonOptions(fs)...)
		return agent.Config{}, nil
	}
	cfg, e := agent.LoadConfig(a.config)
	if e != nil {
		return agent.Config{}, e
	}
	cfg.Build = component.RuntimeBuild(version, "component_status_v1", "ssh_access_v1", "revocation_events", "listening_ports")
	cfg.UpdateMode, cfg.DelegateUpdates = component.Mode(*updateMode), *delegated
	cfg.WarmPoolConfig, cfg.CoWMode = *warmConfig, protocol.CoWMode(*cowMode)
	cfg.HelperPath = *helper
	cfg.JuiceFSPath = *juice
	cfg.StoragePluginDir = *pluginDir
	if *runtimeState != "" {
		cfg.RuntimeStateDir = *runtimeState
	}
	cfg.SecretDir = *secrets
	cfg.EnvironmentFile = *envs
	cfg.SourceEnvironmentFile = *sourceEnvs
	cfg.LimitsFile = *limitsFile
	cfg.StorageEndpointsFile = *endpoints
	cfg.HostStorageFile = *hostStorage
	cfg.Volumes = agent.VolumeSettings{Replica: replica, Cache: *volumeCache, UploadInterval: volumeInterval, SegmentBytes: *segmentBytes, SegmentLimit: *segmentLimit, ClassicRoots: *classicRoots}
	cfg.EgressPolicyFile = *egressPolicy
	cfg.VsockEndpointsFile = *vsock
	cfg.VMLimits = protocol.VMLimits{MaxVCPUPerVM: *vmCPU, MaxMemoryMiBPerVM: *vmMem, MaxDiskGiBPerVM: *vmDisk}
	cfg.HostHelperPath = *hostHelper
	cfg.LimaBinary, cfg.LimaVZNBD = *lima, *vzNBD
	cfg.MaxVMs, cfg.MaxDiskGiB = *maxVMs, *maxDisk
	cfg.UnlimitedVMs = *unlimitedVMs
	cfg.DERPMapURL = *derpMap
	cfg.PollInterval = *poll
	cfg.AllowTrustedLab = *lab
	if *relay != "" {
		var region tailcfg.DERPRegion
		if e = readJSON(*relay, &region); e != nil {
			return agent.Config{}, e
		}
		cfg.DERPRegion = &region
	}
	return cfg, nil
}
