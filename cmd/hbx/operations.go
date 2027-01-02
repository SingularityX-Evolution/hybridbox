package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
func readJSON(path string, v any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if e = json.Unmarshal(b, v); e != nil {
		return fmt.Errorf("invalid JSON file %s", path)
	}
	return nil
}

func (a *app) list(ctx context.Context, kind string, args []string) error {
	fs := a.flags(kind)
	wait := fs.Bool("wait", false, "wait for operation outcome")
	if e := parse(fs, args); e != nil {
		return e
	}
	if (kind == "list" || kind == "nodes" || kind == "catalog") && (fs.NArg() != 0 || *wait) {
		return usageError(kind + " takes no positional arguments or --wait")
	}
	if kind == "operations" && (fs.NArg() > 1 || fs.NArg() == 1 && !protocol.ValidID(fs.Arg(0)) || *wait && fs.NArg() == 0) {
		return usageError("operations [ID] requires a valid ID to wait")
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	switch kind {
	case "catalog":
		var v protocol.Catalog
		e = c.Do(ctx, "GET", "/v1/catalog", nil, &v, "")
		if e == nil {
			e = a.print(v)
		}
		return e
	case "nodes":
		var v []protocol.Node
		e = c.Do(ctx, "GET", "/v1/nodes", nil, &v, "")
		if e == nil {
			e = a.print(v)
		}
		return e
	case "list":
		var v []protocol.Sandbox
		e = c.Do(ctx, "GET", "/v1/sandboxes", nil, &v, "")
		if e == nil {
			e = a.print(v)
		}
		return e
	case "operations":
		if fs.NArg() == 0 {
			var v []protocol.Operation
			e = c.Do(ctx, "GET", "/v1/operations", nil, &v, "")
			if e == nil {
				e = a.print(v)
			}
			return e
		}
		var op protocol.Operation
		if *wait {
			op, e = waitOperation(ctx, c, fs.Arg(0))
		} else {
			e = c.Do(ctx, "GET", "/v1/operations/"+fs.Arg(0), nil, &op, "")
		}
		if op.ID != "" {
			_ = a.print(op)
		}
		return e
	}
	return nil
}
func (a *app) create(ctx context.Context, args []string) error {
	fs := a.flags("create")
	mode := fs.String("egress", "", "creator, clash, relay, offline or administrator host")
	exitNode := fs.String("egress-node", "", "daemon ID or auto")
	file := fs.String("clash-file", "", "private 0600 file with one proxy URL")
	profile := fs.String("egress-profile", "", "sealed relay profile ID")
	policyName := fs.String("work-disk-policy", "", "ephemeral for a leased local workspace")
	ttl := fs.Int64("lease-ttl-seconds", 0, "initial lifetime of an ephemeral workspace")
	bds := fs.Bool("bds", false, "create and attach a Block Device Service volume sized to --disk GiB")
	var durability protocol.DurabilityMode
	bindDurability(fs, &durability)
	var volumeID string
	fs.Func("volume", "attach a Block Device Service volume ID", func(id string) error {
		if volumeID != "" || !protocol.ValidVolumeID(id) {
			return usageError("specify one valid volume ID")
		}
		volumeID = id
		return nil
	})
	var fromSnapshot string
	fs.Func("from-snapshot", "restore the workspace from a snapshot ID", func(id string) error {
		if !protocol.ValidID(id) {
			return usageError("invalid snapshot ID")
		}
		fromSnapshot = id
		return nil
	})
	node := fs.String("node", "", "node ID or name")
	runtime := fs.String("runtime", "", "mac-vz or linux-firecracker")
	environment := fs.String("environment", "", "environment manifest JSON file")
	cpu := fs.Int("cpu", 2, "vCPU count")
	memory := fs.Int("memory", 2048, "memory MiB")
	disk := fs.Int("disk", 4, "work disk GiB")
	tools := fs.Bool("toolchains", false, "attach the node-approved read-only language toolchains")
	trusted := fs.Bool("trusted-lab", false, "explicit trusted experiment without verified isolation")
	wait := bindWait(fs, true)
	envID := fs.String("env-id", "", "advertised environment ID or image digest")
	idem := fs.String("idempotency-key", "", "stable retry key")
	writable := fs.Bool("writable", false, "allow writes to declared data mounts")
	var mounts, storageMounts stringList
	tier := fs.String("security-tier", "", "sandbox security tier (s0, s1 or s2)")
	fs.Var(&mounts, "mount", "repeatable ID[:/data/name][:ro|:rw][:optional] or legacy ID=/data/name")
	fs.Var(&storageMounts, "storage", "repeatable PROFILE[=MOUNT_NAME|/data/MOUNT_NAME]")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && !protocol.ValidID(fs.Arg(0)) || *environment != "" && *envID != "" || wait.timeout <= 0 || *cpu < 1 || *memory < 256 || *disk < 1 {
		return usageError("create [NAME] [--env-id ID | --environment FILE] requires a valid name, resources and positive timeout")
	}
	if *policyName != "" || *ttl != 0 {
		if *policyName != protocol.Ephemeral || *ttl <= 0 || *bds || volumeID != "" || durability != "" || fromSnapshot != "" || len(mounts)+len(storageMounts) != 0 || *runtime != "" && *runtime != "mac-vz" {
			return &client.Error{Status: 400, Code: "invalid_work_disk_policy", Message: "ephemeral requires mac-vz, a positive lease TTL and no persistent volume, snapshot or mount"}
		}
		*runtime = "mac-vz"
	}
	if !*bds && durability != "" {
		return usageError("--durability requires --bds when creating a sandbox")
	}
	if *bds && volumeID != "" {
		return usageError("choose --bds or --volume")
	}
	if *bds && *idem != "" {
		return usageError("--bds cannot be combined with --idempotency-key; create the volume first with hbx volume create and retry with --volume")
	}
	if *bds && *disk > 1024 {
		return usageError("--bds requires --disk between 1 and 1024 GiB")
	}
	if *mode == "" {
		return usageError("choose --egress creator (hbx daemon), clash (proxy URL), relay or offline")
	}
	name := fs.Arg(0)
	if name == "" {
		name = protocol.NewID("sbx")[:14]
	}
	var env protocol.Environment
	if *environment != "" {
		if err := readJSON(*environment, &env); err != nil {
			return &cliError{2, err}
		}
	}
	c, cfg, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	useVolume := volumeID != "" || *bds
	if useVolume && *runtime != "" && !protocol.VolumeRuntime(*runtime) {
		return usageError("--bds and --volume require mac-vz or linux-firecracker")
	}
	n, e := placementNode(ctx, c, cfg.Project, *node, *runtime, env.Arch, *trusted, useVolume)
	if e != nil {
		return e
	}
	if *bds && n.OwnerKind != "project" {
		return usageError("--bds requires a project-managed node (owner_kind=project)")
	}
	if *environment == "" {
		env, e = advertised(n, *envID)
		if e != nil {
			return e
		}
	}
	if *runtime == "" {
		names := eligibleRuntimes(n, env.Arch, *trusted, useVolume)
		if len(names) != 1 {
			return usageError("cannot infer a unique available runtime; check hbx catalog and pass --runtime")
		}
		*runtime = names[0]
	} else if *bds && !slices.Contains(eligibleRuntimes(n, env.Arch, *trusted, true), *runtime) {
		return usageError("selected node and runtime do not report BDS volume support")
	}
	if durability == protocol.ReplicatedWAL && !slices.ContainsFunc(n.Capabilities, func(c protocol.Capability) bool {
		return c.BDS && c.BDSReplica && c.Runtime == *runtime && c.Arch == env.Arch && c.Available && (c.NetworkIsolation || *trusted)
	}) {
		return usageError("selected node and runtime do not report replicated_wal support")
	}
	b := protocol.CreateSandboxRequest{WorkDiskPolicy: *policyName, LeaseTTLSeconds: *ttl, Toolchains: *tools, SecurityTier: *tier, VolumeID: volumeID, Name: name, FromSnapshotID: fromSnapshot, NodeID: n.ID, Runtime: *runtime, Environment: env, Resources: protocol.Resources{VCPU: *cpu, MemoryMiB: *memory, DiskGiB: *disk}, TrustedLab: *trusted}
	mountTargets := map[string]bool{}
	addMount := func(m protocol.Mount) error {
		if !protocol.ValidID(m.Dataset) || protocol.ValidateStorageMountTarget(m.Target) != nil || mountTargets[m.Target] {
			return usageError("storage mounts require a valid profile and unique /data/<mount_name> target")
		}
		mountTargets[m.Target] = true
		b.Mounts = append(b.Mounts, m)
		return nil
	}
	for _, v := range mounts {
		m, err := parseStorageMount(v, *writable)
		if err != nil {
			return err
		}
		if err := addMount(m); err != nil {
			return err
		}
	}
	for _, v := range storageMounts {
		parts := strings.SplitN(v, "=", 2)
		if !protocol.ValidID(parts[0]) {
			return usageError("storage must be PROFILE[=MOUNT_NAME|/data/MOUNT_NAME]")
		}
		target := "/data/" + parts[0]
		if len(parts) == 2 {
			target = parts[1]
			if !strings.HasPrefix(target, "/data/") {
				target = "/data/" + target
			}
		}
		if err := addMount(protocol.Mount{Dataset: parts[0], Target: target, Required: true, ReadOnly: !*writable}); err != nil {
			return err
		}
	}
	if *idem == "" {
		*idem = protocol.NewID("request")
	}
	policy, e := a.choice(ctx, c, *mode, *exitNode, *file, *profile, *idem)
	if e != nil {
		return e
	}
	b.NetworkPolicy = policy
	var createdVolumeID string
	if *bds {
		prefix := name
		if len(prefix)+4 > 63 {
			prefix = strings.TrimRight(prefix[:59], "-")
		}
		if prefix == "" {
			prefix = "vol"
		}
		vol, err := c.CreateVolume(ctx, protocol.VolumeCreateRequest{
			Name: prefix + "-vol", Durability: durability,
			SizeBytes: uint64(*disk) << 30,
		})
		if err != nil {
			return err
		}
		if !protocol.ValidVolumeID(vol.ID) {
			return fmt.Errorf("volume create returned invalid ID %q", vol.ID)
		}
		createdVolumeID = vol.ID
		b.VolumeID = vol.ID
	}
	if wait.wait && !wait.skip {
		a.waitProgress("allocating sandbox %s", name)
	}
	created, e := c.CreateSandbox(ctx, b, *idem)
	if e != nil {
		err := fmt.Errorf("create request %s: %w", *idem, e)
		if createdVolumeID != "" {
			var apiErr *client.Error
			definite := errors.As(e, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500
			return &volumeAttachedError{volumeID: createdVolumeID, definiteReject: definite, err: err}
		}
		return err
	}
	if wait.wait && !wait.skip {
		if err := a.waitCreate(ctx, c, created, name, wait.timeout); err != nil {
			if createdVolumeID != "" {
				return &volumeAttachedError{volumeID: createdVolumeID, operationID: created.ID, definiteReject: false, err: err}
			}
			return err
		}
		return nil
	}
	if *policyName == protocol.Ephemeral {
		return a.print(created)
	}
	return a.print(created.Operation)
}
func (a *app) action(ctx context.Context, action string, args []string) error {
	fs := a.flags(action)
	wait := bindWait(fs, action == "start" || action == "stop" || action == "delete")
	var yes *bool
	if action == "delete" {
		yes = bindYes(fs)
	}
	revision := fs.Int64("revision", 0, "expected revision; defaults to current observed catalog")
	idem := fs.String("idempotency-key", "", "stable retry key")
	var sizing protocol.VMSizing
	if action == "resize" {
		fs.IntVar(&sizing.VCPU, "cpu", 0, "vCPU count")
		fs.IntVar(&sizing.MemoryMiB, "memory", 0, "memory MiB")
	}
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 1 || wait.timeout <= 0 {
		return usageError(action + " requires sandbox name or ID and a positive timeout")
	}
	if yes != nil {
		if err := a.canPrompt(*yes); err != nil {
			return err
		}
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	b, e := resolveSandbox(ctx, c, fs.Arg(0))
	if e != nil {
		return e
	}
	if yes != nil && !*yes {
		if err := a.confirm("sandbox", b.Name, b.ID); err != nil {
			return err
		}
	}
	request := protocol.ActionRequest{Action: action}
	if action == "resize" {
		if err := sizing.Validate(b.Runtime); err != nil {
			return &cliError{2, err}
		}
		request.Resize = &sizing
	}
	if *idem != "" {
		var identity protocol.IdentityInfo
		if e = c.Do(ctx, "GET", "/v1/identity", nil, &identity, ""); e != nil {
			return e
		}
		var previous []protocol.Operation
		if e = c.Do(ctx, "GET", "/v1/operations", nil, &previous, ""); e != nil {
			return e
		}
		wireAction := action
		if wireAction == "delete" {
			wireAction = "delete-compute"
		}
		for _, op := range previous {
			if op.Actor == identity.Subject && op.IdempotencyKey == *idem && op.SandboxID == b.ID && op.Action != "create" {
				if op.Action != wireAction || (*revision != 0 && op.ExpectedRevision != *revision+1) ||
					(action == "resize" && (op.Resize == nil || *op.Resize != sizing)) {
					return &client.Error{Status: 409, Code: "idempotency_conflict", Message: "idempotency key was used for a different lifecycle request"}
				}
				return a.finishOperation(ctx, c, op, wait)
			}
		}
	}
	if *revision == 0 {
		*revision = b.Revision
	}
	if *idem == "" {
		*idem = protocol.NewID("request")
	}
	if action == "delete" {
		request.Action = "delete-compute"
	}
	request.ExpectedRevision = *revision
	var op protocol.Operation
	e = c.Do(ctx, "POST", "/v1/sandboxes/"+b.ID+"/actions", request, &op, *idem)
	if e != nil {
		return fmt.Errorf("action request %s: %w", *idem, e)
	}
	return a.finishOperation(ctx, c, op, wait)
}
func (a *app) resources(ctx context.Context, kind string, args []string) error {
	if len(args) == 0 {
		return usagef("%s requires add/create/list/revoke", kind)
	}
	verb := args[0]
	fs := a.flags(kind + " " + verb)
	port := fs.Int("port", 0, "service port or source loopback port")

	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	endpoint := map[string]string{"service": "services", "link": "links"}[kind]
	if verb == "list" {
		var v any
		if e = c.Do(ctx, "GET", "/v1/"+endpoint, nil, &v, ""); e != nil {
			return e
		}
		return a.print(v)
	}
	switch kind {
	case "service":
		if verb != "add" || fs.NArg() != 2 || *port < 1 {
			return usageError("service add SANDBOX NAME --port PORT")
		}
		b, e := resolveSandbox(ctx, c, fs.Arg(0))
		if e != nil {
			return e
		}
		v := protocol.Service{SandboxID: b.ID, Name: fs.Arg(1), Port: *port}
		var result protocol.Service
		if e = c.Do(ctx, "POST", "/v1/services", v, &result, ""); e != nil {
			return e
		}
		return a.print(result)
	case "link":
		if verb == "revoke" {
			if fs.NArg() != 1 {
				return usageError("link revoke ID")
			}
			var v any
			if e = c.Do(ctx, "POST", "/v1/revocations", map[string]string{"kind": "link", "id": fs.Arg(0)}, &v, ""); e != nil {
				return e
			}
			return a.print(v)
		}
		if verb != "create" || fs.NArg() != 3 || *port < 1024 {
			return usageError("link create SOURCE TARGET SERVICE --port PORT (>=1024)")
		}
		src, e := resolveSandbox(ctx, c, fs.Arg(0))
		if e != nil {
			return e
		}
		dst, e := resolveSandbox(ctx, c, fs.Arg(1))
		if e != nil {
			return e
		}
		svc, e := resolveService(ctx, c, dst.ID, fs.Arg(2))
		if e != nil {
			return e
		}
		v := protocol.Link{SourceSandboxID: src.ID, TargetSandboxID: dst.ID, ServiceID: svc.ID, ListenPort: *port}
		var result protocol.Link
		if e = c.Do(ctx, "POST", "/v1/links", v, &result, ""); e != nil {
			return e
		}
		return a.print(result)

	}
	return usageError("unsupported resource command")
}
func (a *app) revoke(ctx context.Context, args []string) error {
	fs := a.flags("revoke")
	kind := fs.String("kind", "", "node, member, grant or link")
	id := fs.String("id", "", "resource ID")
	if e := parse(fs, args); e != nil {
		return e
	}
	if *kind == "" || *id == "" {
		return usageError("revoke requires --kind and --id")
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	var out any
	if e = c.Do(ctx, "POST", "/v1/revocations", map[string]string{"kind": *kind, "id": *id}, &out, ""); e != nil {
		return e
	}
	return a.print(out)
}
