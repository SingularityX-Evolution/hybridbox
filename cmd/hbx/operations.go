package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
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

func readStorageProfileJSON(path string, p *protocol.StorageProfile) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return fmt.Errorf("invalid storage profile JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("invalid storage profile JSON")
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
	trusted := fs.Bool("trusted-lab", false, "explicit trusted experiment without verified isolation")
	wait := bindWait(fs, true)
	envID := fs.String("env-id", "", "advertised environment ID or image digest")
	idem := fs.String("idempotency-key", "", "stable retry key")
	writable := fs.Bool("writable", false, "allow writes to declared data mounts")
	var mounts, storageMounts stringList
	fs.Var(&mounts, "mount", "repeatable dataset=/data/name; required, read-only by default")
	fs.Var(&storageMounts, "storage", "repeatable PROFILE[=MOUNT_NAME|/data/MOUNT_NAME]")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && !protocol.ValidID(fs.Arg(0)) || *environment != "" && *envID != "" || wait.timeout <= 0 || *cpu < 1 || *memory < 256 || *disk < 1 {
		return usageError("create [NAME] [--env-id ID | --environment FILE] requires a valid name, resources and positive timeout")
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
	if volumeID != "" {
		if *runtime != "" && *runtime != "linux-firecracker" {
			return usageError("--volume requires linux-firecracker")
		}
		*runtime = "linux-firecracker"
	}
	n, e := placementNode(ctx, c, cfg.Project, *node, *runtime, env.Arch, *trusted, volumeID != "")
	if e != nil {
		return e
	}
	if *environment == "" {
		env, e = advertised(n, *envID)
		if e != nil {
			return e
		}
	}
	if *runtime == "" {
		names := runtimes(n, env.Arch, *trusted)
		if len(names) != 1 {
			return usageError("cannot infer a unique available runtime; check hbx catalog and pass --runtime")
		}
		*runtime = names[0]
	}
	b := protocol.CreateSandboxRequest{VolumeID: volumeID, Name: name, FromSnapshotID: fromSnapshot, NodeID: n.ID, Runtime: *runtime, Environment: env, Resources: protocol.Resources{VCPU: *cpu, MemoryMiB: *memory, DiskGiB: *disk}, TrustedLab: *trusted}
	mountTargets := map[string]bool{}
	addMount := func(dataset, target string) error {
		if !protocol.ValidID(dataset) || protocol.ValidateStorageMountTarget(target) != nil || mountTargets[target] {
			return usageError("storage mounts require a valid profile and unique /data/<mount_name> target")
		}
		mountTargets[target] = true
		b.Mounts = append(b.Mounts, protocol.Mount{Dataset: dataset, Target: target, Required: true, ReadOnly: !*writable})
		return nil
	}
	for _, v := range mounts {
		parts := strings.SplitN(v, "=", 2)
		if len(parts) != 2 {
			return usageError("mount must be dataset=/data/name")
		}
		if err := addMount(parts[0], parts[1]); err != nil {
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
		if err := addMount(parts[0], target); err != nil {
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
	if wait.wait && !wait.skip {
		a.waitProgress("allocating sandbox %s", name)
	}
	var op protocol.Operation
	if e = c.Do(ctx, "POST", "/v1/sandboxes", b, &op, *idem); e != nil {
		return fmt.Errorf("create request %s: %w", *idem, e)
	}
	if wait.wait && !wait.skip {
		return a.waitCreate(ctx, c, op, name, wait.timeout)
	}
	return a.print(op)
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
	file := fs.String("file", "", "storage profile JSON")
	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	endpoint := map[string]string{"service": "services", "link": "links", "storage": "storage-profiles"}[kind]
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
	case "storage":
		switch verb {
		case "get", "delete":
			if fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) || *file != "" {
				return usageError("storage " + verb + " ID")
			}
			method := "GET"
			if verb == "delete" {
				method = "DELETE"
			}
			var result any
			if e = c.Do(ctx, method, "/v1/storage-profiles/"+fs.Arg(0), nil, &result, ""); e != nil {
				return e
			}
			return a.print(result)
		case "add", "create":
			if *file == "" || fs.NArg() != 0 {
				return usageError("storage add|create --file PROFILE.json")
			}
			var p protocol.StorageProfile
			if e = readStorageProfileJSON(*file, &p); e != nil {
				return e
			}
			var result protocol.StorageProfile
			if e = c.Do(ctx, "POST", "/v1/storage-profiles", p, &result, ""); e != nil {
				return e
			}
			return a.print(result)
		default:
			return usageError("storage add|create --file PROFILE.json | storage list | storage get ID | storage delete ID")
		}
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
