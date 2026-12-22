package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
func (a *app) list(ctx context.Context, kind string, args []string) error {
	fs := a.flags(kind)
	wait := fs.Bool("wait", false, "wait for operation outcome")
	if e := parse(fs, args); e != nil {
		return e
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	switch kind {
	case "catalog":
		if fs.NArg() != 0 || *wait {
			return errors.New("catalog accepts no positional arguments or --wait")
		}
		var v protocol.Catalog
		e = c.Do(ctx, "GET", "/v1/catalog", nil, &v, "")
		if e == nil {
			e = a.print(v)
		}
		return e
	case "nodes":
		if fs.NArg() != 0 {
			return errors.New("nodes accepts no positional arguments")
		}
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
		if fs.NArg() != 1 {
			return errors.New("operations accepts one ID")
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
	var fromSnapshot string
	fs.Func("from-snapshot", "restore the workspace from a snapshot ID", func(id string) error {
		if !protocol.ValidID(id) {
			return errors.New("invalid snapshot ID")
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
	wait := fs.Bool("wait", false, "wait for ready")
	idem := fs.String("idempotency-key", "", "stable retry key")
	writable := fs.Bool("writable", false, "allow writes to declared data mounts")
	var mounts stringList
	fs.Var(&mounts, "mount", "repeatable dataset=/data/path; required, read-only by default")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 1 || *node == "" || *runtime == "" || *environment == "" {
		return errors.New("create NAME requires --node, --runtime and --environment")
	}
	var env protocol.Environment
	if e := readJSON(*environment, &env); e != nil {
		return e
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	n, e := resolveNode(ctx, c, *node)
	if e != nil {
		return e
	}
	b := protocol.Sandbox{Name: fs.Arg(0), FromSnapshotID: fromSnapshot, NodeID: n.ID, Runtime: *runtime, Environment: env, Resources: protocol.Resources{VCPU: *cpu, MemoryMiB: *memory, DiskGiB: *disk}, TrustedLab: *trusted}
	for _, v := range mounts {
		parts := strings.SplitN(v, "=", 2)
		if len(parts) != 2 {
			return errors.New("mount must be dataset=/data/path")
		}
		b.Mounts = append(b.Mounts, protocol.Mount{Dataset: parts[0], Target: parts[1], Required: true, ReadOnly: !*writable})
	}
	if *idem == "" {
		*idem = protocol.NewID("request")
	}
	var op protocol.Operation
	if e = c.Do(ctx, "POST", "/v1/sandboxes", b, &op, *idem); e != nil {
		return fmt.Errorf("create request %s: %w", *idem, e)
	}
	if *wait {
		op, e = waitOperation(ctx, c, op.ID)
	}
	_ = a.print(op)
	return e
}
func (a *app) action(ctx context.Context, action string, args []string) error {
	fs := a.flags(action)
	wait := fs.Bool("wait", false, "wait for outcome")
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
	if fs.NArg() != 1 {
		return fmt.Errorf("%s requires sandbox name or ID", action)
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
	request := protocol.ActionRequest{Action: action}
	if action == "resize" {
		if err := sizing.Validate(b.Runtime); err != nil {
			return err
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
				if *wait {
					op, e = waitOperation(ctx, c, op.ID)
				}
				_ = a.print(op)
				return e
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
	if *wait {
		op, e = waitOperation(ctx, c, op.ID)
	}
	_ = a.print(op)
	return e
}
func (a *app) resources(ctx context.Context, kind string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s requires add/create/list/revoke", kind)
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
			return errors.New("service add SANDBOX NAME --port PORT")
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
				return errors.New("link revoke ID")
			}
			var v any
			if e = c.Do(ctx, "POST", "/v1/revocations", map[string]string{"kind": "link", "id": fs.Arg(0)}, &v, ""); e != nil {
				return e
			}
			return a.print(v)
		}
		if verb != "create" || fs.NArg() != 3 || *port < 1024 {
			return errors.New("link create SOURCE TARGET SERVICE --port PORT (>=1024)")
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
		if verb != "add" || *file == "" {
			return errors.New("storage add --file PROFILE.json")
		}
		var p protocol.StorageProfile
		if e = readJSON(*file, &p); e != nil {
			return e
		}
		var result protocol.StorageProfile
		if e = c.Do(ctx, "POST", "/v1/storage-profiles", p, &result, ""); e != nil {
			return e
		}
		return a.print(result)
	}
	return errors.New("unsupported resource command")
}
func (a *app) revoke(ctx context.Context, args []string) error {
	fs := a.flags("revoke")
	kind := fs.String("kind", "", "node, member, grant or link")
	id := fs.String("id", "", "resource ID")
	if e := parse(fs, args); e != nil {
		return e
	}
	if *kind == "" || *id == "" {
		return errors.New("revoke requires --kind and --id")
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
