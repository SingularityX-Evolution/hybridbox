package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/mcp"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type mcpOptions struct{ url, ca, project string }

func (o *mcpOptions) bind(fs *flag.FlagSet) {
	fs.StringVar(&o.url, "url", o.url, "control HTTPS origin")
	fs.StringVar(&o.ca, "ca", o.ca, "pinned control CA file")
	fs.StringVar(&o.project, "project", o.project, "active project ID")
}

func (a *app) mcp(ctx context.Context, args []string, opts mcpOptions) error {
	fs := a.flags("mcp")
	opts.bind(fs)
	fs.Usage = func() {
		fmt.Fprintln(a.out, `hbx [--config FILE] mcp [--url URL] [--ca FILE] [--project ID]
Serve MCP over stdio. Use a private hbx login (HBX_CONFIG or ~/.hbx/client.json).
Tools can list, create, execute in, snapshot and delete sandboxes, and list ports.
Creation requires an isolated project-owned node and an advertised environment ID
from hbx catalog. Use only organization-controlled nodes for S1 workloads.
Control overrides may precede or follow mcp. Only use trusted control endpoints.`)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError(err.Error())
	}
	if fs.NArg() != 0 {
		return usageError("mcp takes no positional arguments")
	}
	if opts.project != "" && !protocol.ValidID(opts.project) {
		return usageError("invalid --project ID")
	}
	open := func() (*client.Client, error) {
		cfg, err := a.loadConfig()
		if err != nil {
			return nil, errors.New("cannot load private client configuration; run hbx login or set --config")
		}
		if cfg.Token == "" || cfg.KeyFile != "" {
			return nil, errors.New("mcp requires a user login")
		}
		if opts.url != "" {
			cfg.URL = opts.url
		}
		if opts.ca != "" {
			cfg.CAFile = opts.ca
		}
		if opts.project != "" {
			cfg.Project = opts.project
		}
		return client.NewCLI(cfg, version)
	}
	server := mcp.Server{Version: version, Tools: sandboxTools(open)}
	return server.Serve(ctx, a.in, a.out)
}

type toolArgs struct {
	Sandbox, Node, Name, Runtime, Environment, Tier string
	Egress, EgressNode, Profile                     string
	Argv                                            []string
}

type fields map[string]any

func (a *toolArgs) parse(raw json.RawMessage, props fields, required []string) error {
	var input map[string]json.RawMessage
	if json.Unmarshal(raw, &input) != nil {
		return mcp.ErrArguments
	}
	for _, key := range required {
		if _, ok := input[key]; !ok {
			return fmt.Errorf("%w: missing %s", mcp.ErrArguments, key)
		}
	}
	ids := map[string]*string{"egress": &a.Egress, "egress_node_id": &a.EgressNode, "egress_profile_id": &a.Profile, "sandbox_id": &a.Sandbox, "node_id": &a.Node, "name": &a.Name, "environment_id": &a.Environment}
	for key, value := range input {
		if _, ok := props[key]; !ok || string(value) == "null" {
			return fmt.Errorf("%w: unexpected or null field %q", mcp.ErrArguments, key)
		}
		switch key {
		case "argv":
			var argv []*string
			if json.Unmarshal(value, &argv) != nil || len(argv) == 0 {
				return mcp.ErrArguments
			}
			for i, arg := range argv {
				if arg == nil || (i == 0 && *arg == "") || strings.ContainsRune(*arg, 0) {
					return mcp.ErrArguments
				}
				a.Argv = append(a.Argv, *arg)
			}
		case "security_tier":
			if json.Unmarshal(value, &a.Tier) != nil || a.Tier != "s1" {
				return fmt.Errorf("%w: only s1 is supported", mcp.ErrArguments)
			}
		case "runtime":
			if json.Unmarshal(value, &a.Runtime) != nil || (a.Runtime != "linux-firecracker" && a.Runtime != "mac-vz") {
				return mcp.ErrArguments
			}
		default:
			dst := ids[key]
			if dst == nil || json.Unmarshal(value, dst) != nil || !protocol.ValidID(*dst) {
				return fmt.Errorf("%w: invalid %s", mcp.ErrArguments, key)
			}
		}
	}
	return nil
}

func sandboxTools(open func() (*client.Client, error)) []mcp.Tool {
	id := fields{"type": "string", "pattern": "^[a-z][a-z0-9-]{0,62}$"}
	sandbox := fields{"sandbox_id": id}
	tool := func(name, desc string, props fields, required ...string) mcp.Tool {
		schema := fields{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			schema["required"] = required
		}
		return mcp.Tool{Name: "hybridbox_" + name, Description: desc, InputSchema: schema, Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
			args := toolArgs{Tier: "s1", Runtime: "linux-firecracker"}
			if err := args.parse(raw, props, required); err != nil {
				return nil, err
			}
			if name == "create_sandbox" {
				if _, err := args.egressPolicy(); err != nil {
					return nil, err
				}
			}
			c, err := open()
			if err != nil {
				return nil, err
			}
			defer c.Close()
			return args.call(ctx, c, name)
		}}
	}
	return []mcp.Tool{
		tool("list_sandboxes", "List authorized sandbox IDs, names and status in this project.", fields{}),
		tool("create_sandbox", "Request an S1 microVM on an organization-controlled project node. Supply node and environment IDs from hbx catalog. Creator requires egress_node_id. Relay also requires a sealed egress_profile_id.", fields{
			"name": id, "node_id": id, "environment_id": id, "egress": fields{"type": "string", "enum": []string{"creator", "offline", "relay"}}, "egress_node_id": id, "egress_profile_id": id,
			"runtime":       fields{"type": "string", "enum": []string{"linux-firecracker", "mac-vz"}, "default": "linux-firecracker"},
			"security_tier": fields{"type": "string", "enum": []string{"s1"}, "default": "s1"},
		}, "name", "node_id", "environment_id", "egress"),
		tool("exec", "Execute argv in the guest without a shell and return stdout, stderr and exit_code. Never retry an unknown result.", fields{"sandbox_id": id, "argv": fields{"type": "array", "items": fields{"type": "string"}, "minItems": 1}}, "sandbox_id", "argv"),
		tool("create_snapshot", "Request an encrypted Type A workspace snapshot.", fields{"sandbox_id": id, "name": id}, "sandbox_id"),
		tool("delete_sandbox", "Destroy sandbox compute at its current revision. This operation is destructive.", sandbox, "sandbox_id"),
		tool("list_ports", "List discovered guest listeners with local forwarding and web preview hints. Does not open ports.", sandbox, "sandbox_id"),
	}
}

func (a toolArgs) call(ctx context.Context, c *client.Client, name string) (any, error) {
	switch name {
	case "list_sandboxes":
		var all []protocol.Sandbox
		if err := c.Do(ctx, "GET", "/v1/sandboxes", nil, &all, ""); err != nil {
			return nil, err
		}
		rows := make([]map[string]string, 0, len(all))
		for _, b := range all {
			rows = append(rows, map[string]string{"id": b.ID, "name": b.Name, "node_id": b.NodeID, "runtime": b.Runtime, "observed": b.Observed, "readiness": b.Readiness})
		}
		return rows, nil
	case "create_sandbox":
		return a.create(ctx, c)
	case "create_snapshot":
		return c.CreateSnapshot(ctx, a.Sandbox, protocol.SnapshotCreateRequest{Name: a.Name}, protocol.NewID("request"))
	case "exec":
		tc := transport.NewClient("")
		defer tc.Close()
		return a.exec(ctx, c, tc)
	}
	b, err := resolveSandbox(ctx, c, a.Sandbox)
	if err != nil {
		return nil, err
	}
	if b.ID != a.Sandbox {
		return nil, errors.New("expected exact sandbox ID")
	}
	switch name {
	case "delete_sandbox":
		if b.Revision < 1 {
			return nil, errors.New("missing sandbox revision")
		}
		request := protocol.ActionRequest{Action: "delete-compute", ExpectedRevision: b.Revision}
		var op protocol.Operation
		err := c.Do(ctx, "POST", "/v1/sandboxes/"+b.ID+"/actions", request, &op, protocol.NewID("request"))
		return op, err
	case "list_ports":
		ports := []map[string]any{}
		for _, p := range protocol.SanitizeListeningPorts(b.ListeningPorts, b.NetworkPolicy) {
			if p.Port == 9222 {
				continue
			}
			ports = append(ports, map[string]any{"port": p.Port, "address": p.Address, "process": p.Process,
				"forward": fmt.Sprintf("hbx port-forward %s 0:%d", b.ID, p.Port), "preview": "Use the console Ports panel for HTTP services when preview is enabled."})
		}
		return ports, nil
	}
	return nil, mcp.ErrArguments
}

func (a toolArgs) egressPolicy() (*protocol.NetworkPolicy, error) {
	p := &protocol.NetworkPolicy{EgressNodeID: a.EgressNode, EgressProfileID: a.Profile}
	switch a.Egress {
	case "offline":
		p.EgressMode = protocol.EgressModeDisabled
	case "creator", "relay":
		p.EgressMode = protocol.EgressMode(a.Egress)
		p.ProxyPublicWeb = true
	default:
		return nil, mcp.ErrArguments
	}
	if p.Validate() != nil {
		return nil, mcp.ErrArguments
	}
	return p, nil
}

// The v1 create API binds placement by node ID. Never select a pool or
// accept a client-supplied host path, image URL or trusted-lab bypass.
func (a toolArgs) create(ctx context.Context, c *client.Client) (any, error) {
	policy, err := a.egressPolicy()
	if err != nil {
		return nil, err
	}
	node, err := resolveNode(ctx, c, a.Node)
	if err != nil {
		return nil, err
	}
	if node.ID != a.Node || node.Revoked || node.OwnerKind != "project" || node.Project == "" || node.Owner != node.Project || node.Status == nil || node.Role == protocol.NodeRoleEgressOnly {
		return nil, errors.New("S1 requires an explicitly selected project-owned compute node")
	}
	for _, env := range node.Status.Environments {
		if env.ID != a.Environment {
			continue
		}
		for _, capability := range node.Capabilities {
			if capability.Available && capability.NetworkIsolation && capability.Runtime == a.Runtime && capability.Arch == env.Arch {
				b := protocol.Sandbox{NetworkPolicy: policy, Name: a.Name, NodeID: node.ID, Runtime: a.Runtime, Environment: env,
					Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4}}
				var op protocol.Operation
				err := c.Do(ctx, "POST", "/v1/sandboxes", b, &op, protocol.NewID("request"))
				return op, err
			}
		}
	}
	return nil, errors.New("no advertised environment with the requested isolated runtime")
}

type guestExecutor interface {
	PeerKey() string
	SetAddress(string)
	Exec(context.Context, protocol.SignedGrant, protocol.ExecRequest) (protocol.ExecResult, error)
}

func (a toolArgs) exec(ctx context.Context, c *client.Client, tc guestExecutor) (any, error) {
	var conn protocol.Connection
	req := protocol.ConnectionRequest{SandboxID: a.Sandbox, Action: "exec", SourcePeerKey: tc.PeerKey()}
	if err := c.Do(ctx, "POST", "/v1/connections", req, &conn, ""); err != nil {
		return nil, err
	}
	tc.SetAddress(conn.Address)
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute+5*time.Second)
	defer cancel()
	r, err := tc.Exec(ctx, conn.Grant, protocol.ExecRequest{Argv: a.Argv, TimeoutSeconds: 240})
	if err != nil || r.State == "unknown" {
		return nil, errors.New("execution result unknown; do not automatically retry")
	}
	if r.State != "completed" {
		return nil, fmt.Errorf("execution did not complete (%s)", r.State)
	}
	return map[string]any{"stdout": string(r.Stdout), "stderr": string(r.Stderr), "exit_code": r.ExitCode}, nil
}
