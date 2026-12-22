package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

type app struct {
	config      string
	json        bool
	in          io.Reader
	out, errout io.Writer
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		var ex *exitError
		if errors.As(e, &ex) {
			if ex.message != "" {
				fmt.Fprintln(os.Stderr, ex.message)
			}
			os.Exit(ex.code)
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string, in io.Reader, out, errout io.Writer) error {
	a := app{config: ".sbx/client.json", in: in, out: out, errout: errout}
	fs := flag.NewFlagSet("sbx", flag.ContinueOnError)
	fs.SetOutput(errout)
	fs.StringVar(&a.config, "config", a.config, "private client configuration")
	fs.BoolVar(&a.json, "json", false, "machine-readable JSON output")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return a.usage()
		}
		return e
	}
	args = fs.Args()
	if len(args) == 0 {
		return a.usage()
	}
	switch args[0] {
	case "help", "--help":
		return a.usage()
	case "tenant":
		return tenantCommand(&a, ctx, args[1:])
	case "metering":
		return meteringCommand(&a, ctx, args[1:])
	case "control":
		return a.control(ctx, args[1:])
	case "dev-idp":
		return a.idp(ctx, args[1:])
	case "login":
		return a.login(ctx, args[1:])
	case "node":
		return a.node(ctx, args[1:])
	case "agent":
		return a.agent(ctx, args[1:])
	case "doctor":
		return a.doctor(ctx, args[1:])
	case "remote":
		return a.remote(ctx, args[1:])
	case "members", "share":
		return a.sharing(ctx, args[0], args[1:])
	case "nodes", "list", "operations", "catalog":
		return a.list(ctx, args[0], args[1:])
	case "snapshot":
		return snapshotCommand(&a, ctx, args[1:])
	case "create":
		return a.create(ctx, args[1:])
	case "start", "stop", "force-stop", "delete", "resize":
		return a.action(ctx, args[0], args[1:])
	case "service", "link", "storage":
		return a.resources(ctx, args[0], args[1:])
	case "exec", "connect":
		return a.connect(ctx, args[0], args[1:])
	case "terminal":
		return a.terminal(ctx, args[1:])
	case "revoke":
		return a.revoke(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q; run sbx help", args[0])
	}
}
func (a *app) usage() error {
	_, e := fmt.Fprintln(a.out, `sbx [--config .sbx/client.json] [--json] COMMAND
  tenant                    Manage organizations and projects (optional)
  metering                  Inspect resource usage (optional)
  control serve|backup       Run TLS control or make an offline consistent backup
  control db-check           Validate private --database-config against the PG target
  control db-export|db-migrate|db-verify  Offline transfer preserving node and VM identities
  control db-backup-verify|db-restore-sqlite  Verify or recover a portable private backup
  dev-idp serve              Loopback-only development OIDC issuer
  login                     Authorization code + PKCE login
  node enrollment create    Issue one-use node enrollment (token is explicit output)
  node join                 Exchange --token-stdin for a device identity
  node connect              Pair and install a Mac node with --server and --pair
  node warm-pool            Inspect node warm pool status (optional)
  node status|doctor        Inspect the installed node and Mac prerequisites
  node service              Install, start or stop the node's background service
  agent                     Run an enrolled node agent
  nodes | list              List project nodes or authorized sandboxes
  catalog                   Read the authorized node, VM, operation and storage directory
  members                   List active project members eligible for sharing
  share list NAME            List an instance's member permissions
  share set NAME --member SUBJECT --permission view|use|manage
  share revoke NAME --member SUBJECT
  snapshot                  Manage workspace snapshots (optional)
  create NAME               Create on --node with --runtime and --environment JSON [--from-snapshot ID]
  start|stop|force-stop|delete NAME [--wait]
  resize NAME --cpu N --memory MIB [--wait]    Resize confirmed stopped compute
  operations [ID] [--wait]   Inspect asynchronous results
  exec NAME -- ARGV...      Foreground execution; disconnect is never auto-retried
  terminal NAME             Interactive guest PTY; NDJSON input/output protocol
  remote templates|list|get|create|start|stop|suspend|resume|delete|operations|exec
                            Remote machines through the control's remote provider
  service add NAME SERVICE --port PORT
  connect NAME SERVICE --listen 127.0.0.1:PORT
  link create SOURCE TARGET SERVICE --port PORT
  link list | link revoke ID
  storage add --file PROFILE.json | storage list
  revoke --kind node|member|grant|link --id ID
  doctor                    Read-only dependency and configuration checks
Global flags precede COMMAND. Command flags may follow positional names.`)
	return e
}
func (a *app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.errout)
	return fs
}

// parse accepts familiar `command NAME --flag value` without reinterpreting
// arguments after `--`, which are preserved exclusively for guest execution.
func parse(fs *flag.FlagSet, args []string) error {
	var opts, pos []string
	for i := 0; i < len(args); i++ {
		v := args[i]
		if v == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(v, "-") && v != "-" {
			name := strings.TrimLeft(strings.SplitN(v, "=", 2)[0], "-")
			f := fs.Lookup(name)
			opts = append(opts, v)
			if f != nil && !strings.Contains(v, "=") {
				b, ok := f.Value.(interface{ IsBoolFlag() bool })
				if !ok || !b.IsBoolFlag() {
					if i+1 >= len(args) {
						return fmt.Errorf("missing value for %s", v)
					}
					i++
					opts = append(opts, args[i])
				}
			}
		} else {
			pos = append(pos, v)
		}
	}
	return fs.Parse(append(opts, pos...))
}
func (a *app) open() (*client.Client, client.Config, error) {
	cfg, e := client.Load(a.config)
	if e != nil {
		return nil, cfg, e
	}
	c, e := client.New(cfg)
	return c, cfg, e
}
func (a *app) print(v any) error {
	if !a.json {
		switch x := v.(type) {
		case []protocol.Node:
			w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tSTATUS\tLAST SEEN")
			for _, n := range x {
				state := "online"
				if n.Revoked {
					state = "revoked"
				} else if time.Since(n.LastSeen) > 30*time.Second {
					state = "offline"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", n.ID, n.Name, state, n.LastSeen.Format(time.RFC3339))
			}
			return w.Flush()
		case []protocol.Sandbox:
			w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tNODE\tRUNTIME\tOBSERVED\tREADY")
			for _, s := range x {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Name, s.NodeID, s.Runtime, s.Observed, s.Readiness)
			}
			return w.Flush()
		}
	}
	enc := json.NewEncoder(a.out)
	if !a.json {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}
func resolveNode(ctx context.Context, c *client.Client, name string) (protocol.Node, error) {
	var all []protocol.Node
	if e := c.Do(ctx, "GET", "/v1/nodes", nil, &all, ""); e != nil {
		return protocol.Node{}, e
	}
	var found *protocol.Node
	for _, n := range all {
		if n.ID == name {
			return n, nil
		}
		if n.Name == name {
			if found != nil {
				return protocol.Node{}, fmt.Errorf("ambiguous node name; use ID")
			}
			copy := n
			found = &copy
		}
	}
	if found == nil {
		return protocol.Node{}, fmt.Errorf("node not found")
	}
	return *found, nil
}
func resolveSandbox(ctx context.Context, c *client.Client, name string) (protocol.Sandbox, error) {
	var all []protocol.Sandbox
	if e := c.Do(ctx, "GET", "/v1/sandboxes", nil, &all, ""); e != nil {
		return protocol.Sandbox{}, e
	}
	var found *protocol.Sandbox
	for _, s := range all {
		if s.ID == name {
			return s, nil
		}
		if s.Name == name {
			if found != nil {
				return protocol.Sandbox{}, fmt.Errorf("ambiguous sandbox name; use ID")
			}
			copy := s
			found = &copy
		}
	}
	if found == nil {
		return protocol.Sandbox{}, fmt.Errorf("sandbox not found or not authorized")
	}
	return *found, nil
}
func resolveService(ctx context.Context, c *client.Client, sandbox, name string) (protocol.Service, error) {
	var all []protocol.Service
	if e := c.Do(ctx, "GET", "/v1/services", nil, &all, ""); e != nil {
		return protocol.Service{}, e
	}
	for _, s := range all {
		if s.SandboxID == sandbox && (s.ID == name || s.Name == name) {
			return s, nil
		}
	}
	return protocol.Service{}, fmt.Errorf("registered service not found")
}
func waitOperation(ctx context.Context, c *client.Client, id string) (protocol.Operation, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	for {
		var op protocol.Operation
		if e := c.Do(ctx, http.MethodGet, "/v1/operations/"+id, nil, &op, ""); e != nil {
			return op, e
		}
		switch op.State {
		case "succeeded":
			return op, nil
		case "failed", "cancelled":
			return op, fmt.Errorf("operation %s %s: %s", id, op.State, op.Error)
		case "unknown":
			return op, fmt.Errorf("operation %s result unknown; reconciliation is required, do not recreate", id)
		}
		select {
		case <-ctx.Done():
			return op, fmt.Errorf("operation %s still pending: %w", id, ctx.Err())
		case <-time.After(time.Second):
		}
	}
}
