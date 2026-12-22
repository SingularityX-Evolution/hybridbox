// Command hbx is the Hybridbox lightweight client CLI.
//
// hbx is a pure client: it talks to an existing control plane over pinned TLS
// and to sandboxes over the authorized tailcat transport. It links no
// control-plane, node-agent, onboarding, runtime, host-storage, web-SSO,
// remote-provider or development-IdP packages on any platform, so it
// cross-compiles for Windows (CGO_ENABLED=0) alongside darwin and linux.
//
// TestDependencyPurity and scripts/build.sh also exclude internal/guest on every target.
// Server and node commands remain in cmd/sbx.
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
	"runtime"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// version is stamped by scripts/build.sh via -ldflags "-X main.version=...".
var version = "dev"

// defaultConfig keeps the configuration format and location shared with sbx,
// so an existing `sbx login` remains usable from hbx and vice versa.
const defaultConfig = ".sbx/client.json"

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
	ctx, cancel := signal.NotifyContext(context.Background(), shutdownSignals()...)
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
	a := app{config: defaultConfig, in: in, out: out, errout: errout}
	if v := os.Getenv("HBX_CONFIG"); v != "" {
		a.config = v
	}
	fs := flag.NewFlagSet("hbx", flag.ContinueOnError)
	fs.SetOutput(errout)
	fs.StringVar(&a.config, "config", a.config, "private client configuration (env HBX_CONFIG)")
	fs.BoolVar(&a.json, "json", false, "machine-readable JSON output")
	showVersion := fs.Bool("version", false, "print client version and exit")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return a.usage()
		}
		return e
	}
	args = fs.Args()
	if *showVersion {
		if len(args) != 0 {
			return errors.New("--version takes no command; use hbx version")
		}
		return a.version(nil)
	}
	if len(args) == 0 {
		return a.usage()
	}
	switch args[0] {
	case "help", "--help", "-h":
		return a.usage()
	case "version":
		return a.version(args[1:])
	case "daemon":
		return daemonCommand(&a, ctx, args[1:])
	case "usage", "metering":
		return meteringCommand(&a, ctx, args[1:])
	case "login":
		return a.login(ctx, args[1:])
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
	case "control", "dev-idp", "node", "agent", "doctor":
		// Server and node-host commands are intentionally absent from the
		// lightweight client; say so explicitly instead of "unknown command".
		return &exitError{code: 2, message: fmt.Sprintf("hbx is the lightweight client; %q is a server/node command, use sbx on a supported host", args[0])}
	default:
		return fmt.Errorf("unknown command %q; run hbx help", args[0])
	}
}

func (a *app) usage() error {
	_, e := fmt.Fprintln(a.out, `hbx [--config .sbx/client.json] [--json] COMMAND | hbx --version
Hybridbox lightweight client (darwin, linux and windows).
  daemon                    Creator egress (optional)
  usage | metering          Read resource usage (optional)
  version                   Print client version, platform and build revision
  login                     Authorization code + PKCE login (--url --ca --issuer)
  nodes | list              List project nodes or authorized sandboxes
  catalog                   Read the authorized node, VM, operation and storage directory
  operations [ID] [--wait]  Inspect asynchronous results
  snapshot                  Manage workspace snapshots (optional)
  create NAME               Create on --node with --runtime and --environment JSON [--from-snapshot ID]
                            [--cpu N] [--memory MIB] [--disk GIB] [--wait]
  start|stop|force-stop|delete NAME [--wait]
  resize NAME --cpu N --memory MIB [--wait]    Resize confirmed stopped compute
  members                   List active project members eligible for sharing
  share list NAME           List an instance's member permissions
  share set NAME --member SUBJECT --permission view|use|manage
  share revoke NAME --member SUBJECT
  revoke --kind node|member|grant|link --id ID
  remote templates|list|get|create|start|stop|suspend|resume|delete|operations|exec
                            Remote machines through the control's remote provider
  exec NAME -- ARGV...      Foreground execution; disconnect is never auto-retried
  terminal NAME             Interactive guest PTY; NDJSON input/output protocol
  connect NAME SERVICE --listen 127.0.0.1:PORT   Forward a registered service
  service add NAME SERVICE --port PORT | service list
  link create SOURCE TARGET SERVICE --port PORT | link list | link revoke ID
  storage add --file PROFILE.json | storage list
Server and node commands (control, dev-idp, node, agent, doctor) live in sbx.
Global flags precede COMMAND. Command flags may follow positional names.`)
	return e
}

// buildInfo is the machine-readable version report.
type buildInfo struct {
	Version   string `json:"version"`
	GoVersion string `json:"go"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Revision  string `json:"revision,omitempty"`
	Modified  bool   `json:"modified,omitempty"`
}

func currentBuildInfo() buildInfo {
	v := buildInfo{Version: version, GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				v.Revision = s.Value
			case "vcs.modified":
				v.Modified = s.Value == "true"
			}
		}
	}
	return v
}

func (a *app) version(args []string) error {
	fs := a.flags("version")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("version takes no arguments")
	}
	v := currentBuildInfo()
	if a.json {
		return json.NewEncoder(a.out).Encode(v)
	}
	line := fmt.Sprintf("hbx %s %s/%s %s", v.Version, v.OS, v.Arch, v.GoVersion)
	if v.Revision != "" {
		line += " " + v.Revision
		if v.Modified {
			line += "-dirty"
		}
	}
	_, e := fmt.Fprintln(a.out, line)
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
