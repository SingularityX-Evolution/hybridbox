// Command hbx manages Hybridbox sandboxes. Windows and hbx_client_only
// builds exclude the control plane, compute nodes and host administration.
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
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// version is stamped by scripts/build.sh via -ldflags "-X main.version=...".
var version = "dev"

// Keep existing logins and private state usable across upgrades.
const defaultConfig = ".hbx/client.json"

type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

type app struct {
	observeRegistration                   func(*client.Client, client.Config)
	config, loadedPath, remoteKey         string
	implicitConfig                        bool
	json, quiet, explicitConfig, homeOnly bool
	in                                    io.Reader
	out, errout                           io.Writer
}

func main() {
	enableNotices = true
	ctx, cancel := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer cancel()
	if e := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		os.Exit(classify(e).Exit)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, errout io.Writer) error {
	defer diag.Flush(errout)
	a := app{in: in, out: out, errout: errout}
	err := a.dispatch(ctx, args)
	if err == nil && a.remoteKey != "" {
		fmt.Fprintln(errout, "Idempotency-Key:", a.remoteKey)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		detail := classify(err)
		if a.json {
			_ = json.NewEncoder(errout).Encode(map[string]any{"error": detail})
		} else if err.Error() != "" {
			fmt.Fprintln(errout, detail.Message)
		}
	}
	return err
}

func (a *app) dispatch(ctx context.Context, args []string) error {
	var err error
	args, err = a.globals(args)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("hbx", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {} // Print grouped help once on stdout below.

	var mcpFlags mcpOptions
	mcpFlags.bind(fs)
	showVersion := fs.Bool("version", false, "print version and exit")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return a.usage()
		}
		return usageError(e.Error())
	}
	var hasMCPFlags bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url", "ca", "project":
			hasMCPFlags = true
		}
	})
	args = fs.Args()
	if hasMCPFlags && (len(args) == 0 || args[0] != "mcp") {
		return usageError("global --url, --ca and --project apply only to mcp")
	}
	if *showVersion {
		if len(args) != 0 {
			return usageError("--version takes no command; use hbx version")
		}
		return a.version(nil)
	}
	if len(args) == 0 {
		return a.usage()
	}
	if alias := aliases[args[0]]; alias != "" {
		args[0] = alias
	}
	a.homeOnly = args[0] == "mcp"
	if a.implicitConfig && a.config == "" && args[0] == "mcp" {
		return usageError("mcp requires an absolute user home directory or explicit --config")
	}
	if args[0] == "storage" {
		return a.storage(ctx, args[1:])
	}
	finish := a.versionNotice(ctx, args[0])
	defer finish()
	switch args[0] {
	case "whoami":
		return a.whoami(ctx, args[1:])
	case "logout":
		return a.logout(args[1:])
	case "project":
		return a.project(ctx, args[1:])
	case "get":
		return a.get(ctx, args[1:])
	case "completion":
		return a.completion(args[1:])
	case "__complete":
		return a.complete(ctx, args[1:])
	case "self-test":
		return a.selfTest(args[1:])
	case "update":
		return a.update(ctx, args[1:])
	case "help", "--help", "-h":
		return a.usage()
	case "version":
		return a.version(args[1:])
	case "egress":
		return a.egressCommand(ctx, args[1:])
	case "daemon":
		return a.runObservedDaemon(ctx, args[1:])
	case "metering":
		if len(args) > 1 && args[1] == "adjust" {
			return a.hostCommand(ctx, "metering adjust", args[2:])
		}
		fallthrough
	case "usage":
		return runMeteringCommand(a, ctx, args[1:])
	case "login":
		return a.login(ctx, args[1:])
	case "remote":
		return a.remote(ctx, args[1:])
	case "members", "share":
		return a.sharing(ctx, args[0], args[1:])
	case "nodes", "list", "operations", "catalog":
		return a.list(ctx, args[0], args[1:])
	case "volume":
		return a.volume(ctx, args[1:])
	case "snapshot":
		return runSnapshotCommand(a, ctx, args[1:])
	case "create":
		return a.create(ctx, args[1:])
	case "start", "stop", "force-stop", "delete", "resize":
		return a.action(ctx, args[0], args[1:])
	case "service", "link":
		return a.resources(ctx, args[0], args[1:])
	case "ssh", "ssh-config", "ssh-proxy":
		return a.sshCommand(ctx, args[0], args[1:])
	case "exec", "connect":
		return a.connect(ctx, args[0], args[1:])
	case "mcp":
		if len(args) > 1 && args[1] == "init" {
			return a.mcpInit(args[2:])
		}
		return a.mcp(ctx, args[1:], mcpFlags)
	case "port-forward":
		return a.portForward(ctx, args[1:])
	case "terminal":
		return a.terminal(ctx, args[1:])
	case "revoke":
		return a.revoke(ctx, args[1:])
	case "control", "dev-idp", "node", "agent", "doctor", "tenant":
		return a.hostCommand(ctx, args[0], args[1:])
	default:
		return usageError("unknown command; run hbx help")
	}
}

func (a *app) usage() error {
	_, e := fmt.Fprintln(a.out, `hbx [--config ~/.hbx/client.json] [--json] COMMAND | hbx --version
Global flags before or after COMMAND (until --): --config FILE, --json, -o/--output json|text, -q/--quiet
  completion bash|zsh|fish|powershell            Generate shell completions
  update [--check] [--version TAG] [--force]   Verify and install a release
  whoami | logout [--all]                      Inspect or remove local login
  project list|ls | project use ID_OR_NAME     Select an accessible project
  get NAME                  Inspect one sandbox
  mcp init CLIENT [--project] [--dry-run]      Configure an MCP client
Aliases: ls = list, rm = delete, forward = port-forward

Developer / Sandbox
  version                   Print version, platform and build revision
  login                     Authorization code + PKCE login [--url URL] [--ca FILE] [--issuer URL] [--no-browser]
  nodes | list              List project nodes or authorized sandboxes
  catalog                   Read the authorized node, VM, operation and storage directory
  operations [ID] [--wait]  Inspect asynchronous results
  volume create|list|get|delete|recover-fence Manage block volumes
  snapshot create|list|get|delete              Manage workspace snapshots
  create [NAME] --egress creator|clash|relay|offline|host [--egress-node ID|auto] [--clash-file PATH] [--egress-profile ID]
                            [--node ID] [--runtime TYPE] [--env-id ID | --environment FILE] [--from-snapshot ID]
                            [--bds | --volume ID] [--mount ID[:/data/name][:ro|:rw][:optional]] [--security-tier TIER]
                            [--storage PROFILE[=MOUNT_NAME|/data/MOUNT_NAME]] [--cpu N] [--memory MIB] [--disk GIB] [--wait]
  start|stop|force-stop|delete NAME [--no-wait] [--ready-timeout 5m]
  create, start, stop and delete wait by default. Use --yes (-y) for scripted deletes.
  resize NAME --cpu N --memory MIB [--wait]    Resize confirmed stopped compute
  members                   List active project members eligible for sharing
  share list NAME           List an instance's member permissions
  share set NAME --member SUBJECT --permission view|use|manage
  share revoke NAME --member SUBJECT
  revoke --kind node|member|grant|link --id ID
  remote templates|list|get|create|start|stop|suspend|resume|delete|operations|exec
                            Remote machines through the control's remote provider
  ssh NAME [-- COMMAND...]  Native shell over a dedicated SSH grant
  ssh key add|list|remove NAME   Manage sandbox SSH public keys
  ssh config [NAME] [--write]   Generate OpenSSH configuration (ssh-config)
  ssh-proxy NAME [--binding ID]  Binary OpenSSH ProxyCommand
  exec NAME -- ARGV...      [--env-file FILE] [-e KEY=VALUE] before --; disconnect is never auto-retried
  terminal NAME             Interactive guest PTY; NDJSON input/output protocol
  connect NAME SERVICE --listen 127.0.0.1:PORT   Forward a registered service
  mcp                       Serve sandbox tools over stdio [--url URL --ca FILE --project ID]
  port-forward NAME [LOCAL:]REMOTE [...]         Forward guest loopback port(s) locally
  service add NAME SERVICE --port PORT | service list
  link create SOURCE TARGET SERVICE --port PORT | link list | link revoke ID
  storage plugins [DRIVER] [--offline] | storage ls [--driver DRIVER] | storage get ID | storage rm ID [--yes]
  storage create --from-json FILE|- | --driver DRIVER --name NAME --config KEY=VALUE --secret-file KEY=FILE
  storage secret create|list|get|rotate | storage profile create|list|get|delete
  storage add|create --file PROFILE.json | storage list | storage get ID | storage delete ID
  usage | metering summary|ledger               Read resource usage

Creator Egress
  egress nodes | set NAME --creator ID
  daemon --node ID --derp-map URL [--name NAME] [--upstream-file PATH | --clash-subscription-file PATH | --managed]`+hostHelp)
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
		return usageError("version takes no arguments")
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
	fs.SetOutput(io.Discard)
	fs.Usage = func() {
		fmt.Fprintf(a.out, "Usage: hbx %s [options]\n", name)
		for alias, cmd := range aliases {
			if cmd == name {
				fmt.Fprintln(a.out, "Alias:", alias)
			}
		}
		fs.SetOutput(a.out)
		fs.PrintDefaults()
	}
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
						return usageError("missing value for " + v)
					}
					i++
					opts = append(opts, args[i])
				}
			}
		} else {
			pos = append(pos, v)
		}
	}
	if !slices.Contains(opts, "--help") && !slices.Contains(opts, "-h") {
		fs.Usage = func() {}
	}
	if err := fs.Parse(append(append(opts, "--"), pos...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError(err.Error())
	}
	return nil
}

func (a *app) open() (*client.Client, client.Config, error) {
	cfg, e := a.loadConfig()
	if e != nil {
		return nil, cfg, e
	}
	if cfg.Token == "" && cfg.KeyFile == "" {
		return nil, cfg, &cliError{3, errors.New("login required; run hbx login")}
	}
	if a.observeRegistration != nil {
		c, err := client.New(cfg)
		if err == nil {
			a.observeRegistration(c, cfg)
		}
		return c, cfg, err
	}
	c, e := client.NewCLI(cfg, version)
	return c, cfg, e
}

func newTabWriter(out io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
}

func cellOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func nonNilSlice(v any) any {
	rv := reflect.ValueOf(v)
	if rv.IsValid() && rv.Kind() == reflect.Slice && rv.IsNil() {
		return reflect.MakeSlice(rv.Type(), 0, 0).Interface()
	}
	return v
}

func (a *app) print(v any) error {
	if !a.json {
		switch x := v.(type) {
		case []protocol.Node:
			if len(x) == 0 {
				_, err := fmt.Fprintln(a.out, "No nodes registered in this project. Enroll a node on the host or run `hbx catalog` to check project access.")
				return err
			}
			w := newTabWriter(a.out)
			fmt.Fprintln(w, "ID\tNAME\tSTATUS\tLAST SEEN")
			for _, n := range x {
				state := "online"
				if n.Revoked {
					state = "revoked"
				} else if n.LastSeen.IsZero() || time.Since(n.LastSeen) > 30*time.Second {
					state = "offline"
				}
				lastSeen := "-"
				if !n.LastSeen.IsZero() {
					lastSeen = n.LastSeen.UTC().Format(time.RFC3339)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", cellOrDash(n.ID), cellOrDash(n.Name), state, lastSeen)
			}
			return w.Flush()
		case []protocol.Sandbox:
			if len(x) == 0 {
				_, err := fmt.Fprintln(a.out, "No sandboxes found. Create one with `hbx create NAME --node NODE --runtime RUNTIME --environment FILE.json`.")
				return err
			}
			w := newTabWriter(a.out)
			fmt.Fprintln(w, "ID\tNAME\tNODE\tRUNTIME\tOBSERVED\tREADY")
			for _, s := range x {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					cellOrDash(s.ID), cellOrDash(s.Name), cellOrDash(s.NodeID), cellOrDash(s.Runtime), cellOrDash(s.Observed), cellOrDash(s.Readiness))
			}
			return w.Flush()
		}
	}
	v = nonNilSlice(v)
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
	for _, n := range all {
		if n.ID == name {
			return n, nil
		}
	}
	var found *protocol.Node
	for _, n := range all {
		if n.Name == name {
			if found != nil {
				return protocol.Node{}, missing("ambiguous node name; use ID")
			}
			copy := n
			found = &copy
		}
	}
	if found == nil {
		return protocol.Node{}, missing("node not found")
	}
	return *found, nil
}

func resolveSandbox(ctx context.Context, c *client.Client, name string) (protocol.Sandbox, error) {
	var all []protocol.Sandbox
	if e := c.Do(ctx, "GET", "/v1/sandboxes", nil, &all, ""); e != nil {
		return protocol.Sandbox{}, e
	}
	return findSandbox(all, name)
}
func findSandbox(all []protocol.Sandbox, name string) (protocol.Sandbox, error) {
	for _, s := range all {
		if s.ID == name {
			return s, nil
		}
	}
	var found *protocol.Sandbox
	for _, s := range all {
		if s.Name == name {
			if found != nil {
				return protocol.Sandbox{}, missing("ambiguous sandbox name; use ID")
			}
			copy := s
			found = &copy
		}
	}
	if found == nil {
		return protocol.Sandbox{}, missing("sandbox not found or not authorized")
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
	return protocol.Service{}, missing("registered service not found")
}

func waitOperation(ctx context.Context, c *client.Client, id string) (protocol.Operation, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return pollOperation(ctx, c, id)
}
func pollOperation(ctx context.Context, c *client.Client, id string) (protocol.Operation, error) {
	if !protocol.ValidID(id) {
		return protocol.Operation{}, usageError("invalid operation ID")
	}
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
