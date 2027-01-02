package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"golang.org/x/term"
)

var aliases = map[string]string{"ls": "list", "rm": "delete", "forward": "port-forward"}
var isTerminal = func(w io.Writer) bool { f, ok := w.(*os.File); return ok && term.IsTerminal(int(f.Fd())) }

func (a *app) interactive() bool {
	w, ok := a.in.(io.Writer)
	return ok && isTerminal(w) && isTerminal(a.errout)
}
func truth(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes":
		return true
	}
	return false
}
func autoJSON(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	switch args[0] {
	case "list", "ls", "nodes", "get", "whoami", "catalog", "operations", "usage":
		return true
	case "volume":
		return sub == "ls" || sub == "list" || sub == "get"
	case "snapshot":
		return sub == "list" || sub == "get"
	case "storage":
		return sub == "plugins" || sub == "catalog" || sub == "ls" || sub == "list" || sub == "get" || sub == "rm" || sub == "delete"
	case "share", "remote":
		return sub == "list"
	case "node":
		return sub == "list" || sub == "status"
	case "metering":
		return sub == "" || sub == "summary" || sub == "ledger" || strings.HasPrefix(sub, "-")
	}
	return false
}

// With flag.FlagSet, a non-boolean option owns the next token even if
// that token looks like a global flag. The same spelling can be boolean
// in one command and value-taking in another.
func takesCommandValue(name string, rest []string) bool {
	if !strings.HasPrefix(name, "-") || name == "-" {
		return false
	}
	switch strings.TrimLeft(name, "-") {
	case "bds", "offline", "read-only", "h", "help", "all", "all-users", "allow-trusted-lab", "check", "destroy-workdisk", "dev", "dry-run",
		"managed", "allow-insecure-proxy-auth", "force", "foreground", "no-browser", "offline-access", "no-wait", "pty", "stdin", "token-stdin",
		"refresh-host-key", "remove", "toolchains", "trusted-lab", "unlimited-vms", "writable", "write", "y", "yes":
		return false
	case "wait":
		return len(rest) >= 3 && rest[0] == "ssh" && rest[1] == "key" && rest[2] == "add"
	case "version":
		return len(rest) > 0 && rest[0] == "update"
	case "project":
		return !(len(rest) > 1 && rest[0] == "mcp" && rest[1] == "init")
	}
	return true
}

// Strip only recognized global flags. Preserve the guest argument vector verbatim.
func (a *app) globals(args []string) ([]string, error) {
	a.config = os.Getenv("HBX_CONFIG")
	a.implicitConfig = a.config == ""
	if a.implicitConfig {
		if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
			a.config = filepath.Join(home, defaultConfig)
		}
	}
	var rest []string
	var format bool
	var problem error
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		name, v, inline := strings.Cut(arg, "=")
		if arg == "-ojson" || arg == "-otext" {
			name, v, inline = "-o", arg[2:], true
		}
		// Control database exports own --output DIR. -o still selects the format.
		controlOutput := len(rest) > 1 && rest[0] == "control" && name == "--output"
		switch {
		case name == "--json" || name == "-json" || name == "--quiet" || name == "-q":
			on := true
			if inline {
				var err error
				on, err = strconv.ParseBool(v)
				if err != nil {
					problem = usageError("invalid boolean for " + name)
					continue
				}
			}
			if name == "--json" || name == "-json" {
				a.json = on
				format = true
			} else {
				a.quiet = on
			}
		case (name == "--config" || name == "-config") && storageConfigOption(rest, args, i, v, inline):
			rest = append(rest, arg)
			if !inline {
				i++
				rest = append(rest, args[i])
			}
		case name == "--config" || name == "-config" || name == "-o" || name == "--output" && !controlOutput:
			if !inline {
				if i+1 == len(args) || args[i+1] == "--" {
					problem = usageError("missing value for " + name)
					continue
				}
				i++
				v = args[i]
			}
			if name == "--config" || name == "-config" {
				a.config = v
				a.explicitConfig = true
				a.implicitConfig = false
				continue
			}
			if v != "json" && v != "text" {
				problem = usageError("output must be json or text")
				continue
			}
			a.json = v == "json"
			format = true
		default:
			takesValue := !inline && takesCommandValue(name, rest)
			rest = append(rest, arg)
			if takesValue && i+1 < len(args) && args[i+1] != "--" {
				i++
				rest = append(rest, args[i])
			}
		}
	}
	if !format && autoJSON(rest) && !truth(os.Getenv("HBX_NO_AUTO_JSON")) && !isTerminal(a.out) {
		a.json = true
	}
	if problem == nil && !a.implicitConfig && a.config != "" {
		a.config, problem = absoluteConfigPath(a.config)
	}
	return rest, problem
}

type cliError struct {
	exit int
	err  error
}

func (e *cliError) Error() string             { return e.err.Error() }
func (e *cliError) Unwrap() error             { return e.err }
func usagef(format string, args ...any) error { return &cliError{2, fmt.Errorf(format, args...)} }
func usageError(s string) error               { return &cliError{2, errors.New(s)} }
func missing(s string) error                  { return &cliError{4, errors.New(s)} }

type volumeAttachedError struct {
	volumeID       string
	operationID    string
	definiteReject bool
	err            error
}

func (e *volumeAttachedError) Error() string {
	if e.definiteReject {
		return fmt.Sprintf("%s (created volume_id=%s; sandbox was rejected, so you may reuse with --volume %s or delete with hbx volume delete %s --yes)", e.err.Error(), e.volumeID, e.volumeID, e.volumeID)
	}
	if e.operationID != "" {
		return fmt.Sprintf("%s (created volume_id=%s; outcome is unconfirmed — do not reuse or delete the volume yet; inspect hbx operations %s --wait and hbx volume get %s first)", e.err.Error(), e.volumeID, e.operationID, e.volumeID)
	}
	return fmt.Sprintf("%s (created volume_id=%s; outcome is unconfirmed — do not reuse or delete the volume yet; inspect hbx operations and hbx volume get %s first)", e.err.Error(), e.volumeID, e.volumeID)
}

func (e *volumeAttachedError) Unwrap() error { return e.err }

type errorDetail struct {
	Dispatched *bool  `json:"dispatched,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	Stage      string `json:"stage,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	VolumeID   string `json:"volume_id,omitempty"`
	Exit       int    `json:"exit_code"`
	Retryable  bool   `json:"retryable"`
	Status     int    `json:"http_status,omitempty"`
	Hint       string `json:"hint,omitempty"`
}

func classify(err error) errorDetail {
	var execution *transport.ExecError
	if errors.As(err, &execution) {
		return errorDetail{Code: "exec_unknown", Outcome: "unknown", Exit: 1, Retryable: false, Stage: execution.Stage(), Reason: execution.Reason(), Message: execution.Error()}
	}
	if errors.Is(err, client.ErrListenerPending) || errors.Is(err, transport.ErrExecNotReady) {
		reason := "reconcile_pending"
		if errors.Is(err, client.ErrListenerPending) {
			reason = "listener_pending"
		}
		return errorDetail{Code: "transient_not_ready", Outcome: "not_dispatched", Dispatched: new(bool), Exit: 5, Retryable: true, Stage: "rejected_pre_dispatch", Reason: reason, Message: err.Error()}
	}
	d := errorDetail{Message: err.Error(), Exit: 1}
	var ve *volumeAttachedError
	if errors.As(err, &ve) {
		d.VolumeID = ve.volumeID
	}
	var cli *cliError
	var api *client.Error
	var ex *exitError
	var n net.Error
	switch {
	case errors.As(err, &ex):
		d.Exit = ex.code
		d.Code = "guest_exit"
		if ex.code == 2 && strings.Contains(ex.message, "client-only build") {
			d.Code = "unsupported_command"
		}
		return d
	case errors.As(err, &cli):
		d.Exit = cli.exit
	case errors.As(err, &api):
		d.Status = api.Status
		switch api.Status {
		case 400:
			d.Exit = 2
		case 401, 403:
			d.Exit = 3
		case 404:
			d.Exit = 4
		case 402, 409, 422:
			d.Exit = 5
		case 429, 502, 503, 504:
			d.Exit = 75
		}
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout():
		d.Exit = 75
	}
	d.Code = map[int]string{1: "runtime_error", 2: "usage", 3: "auth", 4: "not_found", 5: "conflict", 75: "transient"}[d.Exit]
	if api != nil && (api.Code == "invalid_work_disk_policy" || strings.HasPrefix(api.Code, "lease_") || api.Code == "stale_lease_epoch") {
		d.Code = api.Code
	}
	d.Retryable = d.Exit == 75
	if d.Exit == 3 {
		d.Hint = "Check hbx login and project access."
	}
	return d
}
