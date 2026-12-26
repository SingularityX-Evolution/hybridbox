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
	case "snapshot":
		return sub == "list" || sub == "get"
	case "share", "remote":
		return sub == "list"
	case "node":
		return sub == "list" || sub == "status"
	case "metering":
		return sub == "" || sub == "summary" || sub == "ledger" || strings.HasPrefix(sub, "-")
	}
	return false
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
		// Control database exports own --output DIR. -o still selects the format.
		if len(rest) > 1 && rest[0] == "control" && name == "--output" {
			rest = append(rest, arg)
			continue
		}
		switch name {
		case "--json", "-json", "--quiet", "-q":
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
		case "--config", "-config", "--output", "-o":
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
			rest = append(rest, arg)
		}
	}
	if !format && autoJSON(rest) && !truth(os.Getenv("HBX_NO_AUTO_JSON")) && !isTerminal(a.out) {
		a.json = true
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

type errorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Exit      int    `json:"exit_code"`
	Retryable bool   `json:"retryable"`
	Status    int    `json:"http_status,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

func classify(err error) errorDetail {
	d := errorDetail{Message: err.Error(), Exit: 1}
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
	d.Retryable = d.Exit == 75
	if d.Exit == 3 {
		d.Hint = "Check hbx login and project access."
	}
	return d
}
