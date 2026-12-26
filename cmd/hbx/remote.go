package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *app) remote(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError("remote requires templates, list, get, create, start, stop, suspend, resume, delete, operations or exec")
	}
	switch args[0] {
	case "create":
		return a.remoteCreate(ctx, args[1:])
	case "start", "stop", "suspend", "resume", "delete":
		return a.remoteAction(ctx, args[0], args[1:])
	case "exec":
		return a.remoteExec(ctx, args[1:])
	case "templates", "list", "get", "operations":
		return a.remoteRead(ctx, args[0], args[1:])
	default:
		return usagef("unknown remote command %q", args[0])
	}
}

func (a *app) remoteRead(ctx context.Context, kind string, args []string) error {
	fs := a.flags("remote " + kind)
	wait := fs.Bool("wait", false, "wait for operation outcome")
	if err := parse(fs, args); err != nil {
		return err
	}
	count := 0
	if kind == "get" || kind == "operations" {
		count = 1
	}
	if fs.NArg() != count || (*wait && kind != "operations") {
		return usagef("remote %s requires %d argument(s); --wait is only for operations", kind, count)
	}
	if kind == "operations" && !protocol.ValidID(fs.Arg(0)) {
		return usageError("remote operations requires a local operation ID")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	switch kind {
	case "templates":
		var templates []map[string]any
		if err := c.Do(ctx, "GET", "/v1/remote/templates", nil, &templates, ""); err != nil {
			return err
		}
		return a.print(templates)
	case "list":
		var sandboxes []protocol.RemoteSandbox
		if err := c.Do(ctx, "GET", "/v1/remote/sandboxes", nil, &sandboxes, ""); err != nil {
			return err
		}
		return a.print(sandboxes)
	case "get":
		sb, err := resolveRemoteSandbox(ctx, c, fs.Arg(0))
		if err != nil {
			return err
		}
		if err = c.Do(ctx, "GET", "/v1/remote/sandboxes/"+sb.ID, nil, &sb, ""); err != nil {
			return err
		}
		return a.print(sb)
	default:
		var op protocol.RemoteOperation
		if err = c.Do(ctx, "GET", "/v1/remote/operations/"+fs.Arg(0), nil, &op, ""); err != nil {
			return err
		}
		return a.finishRemoteOperation(ctx, c, op, *wait)
	}
}

func (a *app) remoteCreate(ctx context.Context, args []string) error {
	fs := a.flags("remote create")
	template := fs.String("template", "agent-browser", "remote template ID")
	cpu := fs.Int("cpu", 0, "vCPUs; omitted uses provider default")
	memory := fs.Int("memory", 0, "memory MiB; omitted uses provider default")
	suspend := fs.Duration("auto-suspend", 30*time.Minute, "idle pause duration; 0 disables idle pause")
	wait := fs.Bool("wait", false, "wait for operation outcome")
	idem := fs.String("idempotency-key", "", "reuse this key and identical arguments after a lost response")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) || *template == "" || *cpu < 0 || *memory < 0 {
		return usageError("remote create requires a valid NAME, template and nonnegative CPU/memory")
	}
	if *suspend < 0 || *suspend%time.Second != 0 {
		return usageError("--auto-suspend must be a nonnegative whole number of seconds")
	}
	seconds := int(*suspend / time.Second)
	req := protocol.RemoteCreateRequest{Name: fs.Arg(0), TemplateID: *template, VCPU: *cpu, MemoryMiB: *memory, AutoSuspendAfterSeconds: &seconds}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	if err = a.remoteIdempotency(idem); err != nil {
		return err
	}
	var op protocol.RemoteOperation
	if err = c.Do(ctx, "POST", "/v1/remote/sandboxes", req, &op, *idem); err != nil {
		return fmt.Errorf("remote create request %s: %w; retry only with the same key and arguments", *idem, err)
	}
	return a.finishRemoteOperation(ctx, c, op, *wait)
}

func (a *app) remoteAction(ctx context.Context, action string, args []string) error {
	fs := a.flags("remote " + action)
	wait := fs.Bool("wait", false, "wait for operation outcome")
	idem := fs.String("idempotency-key", "", "reuse this key and identical arguments after a lost response")
	confirm := fs.String("confirm-delete", "", "local sandbox ID; confirms deletion of the machine AND all its disks")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (*confirm != "" && action != "delete") {
		return usageError("remote lifecycle action requires one sandbox name or ID; --confirm-delete is only for delete")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	sb, err := resolveRemoteSandbox(ctx, c, fs.Arg(0))
	if err != nil {
		return err
	}
	if action == "delete" && *confirm != sb.ID {
		return usagef("remote delete removes the machine AND all disks; pass --confirm-delete %s", sb.ID)
	}
	if err = a.remoteIdempotency(idem); err != nil {
		return err
	}
	var op protocol.RemoteOperation
	req := protocol.RemoteActionRequest{Action: action, ConfirmDelete: *confirm}
	if err = c.Do(ctx, "POST", "/v1/remote/sandboxes/"+sb.ID+"/actions", req, &op, *idem); err != nil {
		return fmt.Errorf("remote %s request %s: %w; retry only with the same key and arguments", action, *idem, err)
	}
	return a.finishRemoteOperation(ctx, c, op, *wait)
}

func (a *app) remoteIdempotency(key *string) error {
	if *key == "" {
		*key = protocol.NewID("request")
	}
	if len(*key) < 8 || len(*key) > 128 || strings.ContainsAny(*key, "\r\n") {
		return usageError("Idempotency-Key must be 8–128 characters without newlines")
	}
	if a.quiet {
		return nil
	}
	if a.json {
		a.remoteKey = *key
		return nil
	}
	_, err := fmt.Fprintf(a.errout, "Idempotency-Key: %s\n", *key)
	return err
}

func resolveRemoteSandbox(ctx context.Context, c *client.Client, name string) (protocol.RemoteSandbox, error) {
	var all []protocol.RemoteSandbox
	if err := c.Do(ctx, "GET", "/v1/remote/sandboxes", nil, &all, ""); err != nil {
		return protocol.RemoteSandbox{}, err
	}
	var found *protocol.RemoteSandbox
	for _, sb := range all {
		if !protocol.ValidID(sb.ID) {
			return protocol.RemoteSandbox{}, errors.New("control returned an invalid local sandbox ID")
		}
		if sb.ID == name {
			return sb, nil
		}
		if sb.Name == name {
			if found != nil {
				return protocol.RemoteSandbox{}, missing("ambiguous remote sandbox name; use local ID")
			}
			copy := sb
			found = &copy
		}
	}
	if found == nil {
		return protocol.RemoteSandbox{}, missing("remote sandbox not found or not authorized")
	}
	return *found, nil
}

func (a *app) finishRemoteOperation(ctx context.Context, c *client.Client, op protocol.RemoteOperation, wait bool) error {
	if !protocol.ValidID(op.ID) {
		return errors.New("control returned an invalid local operation ID")
	}
	var err error
	if wait {
		waitctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		for op.State == "pending" || op.State == "queued" || op.State == "running" {
			select {
			case <-waitctx.Done():
				err = fmt.Errorf("remote operation %s still pending: %w", op.ID, waitctx.Err())
			case <-time.After(time.Second):
				err = c.Do(waitctx, "GET", "/v1/remote/operations/"+op.ID, nil, &op, "")
			}
			if err != nil {
				break
			}
		}
	}
	if printErr := a.print(op); printErr != nil {
		return printErr
	}
	if err != nil {
		return err
	}
	switch op.State {
	case "pending", "queued", "running", "succeeded":
		return nil
	case "unknown":
		return fmt.Errorf("remote operation %s result unknown; reconcile or retry the original request with the same idempotency key", op.ID)
	default:
		return fmt.Errorf("remote operation %s %s: %s", op.ID, op.State, op.Error)
	}
}

func (a *app) remoteExec(ctx context.Context, args []string) error {
	marker := -1
	for i, arg := range args {
		if arg == "--" {
			marker = i
			break
		}
	}
	if marker < 0 || marker == len(args)-1 {
		return usageError("remote exec requires SANDBOX -- ARGV...")
	}
	argv, args := args[marker+1:], args[:marker]
	fs := a.flags("remote exec")
	cwd := fs.String("cwd", "", "guest working directory")
	timeout := fs.Duration("timeout", 20*time.Second, "foreground execution timeout; whole seconds, max 20s")
	stdin := fs.Bool("stdin", false, "read UTF-8 stdin, at most 512 KiB")
	var vars stringList
	fs.Var(&vars, "env", "guest NAME=value (avoid secret values in command arguments)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *timeout < time.Second || *timeout > protocol.RemoteExecMaxSeconds*time.Second || *timeout%time.Second != 0 {
		return usageError("remote exec requires one sandbox and a timeout of 1–20 whole seconds")
	}
	req := protocol.ExecRequest{Argv: argv, Cwd: *cwd, TimeoutSeconds: int(*timeout / time.Second), Env: map[string]string{}}
	for _, value := range vars {
		key, value, ok := strings.Cut(value, "=")
		if !ok || key == "" {
			return usageError("env must be NAME=value")
		}
		req.Env[key] = value
	}
	if *stdin {
		var err error
		req.Stdin, err = io.ReadAll(io.LimitReader(a.in, (512<<10)+1))
		if err != nil {
			return err
		}
		if len(req.Stdin) > 512<<10 || !utf8.Valid(req.Stdin) {
			return usageError("remote stdin must be UTF-8 and at most 512 KiB")
		}
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	sb, err := resolveRemoteSandbox(ctx, c, fs.Arg(0))
	if err != nil {
		return err
	}
	var result protocol.RemoteExecResult
	if err = c.Do(ctx, "POST", "/v1/remote/sandboxes/"+sb.ID+"/exec", req, &result, ""); err != nil {
		return fmt.Errorf("remote execution result not confirmed; do not automatically retry: %w", err)
	}
	if a.json {
		if err = a.print(result); err != nil {
			return err
		}
	} else {
		_, _ = a.out.Write(result.Stdout)
		_, _ = a.errout.Write(result.Stderr)
		if result.Truncated {
			fmt.Fprintln(a.errout, "\nRemote command output was truncated by the provider.")
		}
	}
	if result.State == "unknown" {
		return errors.New("remote execution result unknown; do not automatically retry")
	}
	if result.State != "completed" {
		return fmt.Errorf("remote execution did not complete (%s): %s", result.State, result.Error)
	}
	if result.ExitCode != 0 {
		code := result.ExitCode
		if code < 1 || code > 255 {
			code = 1
		}
		return &exitError{code: code, message: result.Error}
	}
	return nil
}
