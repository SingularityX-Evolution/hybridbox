package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func (a *app) connect(ctx context.Context, kind string, args []string) error {
	var argv []string
	if kind == "exec" {
		marker := -1
		for i, v := range args {
			if v == "--" {
				marker = i
				break
			}
		}
		if marker < 0 {
			return usageError("exec requires SANDBOX -- ARGV...")
		}
		argv = args[marker+1:]
		args = args[:marker]
		if len(argv) == 0 {
			return usageError("exec requires guest argv")
		}
	}
	fs := a.flags(kind)
	listen := fs.String("listen", "127.0.0.1:8080", "local loopback bind address")
	cwd := fs.String("cwd", "", "guest working directory")
	timeout := fs.Duration("timeout", 4*time.Minute, "foreground execution timeout (max 5m)")
	stdin := fs.Bool("stdin", false, "read bounded guest stdin")
	pty := fs.Bool("pty", false, "request guest PTY")
	derpMap := fs.String("derp-map", "", "explicit DERP map URL")
	var vars stringList
	var envFile string
	if kind == "exec" {
		fs.Var(&vars, "e", "alias for --env")
		fs.StringVar(&envFile, "env-file", "", "file containing guest KEY=VALUE lines")
	}
	fs.Var(&vars, "env", "guest NAME=value (avoid secret values in command arguments)")
	if e := parse(fs, args); e != nil {
		return e
	}
	required := 1
	if kind == "connect" {
		required = 2
	}
	if fs.NArg() != required {
		return usagef("%s requires sandbox%s", kind, map[bool]string{true: " and registered service", false: ""}[kind == "connect"])
	}
	// Reject unsafe local input before contacting the control plane or
	// creating a transport identity.
	if kind == "connect" {
		if e := requireLoopbackListen(*listen); e != nil {
			return e
		}
	} else if *timeout < time.Second || *timeout > 5*time.Minute {
		return usageError("exec timeout must be between one second and five minutes")
	}
	env, e := execEnvironment(envFile, vars)
	if e != nil {
		return e
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	sb, e := resolveSandbox(ctx, c, fs.Arg(0))
	if e != nil {
		return e
	}
	serviceID := ""
	if kind == "connect" {
		svc, e := resolveService(ctx, c, sb.ID, fs.Arg(1))
		if e != nil {
			return e
		}
		serviceID = svc.ID
	}
	// Peer identity exists before the short-lived connection grant is requested.
	tc := transport.NewClient("")
	defer tc.Close()
	if *derpMap != "" {
		tc.SetDERPMapURL(*derpMap)
	}
	request := func(dctx context.Context) (protocol.Connection, error) {
		var conn protocol.Connection
		e := c.Do(dctx, "POST", "/v1/connections", protocol.ConnectionRequest{SandboxID: sb.ID, Action: kind, ServiceID: serviceID, SourcePeerKey: tc.PeerKey()}, &conn, "")
		return conn, e
	}
	var initial protocol.Connection
	if kind == "exec" {
		initial, e = requestExecGrant(ctx, request)
	} else {
		initial, e = request(ctx)
	}
	if e != nil {
		return e
	}
	tc.SetAddress(initial.Address)
	if kind == "exec" {
		req := protocol.ExecRequest{Argv: argv, Cwd: *cwd, TimeoutSeconds: int(timeout.Seconds()), PTY: *pty, Env: env}
		if *stdin {
			req.Stdin, e = io.ReadAll(io.LimitReader(a.in, (4<<20)+1))
			if e != nil {
				return e
			}
			if len(req.Stdin) > 4<<20 {
				return usageError("stdin exceeds 4 MiB")
			}
		}
		exctx, cancel := context.WithTimeout(ctx, *timeout+5*time.Second)
		defer cancel()
		result, e := tc.Exec(exctx, initial.Grant, req)
		if e != nil {
			return fmt.Errorf("exec: %w", e)
		}
		if a.json {
			if e = a.print(result); e != nil {
				return e
			}
		} else {
			_, _ = a.out.Write(result.Stdout)
			_, _ = a.errout.Write(result.Stderr)
		}
		if result.State != "completed" {
			return fmt.Errorf("execution did not complete (%s): %s", result.State, result.Error)
		}
		if result.ExitCode != 0 {
			code := result.ExitCode
			if code < 1 || code > 255 {
				code = 1
			}
			return &exitError{code, result.Error}
		}
		return nil
	}
	if e = requireLoopbackListen(*listen); e != nil {
		return e
	}
	ln, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer ln.Close()
	if e = a.print(map[string]string{"listen": ln.Addr().String(), "sandbox": sb.ID, "service": serviceID}); e != nil {
		return e
	}
	return transport.Forward(ctx, ln, func(dctx context.Context) (net.Conn, error) {
		conn, e := request(dctx)
		if e != nil {
			return nil, e
		}
		if conn.Address != initial.Address {
			return nil, errors.New("target transport changed; reconnect required")
		}
		return tc.Connect(dctx, conn.Grant)
	})
}

// requireLoopbackListen accepts only an explicit loopback IP literal, so a
// forwarded sandbox service is never exposed beyond the local machine.
func requireLoopbackListen(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return usageError("forward listener must be an explicit loopback IP")
	}
	return nil
}

// No argv, stdin or transport header is sent here. Once a grant is issued
// the single Exec call below the grant acquisition is never replayed.
func requestExecGrant(ctx context.Context, request func(context.Context) (protocol.Connection, error)) (protocol.Connection, error) {
	conn, err := request(ctx)
	if !errors.Is(err, client.ErrListenerPending) {
		return conn, err
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for delay := 100 * time.Millisecond; ; delay = min(2*delay, 500*time.Millisecond) {
		select {
		case <-wait.Done():
		case <-time.After(delay):
		}
		if err := ctx.Err(); err != nil {
			return protocol.Connection{}, err
		}
		if wait.Err() != nil {
			return protocol.Connection{}, client.ErrListenerPending
		}
		conn, err = request(wait)
		// Only expiry of our own grant wait preserves the listener-pending
		// proof. Keep independent RPC failures and server denials intact.
		if errors.Is(err, context.DeadlineExceeded) && wait.Err() != nil && ctx.Err() == nil {
			return protocol.Connection{}, client.ErrListenerPending
		}
		if !errors.Is(err, client.ErrListenerPending) {
			return conn, err
		}
	}
}
