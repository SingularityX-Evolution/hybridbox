package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const maxPortForwardSpecs = 16

type portForwardSpec struct {
	LocalPort  int
	RemotePort int
}

type portForwardBinding struct {
	Sandbox    string `json:"sandbox"`
	Listen     string `json:"listen"`
	RemotePort int    `json:"remote_port"`
}

func parsePortForwardSpecs(bind string, rawSpecs []string) ([]portForwardSpec, error) {
	if len(rawSpecs) == 0 {
		return nil, errors.New("port-forward requires at least one [LOCAL:]REMOTE port specification")
	}
	if len(rawSpecs) > maxPortForwardSpecs {
		return nil, fmt.Errorf("port-forward supports at most %d port specifications", maxPortForwardSpecs)
	}
	if err := requireLoopbackListen(net.JoinHostPort(bind, "1")); err != nil {
		return nil, err
	}
	specs := make([]portForwardSpec, 0, len(rawSpecs))
	seenLocal := map[int]bool{}
	seenRemote := map[int]bool{}
	for _, raw := range rawSpecs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, errors.New("empty port specification")
		}
		var localPort, remotePort int
		if left, right, hasColon := strings.Cut(raw, ":"); hasColon {
			if strings.Contains(right, ":") {
				return nil, fmt.Errorf("invalid port specification %q; use [LOCAL:]REMOTE", raw)
			}
			l, err := strconv.Atoi(left)
			if err != nil || l < 0 || l > 65535 {
				return nil, fmt.Errorf("invalid local port in %q (must be 0..65535)", raw)
			}
			r, err := strconv.Atoi(right)
			if err != nil || r < 1 || r > 65535 {
				return nil, fmt.Errorf("invalid remote port in %q (must be 1..65535)", raw)
			}
			localPort, remotePort = l, r
		} else {
			p, err := strconv.Atoi(raw)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q (must be 1..65535)", raw)
			}
			localPort, remotePort = p, p
		}
		if protocol.IsReservedGuestPort(remotePort) {
			return nil, fmt.Errorf("guest port %d is reserved and cannot be forwarded", remotePort)
		}
		if localPort != 0 {
			if seenLocal[localPort] {
				return nil, fmt.Errorf("duplicate local port %d", localPort)
			}
			seenLocal[localPort] = true
		}
		if seenRemote[remotePort] {
			return nil, fmt.Errorf("duplicate remote port %d", remotePort)
		}
		seenRemote[remotePort] = true
		specs = append(specs, portForwardSpec{LocalPort: localPort, RemotePort: remotePort})
	}
	return specs, nil
}

func (a *app) portForward(parent context.Context, args []string) error {
	fs := a.flags("port-forward")
	bind := fs.String("bind", "127.0.0.1", "local loopback bind IP literal (e.g. 127.0.0.1 or ::1)")
	derpMap := fs.String("derp-map", "", "explicit DERP map URL")
	fs.Usage = func() {
		fmt.Fprintln(a.out, "hbx port-forward [--bind 127.0.0.1] [--derp-map URL] SANDBOX [LOCAL:]REMOTE [[LOCAL:]REMOTE...]")
		fmt.Fprintln(a.out, "Alias: forward. Forward one or more guest loopback ports to local loopback listeners using a single reusable grant per port.")
		fmt.Fprintln(a.out, "Examples:")
		fmt.Fprintln(a.out, "  hbx port-forward my-sbx 3000")
		fmt.Fprintln(a.out, "  hbx port-forward my-sbx 8080:3000 5432")
		fmt.Fprintln(a.out, "  hbx --json port-forward my-sbx --bind ::1 0:5173")
		fs.SetOutput(a.out)
		fs.PrintDefaults()
	}
	if err := parse(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return err
	}
	if fs.NArg() < 2 {
		return usageError("port-forward requires SANDBOX and at least one [LOCAL:]REMOTE port")
	}
	specs, err := parsePortForwardSpecs(*bind, fs.Args()[1:])
	if err != nil {
		return &cliError{2, err}
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	sb, err := resolveSandbox(parent, c, fs.Arg(0))
	if err != nil {
		return err
	}
	tc := transport.NewClient("")
	defer tc.Close()
	if *derpMap != "" {
		tc.SetDERPMapURL(*derpMap)
	}

	type activeForward struct {
		spec     portForwardSpec
		grant    protocol.Grant
		session  *transport.PortForwardSession
		listener net.Listener
	}
	forwards := make([]activeForward, 0, len(specs))
	defer func() {
		for _, f := range forwards {
			_ = f.listener.Close()
			_ = f.session.Close()
		}
	}()

	var targetAddr string
	for _, spec := range specs {
		var conn protocol.Connection
		err := c.Do(parent, "POST", "/v1/connections", protocol.ConnectionRequest{
			SandboxID:     sb.ID,
			Action:        "port-forward",
			TargetPort:    spec.RemotePort,
			SourcePeerKey: tc.PeerKey(),
		}, &conn, "")
		if err != nil {
			return err
		}
		grant, err := initialPortForwardGrant(conn.Grant, sb.ID, tc.PeerKey(), sb.Project, spec.RemotePort, time.Now())
		if err != nil {
			return err
		}
		if targetAddr == "" {
			targetAddr = conn.Address
			tc.SetAddress(targetAddr)
		} else if conn.Address != targetAddr {
			return errors.New("target transport changed; reconnect required")
		}
		session, err := transport.NewPortForwardSession(tc, conn.Grant)
		if err != nil {
			return err
		}
		addr := net.JoinHostPort(*bind, strconv.Itoa(spec.LocalPort))
		if err := requireLoopbackListen(addr); err != nil {
			_ = session.Close()
			return err
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			_ = session.Close()
			return err
		}
		forwards = append(forwards, activeForward{
			spec:     spec,
			grant:    grant,
			session:  session,
			listener: ln,
		})
	}

	bindings := make([]portForwardBinding, 0, len(forwards))
	for _, f := range forwards {
		bindings = append(bindings, portForwardBinding{
			Sandbox:    sb.ID,
			Listen:     f.listener.Addr().String(),
			RemotePort: f.spec.RemotePort,
		})
	}
	if a.json {
		if err := a.print(struct {
			Sandbox  string               `json:"sandbox"`
			Forwards []portForwardBinding `json:"forwards"`
		}{Sandbox: sb.ID, Forwards: bindings}); err != nil {
			return err
		}
	} else {
		for _, b := range bindings {
			if _, err := fmt.Fprintf(a.out, "Forwarding %s -> %s:%d\n", b.Listen, sb.Name, b.RemotePort); err != nil {
				return err
			}
		}
	}

	runners := make([]portForwardRunner, 0, len(forwards))
	for _, fwd := range forwards {
		fwd := fwd
		runners = append(runners, portForwardRunner{
			remotePort: fwd.spec.RemotePort,
			closeFn: func() {
				_ = fwd.listener.Close()
				_ = fwd.session.Close()
			},
			maintainFn: func(pctx context.Context) error {
				return fwd.session.Maintain(pctx, func(checkCtx context.Context) (protocol.SignedGrant, error) {
					return renewPortForwardGrant(checkCtx, c, fwd.grant)
				})
			},
			forwardFn: func(pctx context.Context) error {
				return transport.Forward(pctx, fwd.listener, fwd.session.Dial)
			},
		})
	}
	return runPortForwards(parent, a.errout, runners)
}

type portForwardRunner struct {
	remotePort int
	closeFn    func()
	maintainFn func(context.Context) error
	forwardFn  func(context.Context) error
}

// runPortForwards isolates each forwarded port in its own child context so a
// single-port failure closes only that listener and session without interrupting
// healthy sibling ports. It waits for every listener and per-stream goroutine
// before returning.
func runPortForwards(parent context.Context, errout io.Writer, runners []portForwardRunner) error {
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	for _, runner := range runners {
		runner := runner
		wg.Add(1)
		go func() {
			defer wg.Done()
			portCtx, portCancel := context.WithCancel(parent)
			defer portCancel()
			defer runner.closeFn()

			var portWG sync.WaitGroup
			portErrCh := make(chan error, 2)
			report := func(err error) {
				if err == nil || errors.Is(err, context.Canceled) {
					return
				}
				if errors.Is(err, net.ErrClosed) && (portCtx.Err() != nil || parent.Err() != nil) {
					return
				}
				select {
				case portErrCh <- err:
				default:
				}
				portCancel()
			}
			portWG.Add(2)
			go func() {
				defer portWG.Done()
				report(runner.maintainFn(portCtx))
			}()
			go func() {
				defer portWG.Done()
				report(runner.forwardFn(portCtx))
			}()
			<-portCtx.Done()
			runner.closeFn()
			portWG.Wait()
			close(portErrCh)
			if parent.Err() != nil {
				return
			}
			for err := range portErrCh {
				if errout != nil {
					fmt.Fprintf(errout, "port-forward :%d stopped: %v\n", runner.remotePort, err)
				}
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				break
			}
		}()
	}
	wg.Wait()
	if parent.Err() != nil {
		return nil
	}
	return firstErr
}

func initialPortForwardGrant(signed protocol.SignedGrant, sandbox, peer, project string, port int, now time.Time) (protocol.Grant, error) {
	var g protocol.Grant
	if len(signed.Payload) > 16384 || len(signed.Signature) != 86 {
		return g, errors.New("invalid port-forward grant")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil || json.Unmarshal(raw, &g) != nil || !protocol.ValidID(g.ID) || g.Actor == "" || g.Project == "" || g.Project != project || g.TargetSandboxID != sandbox || g.SourcePeerKey != peer || g.Action != "port-forward" || g.ServiceID != "" || g.TargetPort != port || protocol.IsReservedGuestPort(g.TargetPort) || g.LinkID != "" || g.SourceNodeID != "" || g.SourceSandboxID != "" || g.SourceGeneration != 0 || g.TargetGeneration < 1 || !protocol.ValidID(g.TargetNodeID) || g.PolicyRevision < 1 || g.IssuedAt.After(now.Add(30*time.Second)) || !now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > 5*time.Minute || !g.ExpiresAt.After(g.IssuedAt) {
		return g, errors.New("port-forward grant scope or lifetime mismatch")
	}
	return g, nil
}

func renewPortForwardGrant(ctx context.Context, c *client.Client, grant protocol.Grant) (protocol.SignedGrant, error) {
	var renewed protocol.SignedGrant
	err := c.Do(ctx, "POST", "/v1/connections/"+grant.ID+"/renew", map[string]string{"source_peer_key": grant.SourcePeerKey}, &renewed, "")
	var api *client.Error
	if errors.As(err, &api) && (api.Status == 401 || api.Status == 403 || api.Status == 404 || api.Status == 409) {
		return renewed, fmt.Errorf("%w: port-forward renewal denied", transport.ErrPortForwardAuthorizationDenied)
	}
	return renewed, err
}
