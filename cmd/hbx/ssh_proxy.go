package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func sshInfo(ctx context.Context, c *client.Client, sb protocol.Sandbox) (protocol.SSHBinding, error) {
	var b protocol.SSHBinding
	if !protocol.ValidID(sb.ID) {
		return b, errors.New("invalid SSH sandbox")
	}
	if e := c.Do(ctx, "GET", "/v1/sandboxes/"+sb.ID+"/ssh/info", nil, &b, ""); e != nil {
		return b, e
	}
	k, fp, e := protocol.CanonicalSSHKey(b.HostPublicKey)
	if e != nil || k != b.HostPublicKey || fp != b.HostKeySHA256 || b.SandboxID != sb.ID || b.NodeID != sb.NodeID || b.Project != sb.Project || b.Generation != sb.Generation || b.BootID == "" || b.BootID != sb.BootID || b.Profile != protocol.SSHShell || b.Subject == "" || b.KeyRevision < 1 || b.PinRevision < 1 || !transport.ValidPeerKey(b.NodePeerKey) {
		return b, errors.New("invalid or stale SSH identity")
	}
	return b, nil
}

func (l sshLocal) matches(b protocol.SSHBinding) bool {
	return b.Project == l.Project && b.Subject == l.Subject && b.SandboxID == l.SandboxID && b.NodeID == l.NodeID && b.PinRevision == l.PinRevision && b.HostPublicKey == l.HostKey && b.HostKeySHA256 == l.Fingerprint
}

func sshProxyGrant(conn protocol.Connection, b protocol.SSHBinding, peer string) (protocol.Grant, error) {
	if conn.SSH == nil || *conn.SSH != b {
		return protocol.Grant{}, errors.New("SSH binding changed, reconnect")
	}
	if e := transport.ValidateAddress(conn.Address, b.NodePeerKey); e != nil {
		return protocol.Grant{}, e
	}
	g, e := transport.SSHGrant(conn.Grant, time.Now())
	if e != nil {
		return protocol.Grant{}, e
	}
	if g.SourcePeerKey != peer || g.TargetSandboxID != b.SandboxID || g.Project != b.Project || g.TargetNodeID != b.NodeID || g.Actor != b.Subject || g.TargetBootID != b.BootID || g.TargetGeneration != b.Generation || g.TargetLeaseEpoch != b.LeaseEpoch || g.SSHProfile != b.Profile || g.SSHHostKeySHA256 != b.HostKeySHA256 || g.SSHKeyRevision != b.KeyRevision {
		return protocol.Grant{}, errors.New("SSH grant scope mismatch")
	}
	return g, nil
}

// run prints this error only on stderr. Never write a diagnostic to the
// binary ProxyCommand stream or infer revocation from a bare connection reset.
func sshProxyDiagnostic(err error) error {
	var api *client.Error
	switch {
	case errors.Is(err, transport.ErrSSHControlUnreachable):
		return &cliError{75, fmt.Errorf("control_unreachable: %w. Check node connectivity to the control plane and reconnect", transport.ErrSSHControlUnreachable)}
	case errors.Is(err, transport.ErrSSHDenied), errors.Is(err, transport.ErrPortForwardAuthorizationDenied),
		errors.As(err, &api) && (api.Status == 401 || api.Status == 403 || api.Code == "access_revoked" || api.Code == "invalid_grant"):
		return &cliError{3, fmt.Errorf("denied: %w. Check your login, sandbox permissions and enrolled public key", transport.ErrSSHDenied)}
	default:
		return err
	}
}

func (a *app) sshProxy(parent context.Context, args []string) (result error) {
	defer func() { result = sshProxyDiagnostic(result) }()
	if a.json {
		return errors.New("ssh-proxy requires binary stdio, --json is not supported")
	}
	fs := a.flags("ssh-proxy")
	// Even explicit help must keep ProxyCommand stdout binary-only.
	fs.Usage = func() {
		fs.SetOutput(a.errout)
		fs.PrintDefaults()
	}
	id := fs.String("binding", "", "immutable local binding ID")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 1 {
		return errors.New("ssh-proxy requires one sandbox")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var local sshLocal
	if *id != "" {
		root, e := sshRoot()
		if e != nil {
			return e
		}
		local, e = readSSHLocal(root, *id)
		if e != nil {
			return e
		}
		path, e := filepath.Abs(a.readConfigPath())
		if e != nil || local.ClientPath != path || local.SandboxID != fs.Arg(0) {
			return errors.New("SSH binding target mismatch")
		}
	}
	c, cfg, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	if *id != "" {
		ca, e := sshTrust(cfg)
		if e != nil || cfg.URL != local.Origin || ca != local.CAHash {
			return errors.New("SSH control trust changed")
		}
	}
	sb, e := resolveSandbox(ctx, c, fs.Arg(0))
	if e != nil {
		return e
	}
	b, e := sshInfo(ctx, c, sb)
	if e != nil {
		return e
	}
	if *id != "" && !local.matches(b) {
		return errors.New("pinned SSH identity changed")
	}
	tc := transport.NewClient("")
	defer tc.Close()
	var conn protocol.Connection
	req := protocol.ConnectionRequest{SandboxID: b.SandboxID, Action: protocol.ActionSSHTunnel, SSHProfile: protocol.SSHShell, SourcePeerKey: tc.PeerKey()}
	if e = c.Do(ctx, "POST", "/v1/connections", req, &conn, ""); e != nil {
		return e
	}
	g, e := sshProxyGrant(conn, b, tc.PeerKey())
	if e != nil {
		return e
	}
	tc.SetAddress(conn.Address)
	session, e := transport.NewSSHSession(tc, conn.Grant)
	if e != nil {
		return e
	}
	defer session.Close()
	stream, e := session.Dial(ctx)
	if e != nil {
		return e
	}
	defer stream.Close()
	done := make(chan error, 3)
	go func() {
		done <- session.Maintain(ctx, func(ctx context.Context) (protocol.SignedGrant, error) { return renewPortForwardGrant(ctx, c, g) })
	}()
	go func() {
		_, err := io.Copy(stream, a.in)
		if err == nil {
			if w, ok := stream.(interface{ CloseWrite() error }); ok {
				if w.CloseWrite() == nil {
					return
				}
			}
		}
		done <- err
	}()
	go func() { _, err := io.Copy(a.out, stream); done <- err }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return session.SSHDisconnect(ctx, tc, stream, err)
	}
}
