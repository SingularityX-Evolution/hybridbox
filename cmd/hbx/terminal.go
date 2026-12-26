package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

var errTerminalRenewalUnsupported = errors.New("terminal node does not support authorization renewal; upgrade the node agent and reconnect")

// terminal deliberately uses a structured byte protocol rather than requiring a
// host TTY. The local Web bridge can carry keys, resize and output independently.
func (a *app) terminal(parent context.Context, args []string) error {
	fs := a.flags("terminal")
	cols := fs.Int("cols", 100, "terminal columns (2..500)")
	rows := fs.Int("rows", 30, "terminal rows (1..300)")
	derpMap := fs.String("derp-map", "", "explicit DERP map URL")
	if err := parse(fs, args); err != nil {
		return err
	}
	request := protocol.TerminalRequest{Cols: *cols, Rows: *rows}
	if err := request.Validate(); err != nil {
		return &cliError{2, err}
	}
	if fs.NArg() != 1 {
		return usageError("terminal requires one sandbox")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	encoder := json.NewEncoder(a.out)
	unknown := func(err error) error {
		message := "terminal disconnected or unavailable; do not replay input"
		if errors.Is(err, errTerminalRenewalUnsupported) {
			message = errTerminalRenewalUnsupported.Error()
		}
		_ = encoder.Encode(protocol.TerminalMessage{Type: "exit", State: "unknown", ExitCode: -1, Error: message})
		return err
	}
	c, _, err := a.open()
	if err != nil {
		return unknown(err)
	}
	defer c.Close()
	sandbox, err := resolveSandbox(ctx, c, fs.Arg(0))
	if err != nil {
		return unknown(err)
	}
	tc := transport.NewClient("")
	defer tc.Close()
	if *derpMap != "" {
		tc.SetDERPMapURL(*derpMap)
	}
	var connection protocol.Connection
	if err := c.Do(ctx, "POST", "/v1/connections", protocol.ConnectionRequest{SandboxID: sandbox.ID, Action: "exec", SourcePeerKey: tc.PeerKey()}, &connection, ""); err != nil {
		return unknown(err)
	}
	grant, err := initialTerminalGrant(connection.Grant, sandbox.ID, tc.PeerKey(), sandbox.Project, time.Now())
	if err != nil {
		return unknown(err)
	}
	tc.SetAddress(connection.Address)
	stream, err := tc.Terminal(ctx, connection.Grant, request)
	if err != nil {
		return unknown(err)
	}
	defer stream.Close()
	if !stream.Renewable() {
		return unknown(errTerminalRenewalUnsupported)
	}
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		_ = transport.MaintainTerminalAuthorization(ctx, stream, connection.Grant, func(checkCtx context.Context) (protocol.SignedGrant, error) {
			return renewTerminalGrant(checkCtx, c, grant)
		})
	}()
	defer func() { cancel(); _ = stream.Close(); <-renewDone }()
	go func() {
		defer stream.Close()
		_ = sendTerminalInput(a.in, stream.Send)
	}()
	for {
		message, err := stream.Receive()
		if err != nil {
			return unknown(fmt.Errorf("terminal outcome unknown: %w", err))
		}
		if err := encoder.Encode(message); err != nil {
			return err
		}
		if message.Type == "exit" {
			if message.State != "completed" {
				return errors.New("terminal result unknown; do not replay input")
			}
			if message.ExitCode != 0 {
				return &exitError{code: max(1, min(255, message.ExitCode)), message: "guest shell exited"}
			}
			return nil
		}
	}
}

func initialTerminalGrant(signed protocol.SignedGrant, sandbox, peer, project string, now time.Time) (protocol.Grant, error) {
	var g protocol.Grant
	if len(signed.Payload) > 16384 || len(signed.Signature) != 86 {
		return g, errors.New("invalid terminal grant")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil || json.Unmarshal(raw, &g) != nil || !protocol.ValidID(g.ID) || g.Actor == "" || g.Project == "" || g.Project != project || g.TargetSandboxID != sandbox || g.SourcePeerKey != peer || g.Action != "exec" || g.ServiceID != "" || g.LinkID != "" || g.SourceNodeID != "" || g.SourceSandboxID != "" || g.SourceGeneration != 0 || g.TargetGeneration < 1 || !protocol.ValidID(g.TargetNodeID) || g.PolicyRevision < 1 || g.IssuedAt.After(now.Add(30*time.Second)) || !now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > 5*time.Minute || !g.ExpiresAt.After(g.IssuedAt) {
		return g, errors.New("terminal grant scope or lifetime mismatch")
	}
	return g, nil
}

func renewTerminalGrant(ctx context.Context, c *client.Client, grant protocol.Grant) (protocol.SignedGrant, error) {
	var renewed protocol.SignedGrant
	err := c.Do(ctx, "POST", "/v1/connections/"+grant.ID+"/renew", map[string]string{"source_peer_key": grant.SourcePeerKey}, &renewed, "")
	var api *client.Error
	if errors.As(err, &api) && (api.Status == 401 || api.Status == 403 || api.Status == 404 || api.Status == 409) {
		return renewed, fmt.Errorf("%w: terminal renewal denied", transport.ErrTerminalAuthorizationDenied)
	}
	return renewed, err
}

func sendTerminalInput(input io.Reader, send func(protocol.TerminalMessage) error) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 128<<10)
	for scanner.Scan() {
		var message protocol.TerminalMessage
		if err := json.Unmarshal(scanner.Bytes(), &message); err != nil {
			return err
		}
		if err := message.ValidateInput(); err != nil {
			return err
		}
		if err := send(message); err != nil {
			return err
		}
		if message.Type == "close" {
			return nil
		}
	}
	return scanner.Err()
}
