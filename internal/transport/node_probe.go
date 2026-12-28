package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// NodeProbeResult is deliberately limited to a challenge and protocol version.
// The probe never resolves a host path, launches a command or dials a user port.
type NodeProbeResult struct {
	Nonce   string `json:"nonce"`
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
}

func (c *Client) Probe(ctx context.Context, signed protocol.SignedGrant) (NodeProbeResult, error) {
	ctx = diag.Begin(ctx)
	diag.Mark(ctx, "probe")
	defer diag.Mark(ctx, "probe_close")
	var g protocol.Grant
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil || json.Unmarshal(raw, &g) != nil || g.Action != "node-probe" || !protocol.ValidID(g.ProbeNonce) {
		return NodeProbeResult{}, errors.New("node probe grant required")
	}
	conn, err := c.open(ctx, protocol.ConnectHeader{Grant: signed})
	if err != nil {
		return NodeProbeResult{}, err
	}
	defer conn.Close()
	var result NodeProbeResult
	if err = readFrame(conn, &result); err != nil {
		return result, err
	}
	if result.Error != "" || result.Nonce != g.ProbeNonce || result.Version != protocol.Version {
		return NodeProbeResult{}, errors.New("node probe challenge failed")
	}
	diag.Mark(ctx, "probe_result")
	return result, nil
}
