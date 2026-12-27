// Package authz signs short-lived capabilities issued by the control plane.
package authz

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const MaxGrantTTL = 5 * time.Minute

// MaxGrantClockSkew bounds how far a receiver's clock may lag the issuer.
// Five seconds covers ordinary drift and stays below the 30s renewal lead
// for a full-length grant. Never add this allowance to a deadline or TTL.
const MaxGrantClockSkew = 5 * time.Second

var (
	ErrGrantClockSkew = errors.New("grant timestamp outside allowed clock skew (check system clock)")
	ErrGrantExpired   = errors.New("grant expired (check system clock and reconnect)")
)

// ValidateGrantTime checks the signed interval against a receiver's clock.
// It does not authenticate the grant. Only issuance has a skew allowance.
func ValidateGrantTime(g protocol.Grant, now time.Time) error {
	if g.IssuedAt.IsZero() || !g.ExpiresAt.After(g.IssuedAt) || g.ExpiresAt.Sub(g.IssuedAt) > MaxGrantTTL {
		return errors.New("grant lifetime exceeds five minutes or is invalid")
	}
	if g.IssuedAt.After(now.Add(MaxGrantClockSkew)) {
		return ErrGrantClockSkew
	}
	if !now.Before(g.ExpiresAt) {
		return ErrGrantExpired
	}
	return nil
}

var peerKeyPattern = regexp.MustCompile(`^nodekey:[0-9a-f]{64}$`)

// Sign serializes a versioned struct, rather than signing caller-supplied JSON.
func Sign(private ed25519.PrivateKey, g protocol.Grant) (protocol.SignedGrant, error) {
	if len(private) != ed25519.PrivateKeySize {
		return protocol.SignedGrant{}, errors.New("invalid grant signing key")
	}
	if err := validate(g, g.IssuedAt); err != nil {
		return protocol.SignedGrant{}, err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return protocol.SignedGrant{}, err
	}
	return protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(raw), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, raw))}, nil
}

func Verify(public ed25519.PublicKey, signed protocol.SignedGrant, now time.Time) (protocol.Grant, error) {
	var g protocol.Grant
	if len(public) != ed25519.PublicKeySize || len(signed.Payload) > 16384 || len(signed.Signature) != 86 {
		return g, errors.New("invalid signed grant")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil {
		return g, errors.New("invalid grant encoding")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || !ed25519.Verify(public, raw, sig) {
		return g, errors.New("invalid grant signature")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&g); err != nil {
		return g, errors.New("invalid grant payload")
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return g, errors.New("noncanonical grant payload")
	}
	if err := validate(g, now); err != nil {
		return g, err
	}
	return g, nil
}

func validate(g protocol.Grant, now time.Time) error {
	if !protocol.ValidID(g.ID) || g.Actor == "" || g.Project == "" || !peerKeyPattern.MatchString(g.SourcePeerKey) || g.SourcePeerKey == "nodekey:"+strings.Repeat("0", 64) || !protocol.ValidID(g.TargetNodeID) {
		return errors.New("grant identity is incomplete")
	}
	if g.Action != "node-probe" && (!protocol.ValidID(g.TargetSandboxID) || g.TargetGeneration < 1 || g.ProbeNonce != "") {
		return errors.New("sandbox grant identity is incomplete")
	}
	if err := ValidateGrantTime(g, now); err != nil {
		return err
	}
	if g.Action != protocol.ActionSSHTunnel && g.HasSSHScope() {
		return errors.New("unexpected SSH scope")
	}
	switch g.Action {
	case protocol.ActionSSHTunnel:
		if !g.ValidSSHScope() || !protocol.ValidID(g.Project) || !utf8.ValidString(g.Actor) || strings.TrimSpace(g.Actor) != g.Actor || strings.IndexFunc(g.Actor, unicode.IsControl) >= 0 {
			return errors.New("invalid SSH grant scope")
		}
	case "node-probe":
		if !protocol.ValidID(g.ProbeNonce) || g.TargetLeaseEpoch < 1 || g.TargetSandboxID != "" || g.TargetGeneration != 0 || g.ServiceID != "" || g.TargetPort != 0 || g.LinkID != "" || g.SourceNodeID != "" || g.SourceSandboxID != "" || g.ExpiresAt.Sub(g.IssuedAt) > 15*time.Second {
			return errors.New("invalid node probe scope")
		}
	case "egress":
		// Actor carries the OIDC subject. TargetSandboxID and generation bind
		// this tunnel to the requesting workload on the compute host.
		if !protocol.ValidID(g.Project) || !utf8.ValidString(g.Actor) || strings.TrimSpace(g.Actor) != g.Actor || strings.IndexFunc(g.Actor, unicode.IsControl) >= 0 || g.ServiceID != "" || g.TargetPort != 0 || g.LinkID != "" {
			return errors.New("invalid egress grant scope")
		}
	case "exec":
		if g.ServiceID != "" || g.TargetPort != 0 || g.LinkID != "" || g.SourceSandboxID != "" {
			return errors.New("exec grant cannot carry a service, target port or source sandbox")
		}
	case "connect":
		if !protocol.ValidID(g.ServiceID) || g.TargetPort != 0 {
			return errors.New("connect requires registered service without target port")
		}
	case "port-forward":
		if g.ServiceID != "" || g.LinkID != "" || g.SourceNodeID != "" || g.SourceSandboxID != "" || g.SourceGeneration != 0 || g.SourceLeaseEpoch != 0 {
			return errors.New("port-forward grant cannot carry service or link source")
		}
		if g.TargetPort < 1 || g.TargetPort > 65535 || protocol.IsReservedGuestPort(g.TargetPort) {
			return errors.New("port-forward requires an allowed guest port")
		}
	default:
		return fmt.Errorf("unsupported grant action %q", g.Action)
	}
	if g.LinkID != "" {
		if !protocol.ValidID(g.LinkID) || !protocol.ValidID(g.SourceSandboxID) || !protocol.ValidID(g.SourceNodeID) || g.SourceGeneration < 1 {
			return errors.New("link source identity is incomplete")
		}
	} else if g.Action == "egress" {
		if (g.SourceNodeID != "" && !protocol.ValidID(g.SourceNodeID)) || g.SourceSandboxID != "" || g.SourceGeneration != 0 {
			return errors.New("invalid egress source identity")
		}
	} else if g.SourceSandboxID != "" || g.SourceNodeID != "" || g.SourceGeneration != 0 {
		return errors.New("sandbox source requires a link")
	}
	if g.PolicyRevision < 0 {
		return errors.New("invalid policy revision")
	}
	if g.SourceLeaseEpoch < 0 || g.TargetLeaseEpoch < 0 || (g.SourceLeaseEpoch != 0 && g.SourceNodeID == "") {
		return errors.New("invalid lease epoch")
	}
	return nil
}
