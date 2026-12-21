// node_fixture registers and probes a private project node using production protocols.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 5 {
		return errors.New("usage: node_fixture (pair|probe) alice.json node-state node-name-or-id")
	}
	mode, ownerConfig, state, ref := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	cfg, err := client.Load(ownerConfig)
	if err != nil {
		return err
	}
	c, err := client.New(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch mode {
	case "pair":
		return pair(ctx, c, cfg, state, ref)
	case "probe":
		return probe(ctx, c, ref)
	default:
		return errors.New("invalid private fixture mode")
	}
}

func pair(ctx context.Context, owner *client.Client, cfg client.Config, state, name string) error {
	if err := os.Mkdir(state, 0700); err != nil {
		return err
	}
	var session protocol.EnrollmentSession
	if err := owner.Do(ctx, "POST", "/v1/enrollment-sessions", protocol.EnrollmentSessionRequest{Project: cfg.Project}, &session, ""); err != nil {
		return err
	}
	cfg.Token = ""
	anon, err := client.New(cfg)
	if err != nil {
		return err
	}
	defer anon.Close()
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, signer)
	if err != nil {
		return err
	}
	claim := protocol.EnrollmentClaimRequest{
		AttemptID: protocol.NewID("attempt"),
		Name:      name, OS: "darwin", Arch: "arm64", Hostname: "private-vz",
		CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	}
	base := "/v1/enrollment-sessions/" + session.ID
	var challenge protocol.EnrollmentChallenge
	if err := anon.Do(ctx, "POST", base+"/claims", claim, &challenge, ""); err != nil {
		return err
	}
	limits := protocol.DefaultNodeLimits()
	approval := protocol.EnrollmentApproveRequest{AttemptID: claim.AttemptID, Fingerprint: challenge.Fingerprint, Limits: limits}
	if err := owner.Do(ctx, "POST", base+"/approve", approval, nil, ""); err != nil {
		return err
	}
	proof := protocol.EnrollmentProof(session.ID, claim.AttemptID, challenge.Challenge)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(signer, proof))
	request := protocol.EnrollmentExchangeRequest{AttemptID: claim.AttemptID, Challenge: challenge.Challenge, Signature: sig}
	var reply protocol.EnrollmentExchangeResponse
	if err := anon.Do(ctx, "POST", base+"/exchange", request, &reply, ""); err != nil {
		return err
	}
	en := reply.Enrollment
	if reply.State != "enrolled" || en == nil || en.Node.OwnerKind != "project" {
		return errors.New("project node enrollment failed")
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return err
	}
	rawLimits, err := json.Marshal(reply.Limits)
	if err != nil {
		return err
	}
	cfg.NodeID, cfg.Project = en.Node.ID, en.Node.Project
	cfg.CertFile = filepath.Join(state, "device.pem")
	cfg.KeyFile = filepath.Join(state, "device-key.pem")
	cfg.CAFile = filepath.Join(state, "ca.pem")
	files := map[string][]byte{
		cfg.CertFile: []byte(en.Certificate), cfg.KeyFile: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		cfg.CAFile: []byte(en.CA), filepath.Join(state, "grant-public-key"): []byte(en.GrantPublicKey),
		filepath.Join(state, "limits.json"): rawLimits,
	}
	for path, data := range files {
		if err := os.WriteFile(path, data, 0600); err != nil {
			return err
		}
	}
	return client.Save(filepath.Join(state, "node.json"), cfg)
}

func probe(ctx context.Context, owner *client.Client, node string) error {
	check := transport.NewClient("")
	defer check.Close()
	nonce := protocol.NewID("nonce")
	base := "/v1/nodes/" + node
	input := protocol.NodeProbeRequest{SourcePeerKey: check.PeerKey(), Nonce: nonce}
	var connection protocol.Connection
	if err := owner.Do(ctx, "POST", base+"/probe-grants", input, &connection, ""); err != nil {
		return err
	}
	check.SetAddress(connection.Address)
	result, err := check.Probe(ctx, connection.Grant)
	if err != nil {
		return err
	}
	body, err := base64.RawURLEncoding.DecodeString(connection.Grant.Payload)
	if err != nil {
		return err
	}
	var grant protocol.Grant
	if err := json.Unmarshal(body, &grant); err != nil {
		return err
	}
	if result.Nonce != nonce || grant.TargetNodeID != node || grant.ID == "" {
		return errors.New("project node transport probe did not verify")
	}
	return owner.Do(ctx, "POST", base+"/probe-results", protocol.NodeProbeResultRequest{GrantID: grant.ID, Nonce: nonce}, nil, "")
}
