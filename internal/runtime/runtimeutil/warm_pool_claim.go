package runtimeutil

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const BlankProbe = "set -e; test -f /run/hybridbox-blank; test ! -e /etc/hybridbox/sandbox-id; echo blank; cat /proc/sys/kernel/random/boot_id; mountpoint -q /workspace; test -x /usr/local/bin/sbx-guest-helper"

// RotateWarmKeys authenticates the one-shot handoff with the old pin.
// Reconnect using only the new management credential and new host pin.
func RotateWarmKeys(ctx context.Context, run Runner, ep protocol.GuestEndpoint, dir, id, boot, digest string) error {
	host, port, err := net.SplitHostPort(ep.Address)
	if err != nil || net.ParseIP(host) == nil || !protocol.ValidID(id) || !WarmBootID.MatchString(boot) || !ValidSHA(digest) {
		return errors.New("invalid claim endpoint")
	}
	key := filepath.Join(dir, "user_key")
	if _, err = run.Run(ctx, nil, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key); err != nil {
		return err
	}
	raw, err := os.ReadFile(key + ".pub")
	pub := WarmKey(string(raw))
	if err != nil || pub == "" {
		return errors.New("invalid management public key")
	}
	c := &WarmClaim{SandboxID: id, AuthorizedKey: pub, Entropy: make([]byte, 64)}
	rand.Read(c.Entropy)
	body, err := json.Marshal(map[string]any{"action": "claim-warm-vm", "boot_id": boot, "warm_claim": c})
	if err != nil {
		return err
	}
	ssh := func(ep protocol.GuestEndpoint, input []byte, cmd string) ([]byte, error) {
		return run.Run(ctx, nil, input, "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile="+ep.KnownHostsPath, "-i", ep.PrivateKeyPath, "-p", port, "sbx@"+host, cmd)
	}
	out, err := ssh(ep, body, "sudo -n /usr/local/bin/sbx-guest-helper")
	var reply struct {
		Error     string `json:"error"`
		SandboxID string `json:"sandbox_id"`
		BootID    string `json:"boot_id"`
		HostKey   string `json:"host_key"`
	}
	if err != nil || json.Unmarshal(out, &reply) != nil || reply.Error != "" || reply.SandboxID != id || reply.BootID != boot || WarmKey(reply.HostKey) == "" {
		return errors.New("guest refused warm handoff")
	}
	old, err := os.ReadFile(filepath.Join(filepath.Dir(ep.PrivateKeyPath), "host_key.pub"))
	if err != nil || WarmKey(string(old)) == "" || WarmKey(string(old)) == WarmKey(reply.HostKey) {
		return errors.New("guest host key was not rotated")
	}
	ep.KnownHostsPath = filepath.Join(dir, "known_hosts")
	ep.PrivateKeyPath = key
	pin := WarmKey(reply.HostKey) + "\n"
	if err = AtomicWrite(filepath.Join(dir, "host_key.pub"), []byte(pin), 0600); err != nil {
		return err
	}
	if err = AtomicWrite(ep.KnownHostsPath, []byte("["+host+"]:"+port+" "+pin), 0600); err != nil {
		return err
	}
	for i := 0; i < 5; i++ {
		out, err = ssh(ep, nil, HelperDigestCommand)
		if err == nil && CheckHelperDigest(out, digest) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("could not confirm rotated guest credentials")
}
