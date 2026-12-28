package agent

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func (a *agent) dialSSH(ctx context.Context, b protocol.Sandbox, g protocol.Grant, p protocol.SSHProjection) (net.Conn, error) {
	return a.trackDial(func() (net.Conn, error) { return a.openSSH(ctx, b, g, p) })
}
func (a *agent) openSSH(ctx context.Context, b protocol.Sandbox, g protocol.Grant, p protocol.SSHProjection) (net.Conn, error) {
	if p.SandboxID != b.ID || p.Revision != g.SSHKeyRevision || p.BootID != b.BootID || b.BootID != g.TargetBootID || len(p.Keys) != 0 {
		return nil, errors.New("SSH projection mismatch")
	}
	if e := a.authorize(ctx, g); e != nil {
		return nil, e
	}
	ep, e := a.endpoint(ctx, b.ID)
	if e != nil {
		return nil, e
	}
	c, e := guest.NewSSH(ep).OpenIsolatedSSH(ctx, protocol.SSHServe{Version: 1, Profile: g.SSHProfile, HostKeySHA256: g.SSHHostKeySHA256, Projection: p})
	if e != nil {
		return nil, e
	}
	if e = a.authorize(ctx, g); e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}

func (a *agent) confirmSSH(ctx context.Context, req protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error) {
	var res protocol.SSHConfirmReply
	a.mu.RLock()
	epoch := a.invalidationEpoch
	a.mu.RUnlock()
	err := a.control.Do(ctx, "POST", a.leasePath("/v1/nodes/self/ssh-confirm"), req, &res, "")
	a.mu.RLock()
	defer a.mu.RUnlock()
	if epoch != a.invalidationEpoch || !a.desired.SupportsRevocationEvents || !a.desired.SupportsSSHAccessV1 {
		return protocol.SSHConfirmReply{}, transport.ErrSSHDenied
	}
	if a.cfg.Limits != nil {
		for id, p := range res.Allowed {
			if a.lease.ExpiresAt.Before(p.LeaseExpiry) {
				p.LeaseExpiry = a.lease.ExpiresAt
				res.Allowed[id] = p
			}
		}
	}
	return res, err
}

type sshCache struct {
	boot         string
	generation   int64
	host, signer string
	applied      map[string]protocol.SSHProjection
	refresh      time.Time
}

// Reconcile only sandboxes with keysets. An unsupported or unhealthy helper
// must never interrupt the existing commands/report loop.
func (a *agent) syncSSH(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	states := map[string]*sshCache{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.sshWake:
		case <-tick.C:
		}
		d, fresh := a.snapshot()
		if !fresh || !d.SupportsSSHAccessV1 || !d.SupportsRevocationEvents {
			clear(states)
			continue
		}
		keep := map[string]*sshCache{}
		for _, id := range d.SSHTargets {
			b, _, e := a.lookup(ctx, id, "")
			if e != nil || b.BootID == "" {
				continue
			}
			st := states[id]
			if st == nil || st.boot != b.BootID || st.generation != b.Generation || time.Now().After(st.refresh) {
				st = &sshCache{boot: b.BootID, generation: b.Generation, applied: map[string]protocol.SSHProjection{}, refresh: time.Now().Add(2 * time.Minute)}
			}
			sub, cancel := context.WithTimeout(ctx, 5*time.Second)
			e = a.reconcileSSH(sub, b, st)
			cancel()
			if e == nil {
				keep[id] = st
			}
		}
		states = keep
	}
}

func safeProjection(p protocol.SSHProjection, b protocol.Sandbox, host, signer string) bool {
	if p.SandboxID != b.ID || p.BootID != b.BootID || p.Revision < 1 || !protocol.ValidID(p.Slot) || protocol.SSHDigest(p.Keys) != p.Digest || len(p.Keys) > 8 {
		return false
	}
	for _, k := range p.Keys {
		canonical, _, e := protocol.CanonicalSSHKey(k)
		if e != nil || canonical != k || k == host || k == signer {
			return false
		}
	}
	return true
}

func (a *agent) reconcileSSH(ctx context.Context, b protocol.Sandbox, st *sshCache) error {
	done, e := a.begin(operation)
	if e != nil {
		return e
	}
	defer done()
	ep, e := a.endpoint(ctx, b.ID)
	if e != nil {
		return e
	}
	ssh := guest.NewSSH(ep)
	if st.host == "" {
		st.host, st.signer, e = ssh.VerifiedSSHKeys(ctx)
		if e != nil {
			return e
		}
	}
	req := protocol.SSHSyncRequest{SandboxID: b.ID, Generation: b.Generation, BootID: b.BootID, HostPublicKey: st.host}
	report := func(res any) error {
		req.Applied = req.Applied[:0]
		for _, ack := range st.applied {
			req.Applied = append(req.Applied, ack)
		}
		return a.control.Do(ctx, "POST", a.leasePath("/v1/nodes/self/ssh-sync"), req, res, "")
	}
	var res protocol.SSHSyncReply
	if e = report(&res); e != nil {
		return e
	}
	changed := false
	for _, p := range res.Desired {
		if !safeProjection(p, b, st.host, st.signer) {
			continue
		}
		if e = a.verifyLocalBootReady(b.ID, b.BootID); e != nil {
			return e
		}
		reply, e := ssh.Call(ctx, guest.Request{Action: "ssh-keys-apply", BootID: b.BootID, SSHKeys: &p})
		if e != nil {
			continue
		}
		ack := reply.SSHState
		if ack != nil && ack.SandboxID == b.ID && ack.BootID == b.BootID && ack.Slot == p.Slot && ack.Revision == p.Revision && ack.Digest == p.Digest && len(ack.Keys) == 0 {
			st.applied[p.Slot] = *ack
			changed = true
		}
	}
	// Acknowledge verified guest writes now, without waiting another tick.
	// A newer revision has its own wakeup; never loop on a bad projection.
	if changed {
		return report(nil)
	}
	return nil
}
