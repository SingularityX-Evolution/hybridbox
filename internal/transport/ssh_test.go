package transport

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestSSHStreamConfirmation(t *testing.T) {
	for _, mode := range []string{"deny", "in-flight", "partition", "lease", "revoke", "stop", "renew"} {
		check := func(t *testing.T) {
			s, g, priv, _, _ := portForwardTestFixture(t, time.Minute)
			s.cfg.SSHConfirmPolicy = testSSHPolicy(t)
			sb := testState()
			sb.BootID = "boot-one"
			s.cfg.Lookup = policyServer(sb).cfg.Lookup
			pf := g
			g.Action = protocol.ActionSSHTunnel
			g.TargetPort = 0
			g.TargetBootID = sb.BootID
			g.SSHKeyRevision = 5
			g.SSHProfile = protocol.SSHShell
			g.SSHHostKeySHA256 = "SHA256:" + strings.Repeat("A", 43)
			if sameRenewableScope(g, pf) || sameRenewableScope(pf, g) {
				t.Fatal("cross renewal")
			}
			if mode == "lease" {
				g.TargetLeaseEpoch = 1
			}
			var calls atomic.Int32
			var started atomic.Bool
			dialed := make(chan struct{})
			s.cfg.ConfirmSSH = func(ctx context.Context, r protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error) {
				n := calls.Add(1)
				c := r.Sessions[0]
				if (n == 1) != c.Open {
					t.Error("unexpected consume flag")
				}
				if mode == "in-flight" {
					<-ctx.Done()
					return protocol.SSHConfirmReply{}, ctx.Err()
				}
				if mode == "partition" && n > 1 {
					return protocol.SSHConfirmReply{}, context.DeadlineExceeded
				}
				res := protocol.SSHConfirmReply{Nonce: r.Nonce, Allowed: map[string]protocol.SSHPermit{}}
				if mode != "deny" {
					p := protocol.SSHPermit{Projection: protocol.SSHProjection{Slot: "slot-x", SandboxID: sb.ID, BootID: sb.BootID, Revision: 5, Digest: protocol.SSHDigest(nil)}}
					if mode == "lease" {
						p.LeaseExpiry = time.Now().Add(150 * time.Millisecond)
					}
					res.Allowed[c.SessionID] = p
				}
				return res, nil
			}
			s.cfg.DialSSH = func(ctx context.Context, _ protocol.Sandbox, _ protocol.Grant, p protocol.SSHProjection) (net.Conn, error) {
				if calls.Load() == 0 || p.Slot != "slot-x" {
					t.Error("unconfirmed dial")
				}
				started.Store(true)
				close(dialed)
				a, b := net.Pipe()
				go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
				return a, nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			server, client := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			go s.handleWithPeer(ctx, server, g.SourcePeerKey)
			start := time.Now()
			if e := writeFrame(client, protocol.ConnectHeader{Grant: signPortForwardGrant(t, priv, g), StreamID: "stream-one"}); e != nil {
				t.Fatal(e)
			}
			if mode == "in-flight" {
				synctest.Wait()
				s.CloseActiveStreams()
			}
			var r response
			err := readFrame(client, &r)
			if mode == "deny" || mode == "in-flight" {
				if r.OK || started.Load() || calls.Load() == 0 || time.Since(start) >= time.Second {
					t.Fatalf("opened or late: %+v %v", r, err)
				}
				return
			}
			if err != nil || !r.OK || !r.StreamRenewal {
				t.Fatalf("admission: %+v %v", r, err)
			}
			<-dialed
			if mode == "renew" {
				time.Sleep(time.Millisecond) // advance the fake issuer clock
				next := g
				next.IssuedAt = time.Now()
				next.ExpiresAt = next.IssuedAt.Add(2 * time.Minute)
				if err = sendOOBRenewal(ctx, s, signPortForwardGrant(t, priv, next), g.SourcePeerKey, "stream-one"); err != nil {
					t.Fatal(err)
				}
				wrong := next
				wrong.SSHKeyRevision++
				if sendOOBRenewal(ctx, s, signPortForwardGrant(t, priv, wrong), g.SourcePeerKey, "stream-one") == nil {
					t.Fatal("changed key revision")
				}
				if sendOOBRenewal(ctx, s, signPortForwardGrant(t, priv, pf), g.SourcePeerKey, "stream-one") == nil {
					t.Fatal("port-forward renewed SSH")
				}
			}
			if _, err = client.Write([]byte("SSH-2.0")); err != nil {
				t.Fatal(err)
			}
			var banner [7]byte
			if _, err = io.ReadFull(client, banner[:]); err != nil || string(banner[:]) != "SSH-2.0" {
				t.Fatal("raw stream corrupted", err)
			}
			switch mode {
			case "revoke", "renew":
				s.Revoke(g.ID)
			case "stop":
				s.CloseActiveStreams()
			}
			if n, e := client.Read(banner[:]); n != 0 || e == nil {
				t.Fatal("stream remained open")
			}
			elapsed := time.Since(start)
			if mode == "partition" && elapsed != 4*time.Second || mode != "partition" && elapsed >= time.Second || mode == "lease" && elapsed != 150*time.Millisecond {
				t.Fatalf("unexpected disconnect %v", elapsed)
			}
		}
		t.Run(mode, func(t *testing.T) { synctest.Test(t, check) })
	}
}

func TestSSHGuardNeverResurrects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	g := &sshGuard{ctx: ctx, cancel: cancel, client: a, deadline: time.Now().Add(-time.Millisecond)}
	if _, e := (guardedConn{a, g}).Write([]byte{1}); e == nil {
		t.Fatal("expired write accepted")
	}
	g.accept(time.Now(), protocol.SSHPermit{})
	if ctx.Err() == nil || g.extend(time.Now().Add(time.Minute)) == nil {
		t.Fatal("late confirmation resurrected stream")
	}
}
