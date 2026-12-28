package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent/sshconfirm"
	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

func sshConfirmControl(t *testing.T, handler http.HandlerFunc) *client.Client {
	t.Helper()
	control := httptest.NewTLSServer(handler)
	t.Cleanup(control.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cc, err := client.New(client.Config{URL: control.URL, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cc.Close)
	return cc
}

func TestSSHConfirmLocalInvalidation(t *testing.T) {
	for _, mode := range []string{"epoch", "events", "ssh"} {
		t.Run(mode, func(t *testing.T) {
			a := &agent{desired: protocol.Desired{SupportsSSHAccessV1: true, SupportsRevocationEvents: true}}
			a.control = sshConfirmControl(t, func(w http.ResponseWriter, r *http.Request) {
				// Change the local gate after confirmSSH has captured its epoch.
				a.mu.Lock()
				switch mode {
				case "epoch":
					a.invalidationEpoch++
				case "events":
					a.desired.SupportsRevocationEvents = false
				case "ssh":
					a.desired.SupportsSSHAccessV1 = false
				}
				a.mu.Unlock()
				if mode == "events" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(protocol.SSHConfirmReply{Nonce: "nonce-one"})
			})
			reply, err := a.confirmSSH(t.Context(), protocol.SSHConfirmRequest{Nonce: "nonce-one"})
			if !errors.Is(err, transport.ErrSSHDenied) || reply.Nonce != "" || reply.Allowed != nil {
				t.Fatalf("invalidated confirmation: %+v, %v", reply, err)
			}
			b, e := sshconfirm.New()
			if e != nil {
				t.Fatal(e)
			}
			if delay, transient := b.Result(err, time.Now().Add(b.Window())); transient || delay != 0 {
				t.Fatal("local denial entered grace")
			}
		})
	}
}

// Measure actual teardown and the separate diagnostic RPC over an encrypted
// loopback stream. A local HTTPS stub orders the responses using barriers.
func TestSSHConfirmLoopback(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	relay, err := transport.NewLocalRelay(t.Context(), "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	for _, mode := range []string{"events", "missing", "401", "403", "404", "partition"} {
		for _, grace := range []bool{false, true} {
			if mode == "partition" && !grace {
				continue
			}
			t.Run(fmt.Sprintf("%s/grace=%t", mode, grace), func(t *testing.T) {
				t.Setenv("HBX_SSH_CONFIRM_TIMEOUT", "750ms")
				t.Setenv("HBX_SSH_CONFIRM_GRACE", "2s")
				t.Setenv("HBX_SSH_CONFIRM_COOLDOWN", "2s")
				policy, err := sshconfirm.New()
				if err != nil {
					t.Fatal(err)
				}
				sb := protocol.Sandbox{ID: "sbx-one", NodeID: "node-one", Project: "project", Generation: 1, Desired: "running", Observed: "running", Readiness: "ready", BootID: "boot-one"}
				const id = "grant-one"
				var calls atomic.Int32
				trigger := make(chan struct{})
				release := make(chan struct{})
				var eventSent atomic.Bool
				cc := sshConfirmControl(t, func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/nodes/self/events":
						if !eventSent.Swap(true) {
							select {
							case <-release:
								_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 1, RevokedGrants: []string{id}})
							case <-r.Context().Done():
							}
						} else {
							<-r.Context().Done()
						}
					case "/v1/nodes/self/ssh-confirm":
						var q protocol.SSHConfirmRequest
						if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.Sessions) != 1 {
							t.Error("invalid batch")
							w.WriteHeader(400)
							return
						}
						n := calls.Add(1)
						if n == 1 {
							p := protocol.SSHPermit{Projection: protocol.SSHProjection{SandboxID: sb.ID, BootID: sb.BootID, Revision: 1, Slot: "slot-one", Digest: protocol.SSHDigest(nil)}}
							_ = json.NewEncoder(w).Encode(protocol.SSHConfirmReply{Nonce: q.Nonce, Allowed: map[string]protocol.SSHPermit{q.Sessions[0].SessionID: p}})
							return
						}
						if grace && n == 2 || mode == "partition" {
							w.WriteHeader(503)
							return
						}
						select {
						case trigger <- struct{}{}:
						case <-r.Context().Done():
							return
						}
						if mode == "events" {
							<-r.Context().Done()
							return
						}
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
						if mode == "missing" {
							_ = json.NewEncoder(w).Encode(protocol.SSHConfirmReply{Nonce: q.Nonce})
						} else {
							w.WriteHeader(map[string]int{"401": 401, "403": 403, "404": 404}[mode])
						}
					default:
						t.Errorf("unexpected path %s", r.URL.Path)
						w.WriteHeader(404)
					}
				})
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				a := &agent{cfg: Config{UpdateMode: "security-only"}, control: cc, desired: protocol.Desired{SupportsComponentStatusV1: true, SupportsSSHAccessV1: true, SupportsRevocationEvents: true}}
				pub, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				s, err := transport.NewServer(ctx, transport.Config{
					NodeID: sb.NodeID, KeyPath: filepath.Join(t.TempDir(), "peer.json"), Region: relay.Region, GrantPublicKey: pub,
					SSHConfirmPolicy: policy, ConfirmSSH: a.confirmSSH,
					Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
						return sb, protocol.Service{}, nil
					},
					Authorize: func(context.Context, protocol.Grant) error { return nil },
					DialSSH: func(context.Context, protocol.Sandbox, protocol.Grant, protocol.SSHProjection) (net.Conn, error) {
						c, d := net.Pipe()
						go func() { defer d.Close(); _, _ = io.Copy(d, d) }()
						return c, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				a.transport = s
				go s.Run(ctx)
				if mode == "events" {
					go a.watchRevocationEvents(ctx, nil)
				}
				tc := transport.NewClient(s.Address())
				defer tc.Close()
				now := time.Now().UTC()
				signed, err := authz.Sign(priv, protocol.Grant{ID: id, Actor: "alice", Project: sb.Project, Action: protocol.ActionSSHTunnel, SourcePeerKey: tc.PeerKey(), TargetNodeID: sb.NodeID, TargetSandboxID: sb.ID, TargetGeneration: sb.Generation, TargetBootID: sb.BootID, SSHProfile: protocol.SSHShell, SSHHostKeySHA256: "SHA256:" + strings.Repeat("A", 43), SSHKeyRevision: 1, PolicyRevision: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
				if err != nil {
					t.Fatal(err)
				}
				session, err := transport.NewSSHSession(tc, signed)
				if err != nil {
					t.Fatal(err)
				}
				defer session.Close()
				c, err := session.Dial(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if mode != "partition" {
					select {
					case <-trigger:
					case <-ctx.Done():
						t.Fatal("confirm never reached barrier")
					}
				}
				// An already-confirmed SSH session must stay live through a drain
				// request. The real revocation path below must still terminate it.
				a.mu.Lock()
				a.refreshed = time.Now()
				a.mu.Unlock()
				a.requestDrain("pending", time.Now().Add(time.Minute))
				if a.freezeIfIdle(time.Now()) || a.componentSnapshot().ActiveStreams < 1 {
					t.Fatal("active SSH escaped drain")
				}
				start := time.Now()
				close(release)
				n, err := c.Read(make([]byte, 1))
				elapsed := time.Since(start)
				if n != 0 || err == nil {
					t.Fatalf("expected closed stream: %d %v", n, err)
				}
				want := transport.ErrSSHDenied
				if mode == "partition" {
					want = transport.ErrSSHControlUnreachable
				} else if elapsed >= time.Second || calls.Load() != map[bool]int32{false: 2, true: 3}[grace] {
					t.Fatalf("late or retried rejection: %v / %d", elapsed, calls.Load())
				}
				if got := session.SSHDisconnect(ctx, tc, c, err); !errors.Is(got, want) {
					t.Fatalf("diagnostic %v, want %v", got, want)
				}
				t.Logf("stream closed in %v, calls=%d, diagnostic=%v", elapsed, calls.Load(), want)
			})
		}
	}
}
