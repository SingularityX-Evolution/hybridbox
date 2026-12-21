package control

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func renewalFixture(t *testing.T) (*fixture, protocol.Sandbox, protocol.Grant) {
	t.Helper()
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")
	status, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: b.ID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
	connection := decode[protocol.Connection](t, status, body, 201)
	grant, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), connection.Grant, f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	return f, b, grant
}

func renewalTime(t *testing.T, f *fixture, grant protocol.Grant, now time.Time) {
	t.Helper()
	f.s.now = func() time.Time { return now }
	node, err := get[protocol.Node](f.s.store.db, "node", grant.TargetNodeID)
	if err != nil {
		t.Fatal(err)
	}
	node.LastSeen = now
	if err := put(f.s.store.db, "node", node.ID, node); err != nil {
		t.Fatal(err)
	}
}

func requestRenewal(f *fixture, grant protocol.Grant) (int, []byte) {
	return f.request(f.client, f.bob, "POST", "/v1/connections/"+grant.ID+"/renew", "", map[string]string{"source_peer_key": grant.SourcePeerKey})
}

func TestConnectionRenewalPreservesIdentityAndExtendsLease(t *testing.T) {
	f, _, original := renewalFixture(t)
	previous := original
	for i := 0; i < 2; i++ {
		now := previous.IssuedAt.Add(4 * time.Minute)
		renewalTime(t, f, previous, now)
		if err := bumpPolicy(f.s.store.db); err != nil {
			t.Fatal(err)
		}
		status, body := requestRenewal(f, previous)
		signed := decode[protocol.SignedGrant](t, status, body, 200)
		grant, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), signed, now)
		if err != nil {
			t.Fatal(err)
		}
		if grant.ID != original.ID || grant.Actor != original.Actor || grant.SourcePeerKey != original.SourcePeerKey || grant.TargetNodeID != original.TargetNodeID || grant.TargetSandboxID != original.TargetSandboxID || grant.TargetGeneration != original.TargetGeneration || grant.TargetLeaseEpoch != original.TargetLeaseEpoch || grant.Action != "exec" || grant.Project != original.Project || grant.ServiceID != "" || grant.LinkID != "" || grant.SourceNodeID != "" || grant.SourceSandboxID != "" || grant.SourceGeneration != 0 || grant.SourceLeaseEpoch != 0 || grant.ProbeNonce != "" {
			t.Fatalf("renewal changed grant scope: %+v", grant)
		}
		if !grant.IssuedAt.Equal(now) || !grant.ExpiresAt.Equal(now.Add(5*time.Minute)) || !grant.ExpiresAt.After(previous.ExpiresAt) || grant.PolicyRevision <= previous.PolicyRevision {
			t.Fatalf("renewal did not advance valid lease: %+v", grant)
		}
		stored, err := get[protocol.Grant](f.s.store.db, "grant", original.ID)
		if err != nil || stored != grant {
			t.Fatalf("renewed grant not persisted: %+v %v", stored, err)
		}
		previous = grant
	}
	var audits int
	if err := f.s.store.db.QueryRow("SELECT count(*) FROM audit WHERE action='connection.renew' AND target=$1", original.ID).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("renewal audit count %d: %v", audits, err)
	}
	status, body := f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "grant", "id": original.ID})
	decode[map[string]bool](t, status, body, 200)
	status, _ = requestRenewal(f, previous)
	if status != 403 {
		t.Fatalf("explicitly revoked stable grant renewed: %d", status)
	}
}

func TestConnectionRenewalRejectsExpiredAndForeignGrants(t *testing.T) {
	for _, scenario := range []string{"expired", "future", "other-member", "wrong-peer", "missing-peer", "extra-scope"} {
		t.Run(scenario, func(t *testing.T) {
			f, _, grant := renewalFixture(t)
			token := f.bob
			body := map[string]string{"source_peer_key": grant.SourcePeerKey}
			want := 403
			switch scenario {
			case "expired":
				renewalTime(t, f, grant, grant.ExpiresAt)
			case "future":
				renewalTime(t, f, grant, grant.IssuedAt.Add(-time.Second))
			case "other-member":
				token = f.alice
			case "wrong-peer":
				body["source_peer_key"] = key.NewNode().Public().String()
			case "missing-peer":
				delete(body, "source_peer_key")
				want = 400
			case "extra-scope":
				body["target_sandbox_id"] = "sbx-other"
				want = 400
			}
			status, payload := f.request(f.client, token, "POST", "/v1/connections/"+grant.ID+"/renew", "", body)
			if status != want {
				t.Fatalf("renewal status %d want %d: %s", status, want, payload)
			}
			stored, err := get[protocol.Grant](f.s.store.db, "grant", grant.ID)
			if err != nil || stored != grant {
				t.Fatalf("denied renewal changed grant: %+v %v", stored, err)
			}
		})
	}
}

func TestConnectionRenewalRejectsIndirectScope(t *testing.T) {
	for _, mutate := range []struct {
		name   string
		change func(*protocol.Grant)
	}{
		{"service", func(g *protocol.Grant) { g.Action = "connect"; g.ServiceID = "svc-web" }},
		{"link", func(g *protocol.Grant) { g.LinkID = "link-one" }},
		{"source-node", func(g *protocol.Grant) { g.SourceNodeID = "node-other" }},
		{"source-sandbox", func(g *protocol.Grant) { g.SourceSandboxID = "sbx-other" }},
		{"source-generation", func(g *protocol.Grant) { g.SourceGeneration = 1 }},
		{"source-lease", func(g *protocol.Grant) { g.SourceLeaseEpoch = 1 }},
		{"probe", func(g *protocol.Grant) { g.ProbeNonce = "nonce-probe" }},
		{"project", func(g *protocol.Grant) { g.Project = "other" }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			f, _, grant := renewalFixture(t)
			mutate.change(&grant)
			if err := put(f.s.store.db, "grant", grant.ID, grant); err != nil {
				t.Fatal(err)
			}
			status, body := requestRenewal(f, grant)
			if status != 403 {
				t.Fatalf("non-direct grant renewed: %d %s", status, body)
			}
		})
	}
}

func TestConnectionRenewalRechecksTargetAndSharing(t *testing.T) {
	for _, scenario := range []string{"generation", "node-changed", "project-changed", "unready", "offline", "revoked-node", "share-view", "share-revoked", "member-revoked"} {
		t.Run(scenario, func(t *testing.T) {
			f, b, grant := renewalFixture(t)
			want := 409
			switch scenario {
			case "generation":
				b.Generation++
			case "node-changed":
				b.NodeID = "node-other"
			case "project-changed":
				b.Project = "other"
			case "unready":
				b.Readiness = "notready"
			case "share-view":
				want = 403
				if err := put(f.s.store.db, "sandbox-shares", b.ID, protocol.SandboxShares{Shares: []protocol.SandboxShare{{Subject: "bob", Permission: "view"}}}); err != nil {
					t.Fatal(err)
				}
			case "share-revoked":
				want = 403
				status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
				decode[protocol.SandboxShares](t, status, body, 200)
			case "member-revoked":
				want = 403
				status, body := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
				decode[map[string]bool](t, status, body, 200)
			case "offline", "revoked-node":
				node, err := get[protocol.Node](f.s.store.db, "node", b.NodeID)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "offline" {
					node.LastSeen = time.Now().Add(-time.Minute)
				} else {
					node.Revoked = true
				}
				if err := put(f.s.store.db, "node", node.ID, node); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "generation" || scenario == "node-changed" || scenario == "project-changed" || scenario == "unready" {
				if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
					t.Fatal(err)
				}
			}
			status, body := requestRenewal(f, grant)
			if status != want {
				t.Fatalf("changed authority renewed: %d want %d: %s", status, want, body)
			}
		})
	}
}

func TestConnectionRenewalRetainsCurrentNodeLeaseEpoch(t *testing.T) {
	for _, scenario := range []string{"active", "changed", "expired", "removed"} {
		t.Run(scenario, func(t *testing.T) {
			f, _, grant := renewalFixture(t)
			now := grant.IssuedAt.Add(time.Second)
			renewalTime(t, f, grant, now)
			node, err := get[protocol.Node](f.s.store.db, "node", grant.TargetNodeID)
			if err != nil {
				t.Fatal(err)
			}
			node.OwnerKind, node.Owner = "project", f.cfg.Project
			if err := put(f.s.store.db, "node", node.ID, node); err != nil {
				t.Fatal(err)
			}
			grant.TargetLeaseEpoch = 1
			if err := put(f.s.store.db, "grant", grant.ID, grant); err != nil {
				t.Fatal(err)
			}
			lease := protocol.NodeLease{InstanceID: "instance-one", Epoch: 1, ExpiresAt: now.Add(30 * time.Second)}
			if scenario == "changed" {
				lease.Epoch = 2
			}
			if scenario == "expired" {
				lease.ExpiresAt = now
			}
			if scenario != "removed" {
				if err := put(f.s.store.db, "node-lease", node.ID, lease); err != nil {
					t.Fatal(err)
				}
			}
			status, body := requestRenewal(f, grant)
			if scenario == "active" {
				signed := decode[protocol.SignedGrant](t, status, body, 200)
				renewed, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), signed, now)
				if err != nil || renewed.TargetLeaseEpoch != 1 {
					t.Fatalf("renewal changed target lease: %+v %v", renewed, err)
				}
			} else if status != 409 {
				t.Fatalf("invalid target lease renewed: %d %s", status, body)
			}
		})
	}
}

func TestConnectionRenewalRollsBackIfAuditFails(t *testing.T) {
	f, _, grant := renewalFixture(t)
	renewalTime(t, f, grant, grant.IssuedAt.Add(time.Minute))
	if _, err := f.s.store.db.Exec("CREATE TRIGGER fail_renewal_audit BEFORE INSERT ON audit WHEN NEW.action='connection.renew' BEGIN SELECT RAISE(ABORT, 'injected renewal audit failure'); END"); err != nil {
		t.Fatal(err)
	}
	status, body := requestRenewal(f, grant)
	if status < 500 {
		t.Fatalf("failed renewal reported success: %d %s", status, body)
	}
	stored, err := get[protocol.Grant](f.s.store.db, "grant", grant.ID)
	if err != nil || stored != grant {
		t.Fatalf("failed renewal changed persisted lease: %+v %v", stored, err)
	}
}

func TestConnectionRenewalRejectsDeviceAndFailsClosedOnRevocationRead(t *testing.T) {
	f, _, grant := renewalFixture(t)
	_, device := f.readyNode()
	status, _ := f.request(device, "", "POST", "/v1/connections/"+grant.ID+"/renew", "", map[string]string{"source_peer_key": grant.SourcePeerKey})
	if status != 403 {
		t.Fatalf("device renewed user grant: %d", status)
	}
	trace := trackStoreQueries(t, f)
	trace.fail = "kind='revoked-grant'"
	status, body := requestRenewal(f, grant)
	if status != 503 {
		t.Fatalf("revocation read failure permitted renewal: %d %s", status, body)
	}
}
