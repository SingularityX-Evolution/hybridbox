package agent

import (
	"context"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestManagedSnapshotCannotRevivePreviousLeasePolicy(t *testing.T) {
	limits := protocol.DefaultNodeLimits()
	a := &agent{cfg: Config{Limits: &limits, Client: client.Config{NodeID: "node-one", Project: "poc"}}, lease: protocol.NodeLease{Epoch: 2, ExpiresAt: time.Now().Add(time.Minute)}, desired: protocol.Desired{LeaseEpoch: 1}, refreshed: time.Now()}
	if _, fresh := a.snapshot(); fresh {
		t.Fatal("new lease revived prior policy")
	}
	grant := protocol.Grant{ID: "grant-probe", Project: "poc", Action: "node-probe", TargetNodeID: "node-one", TargetLeaseEpoch: 1}
	if err := a.authorize(context.Background(), grant); err == nil {
		t.Fatal("prior epoch grant admitted")
	}
	a.desired.LeaseEpoch = 2
	if _, fresh := a.snapshot(); !fresh {
		t.Fatal("matching fresh lease not usable")
	}
	if err := a.authorize(context.Background(), grant); err == nil {
		t.Fatal("stale grant admitted after fresh policy")
	}
	grant.TargetLeaseEpoch = 2
	if err := a.authorize(context.Background(), grant); err != nil {
		t.Fatal(err)
	}
	a.lease.ExpiresAt = time.Now().Add(-time.Second)
	if err := a.authorize(context.Background(), grant); err == nil {
		t.Fatal("expired lease grant admitted")
	}
}

func TestApprovedSourceRecipeOnlyRemapsExactSignedImage(t *testing.T) {
	source := protocol.Environment{ID: "env-one", Arch: "arm64", Image: "https://example.invalid/image.img", ImageSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	local := source
	local.Image = "/private/node/image.img"
	local.HelperPath = "/private/node/helper"
	c := Config{Client: client.Config{NodeID: "node-one", Project: "poc"}, HelperPath: local.HelperPath, PublishedEnvironments: []protocol.Environment{source}}
	b := protocol.Sandbox{ID: "sbx-one", Name: "test-one", NodeID: "node-one", Project: "poc", WorkDiskID: "disk-one", Runtime: "mac-vz", Environment: source, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}}
	got, err := approvedSandbox(c, map[string]protocol.Environment{source.ID: local}, b)
	if err != nil || got.Environment.Image != local.Image {
		t.Fatalf("source mapping failed %v", err)
	}
	b.Environment.Image = "https://attacker.invalid/image.img"
	if _, err := approvedSandbox(c, map[string]protocol.Environment{source.ID: local}, b); err == nil {
		t.Fatal("unapproved image source accepted")
	}
}
