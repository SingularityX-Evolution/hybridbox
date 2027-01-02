package control

import (
	"sync/atomic"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestLeaseBDSBeforeReservation(t *testing.T) {
	h := leaseSetup(t)
	var calls atomic.Int32
	h.s.cfg.VolumeObjects = func(string) (bds.ObjectBackend, error) {
		calls.Add(1)
		return bds.NewMemoryBackend(), nil
	}
	v := createTestVolume(t, h.fixture)
	initial := calls.Load()
	c := protocol.Capability{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true, BDS: true, EphemeralWorkDiskSupported: true}
	h.report(protocol.Report{Capabilities: []protocol.Capability{c}})
	node, err := get[protocol.Node](h.s.store.db, "node", h.node.ID)
	if err != nil || len(node.Capabilities) != 1 || !node.Capabilities[0].BDS || !supportsWorkDiskLease(node, h.spec("dual")) {
		t.Fatal("missing dual capability", err, node.Capabilities)
	}
	unchanged := func() {
		t.Helper()
		got, err := get[protocol.Volume](h.s.store.db, volumeKind, v.ID)
		if err != nil || got != v || got.State != protocol.VolumeAvailable || got.WriterEpoch != 0 || got.AttachedNodeID != "" {
			t.Fatal("BDS writer changed", err, got)
		}
	}
	empty := func() {
		t.Helper()
		for _, q := range []string{"SELECT COUNT(*) FROM objects WHERE kind='sandbox'", "SELECT COUNT(*) FROM objects WHERE kind='operation'", "SELECT COUNT(*) FROM idempotency", "SELECT COUNT(*) FROM quota_reservations"} {
			tenantCount(t, h.fixture, q, 0)
		}
		unchanged()
	}
	empty()
	req := h.spec("dual")
	req.VolumeID = v.ID
	for range 2 {
		status, body := h.request(h.client, h.alice, "POST", "/v1/sandboxes", "dual-create", req)
		if api := decode[protocol.APIError](t, status, body, 400); api.Code != "invalid_work_disk_policy" {
			t.Fatal(api)
		}
		empty()
		t.Logf("dual BDS=true ephemeral=true available=%s writer_epoch=0 rows=0 HTTP %d %s", v.ID, status, body)
	}
	// Reuse the exact key to prove the rejected request did not reserve it.
	req.VolumeID = ""
	status, body := h.request(h.client, h.alice, "POST", "/v1/sandboxes", "dual-create", req)
	op := decode[protocol.CreateSandboxResponse](t, status, body, 202)
	box := h.box(op.SandboxID)
	if !box.HasWorkDiskLease() || !box.ExclusiveWorkDisk() || box.NodeID != node.ID || box.VolumeID != "" || box.VolumeWriterEpoch != 0 || op.WorkDiskID != box.WorkDiskID || box.WorkDiskState != protocol.DiskProvisioning {
		t.Fatal(box)
	}
	h.report(protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: box.ID, State: "running", Ready: true, BootID: "boot-one"}}}})
	renewed := h.action(h.box(box.ID), "renew", 30, 200)
	closing := h.action(renewed, "release", 0, 200)
	h.report(protocol.Report{Observations: []protocol.Observation{leaseProof(closing)}})
	final := h.box(box.ID)
	if final.VolumeID != "" || final.LeasePhase != protocol.LeaseReleased || final.LeaseEpoch != 3 ||
		final.TeardownReceipt == nil || !final.TeardownReceipt.NodeReleased() || final.TeardownReceipt.ProjectQuotaState != "released" || calls.Load() != initial {
		t.Fatal("ephemeral lifecycle touched the persistent store or did not settle")
	}
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 0)
	unchanged()
}
