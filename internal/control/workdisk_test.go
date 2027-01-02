package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type leaseFixture struct {
	*fixture
	node   protocol.Node
	device *http.Client
}

func leaseSetup(t *testing.T) *leaseFixture {
	t.Helper()
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 16})
	n, c := f.readyNode()
	h := &leaseFixture{f, n, c}
	h.report(protocol.Report{Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true, EphemeralWorkDiskSupported: true}}})
	if schemaVersion != 3 {
		t.Fatalf("unexpected control schema version %d", schemaVersion)
	}
	return h
}

func (h *leaseFixture) report(rep protocol.Report) {
	h.t.Helper()
	status, body := h.request(h.device, "", "POST", "/v1/nodes/self/reports", "", rep)
	decode[protocol.ReportReceipt](h.t, status, body, 200)
}

func (h *leaseFixture) spec(name string) protocol.Sandbox {
	b := spec(h.node.ID, name)
	b.WorkDiskPolicy, b.LeaseTTLSeconds = protocol.Ephemeral, 120
	b.Resources.DiskGiB = 2
	return b
}

func leasePath(id string) string { return "/v1/sandboxes/" + id + "/lease" }

func (h *leaseFixture) box(id string) protocol.Sandbox {
	h.t.Helper()
	code, data := h.request(h.client, h.alice, "GET", leasePath(id), "", nil)
	return decode[protocol.Sandbox](h.t, code, data, 200)
}

func (h *leaseFixture) createLease(name string) protocol.Sandbox {
	h.t.Helper()
	b := h.spec(name)
	code, data := h.request(h.client, h.alice, "POST", "/v1/sandboxes", "create-"+name, b)
	op := decode[protocol.CreateSandboxResponse](h.t, code, data, 202)
	if op.LeaseID == "" || op.WorkDiskID == "" || op.LeaseEpoch != 1 || op.LeaseExpiresAt.IsZero() || op.LeasePhase != "active" || op.WorkDiskState != "provisioning" {
		h.t.Fatal(op)
	}
	h.t.Logf("API create %s %s", leaseJSON(b), data)
	h.report(protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-one"}}}})
	live := h.box(op.SandboxID)
	if !live.HasWorkDiskLease() || live.WorkDiskState != "allocated" || live.Observed != "running" {
		h.t.Fatal(live)
	}
	return live
}

func leaseJSON(v any) string { raw, _ := json.Marshal(v); return string(raw) }
func leaseReq(b protocol.Sandbox) protocol.LeaseRequest {
	return protocol.LeaseRequest{LeaseID: b.LeaseID, ExpectedLeaseEpoch: b.LeaseEpoch}
}
func (h *leaseFixture) action(b protocol.Sandbox, action string, ttl int64, want int) protocol.Sandbox {
	h.t.Helper()
	req := leaseReq(b)
	req.TTLSeconds = ttl
	code, data := h.request(h.client, h.alice, "POST", leasePath(b.ID)+"/"+action, "", req)
	h.t.Logf("API %s %s %s", action, leaseJSON(req), data)
	if want == 200 {
		return decode[protocol.Sandbox](h.t, code, data, want)
	}
	api := decode[protocol.APIError](h.t, code, data, want)
	if api.Code == "stale_lease_epoch" && action == "release" {
		return b
	}
	if action == "release" && api.Code != "lease_mismatch" {
		h.t.Fatal(api)
	}
	return b
}

func TestLeaseAdmission(t *testing.T) {
	h := leaseSetup(t)
	reject := func(payload any, want int) {
		t.Helper()
		code, data := h.request(h.client, h.alice, "POST", "/v1/sandboxes", protocol.NewID("key"), payload)
		api := decode[protocol.APIError](t, code, data, want)
		if want == 409 && api.Code != "ephemeral_work_disk_unsupported" {
			t.Fatal(api)
		}
		for _, q := range []string{"SELECT COUNT(*) FROM objects WHERE kind='sandbox'", "SELECT COUNT(*) FROM objects WHERE kind='operation'", "SELECT COUNT(*) FROM quota_reservations", "SELECT COUNT(*) FROM idempotency"} {
			tenantCount(t, h.fixture, q, 0)
		}
	}
	for _, change := range []func(*protocol.Sandbox){
		func(b *protocol.Sandbox) { b.WorkDiskPolicy = "" },
		func(b *protocol.Sandbox) { b.WorkDiskPolicy = "auto" },
		func(b *protocol.Sandbox) { b.LeaseTTLSeconds = 0 },
		func(b *protocol.Sandbox) { b.LeaseTTLSeconds = -1 },
		func(b *protocol.Sandbox) { b.LeaseID = protocol.NewID("lease") },
		func(b *protocol.Sandbox) { b.LeaseEpoch = 7 },
		func(b *protocol.Sandbox) { b.VolumeID = "volume" },
		func(b *protocol.Sandbox) { b.Runtime = "linux-firecracker" },
		func(b *protocol.Sandbox) { b.Mounts = []protocol.Mount{{Dataset: "virtiofs", Target: "/data/share"}} },
		func(b *protocol.Sandbox) { b.FromSnapshotID = "source" },
	} {
		b := h.spec("reject")
		change(&b)
		reject(b, 400)
	}
	for _, field := range []string{"storage", "source_label", "virtiofs"} {
		var raw map[string]any
		if err := json.Unmarshal([]byte(leaseJSON(h.spec("reject"))), &raw); err != nil {
			t.Fatal(err)
		}
		raw[field] = "forbidden"
		reject(raw, 400)
	}
	legacy := protocol.NodeStatus{AgentVersion: "v0.3.5", Arch: "arm64", Platform: "darwin", Phase: "notready", Reason: "node recipes are locally managed", Limits: protocol.DefaultNodeLimits()}
	h.report(protocol.Report{Status: &legacy})
	reject(h.spec("legacy"), 409)
	legacy.EphemeralWorkDiskSupported = true
	h.report(protocol.Report{Status: &legacy, Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}}})
	reject(h.spec("unsupported"), 409)
	ordinary := h.create(h.node, "normal", h.alice, "normal-create")
	code, data := h.request(h.client, h.alice, "GET", leasePath(ordinary.SandboxID), "", nil)
	decode[protocol.APIError](t, code, data, 409)
}

func TestLeaseRenewStaleReleaseAndSweep(t *testing.T) {
	h := leaseSetup(t)
	b := h.createLease("renew")
	before, _, _ := h.s.revocations.Snapshot()
	wrong := b
	wrong.LeaseID = protocol.NewID("lease")
	h.action(wrong, "release", 0, 409)
	tenantCall(t, h.fixture, h.bob, "poc", "POST", leasePath(b.ID)+"/release", leaseReq(b), 403)
	project := addTenantProject(t, h.fixture, "sibling", false)
	tenantCall(t, h.fixture, h.alice, project.ID, "POST", leasePath(b.ID)+"/release", leaseReq(b), 403)
	tenantCall(t, h.fixture, h.alice, "poc", "POST", "/v1/sandboxes/"+b.ID+"/actions", map[string]any{"action": "start", "work_disk_policy": ""}, 409)
	renewed := h.action(b, "renew", 60, 200)
	if renewed.LeaseEpoch != 2 || !renewed.LeaseExpiresAt.After(b.LeaseExpiresAt) {
		t.Fatal(renewed)
	}
	h.action(b, "release", 0, 409)
	h.action(b, "renew", 60, 409)
	h.s.mu.Lock()
	h.s.now = func() time.Time { return b.LeaseExpiresAt }
	_, err := h.s.transitionLease(b.ID, actor{}, "expire", leaseReq(b), b.LeaseExpiresAt)
	h.s.now = time.Now
	h.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	current := h.box(b.ID)
	after, _, _ := h.s.revocations.Snapshot()
	if !reflect.DeepEqual(current, renewed) || current.AccessRevoked || current.Desired != "running" || current.Observed != "running" || before != after {
		t.Fatal(current, before, after)
	}
	code, data := h.request(h.client, h.alice, "POST", "/v1/sandboxes", "create-renew", h.spec("renew"))
	if retry := decode[protocol.CreateSandboxResponse](t, code, data, 202); retry.LeaseID != b.LeaseID || retry.LeaseEpoch != 2 {
		t.Fatal(retry)
	}
	closing := h.action(renewed, "release", 0, 200)
	if closing.LeaseEpoch != 3 || closing.LeasePhase != "tearing_down" || !closing.AccessRevoked || closing.Desired != "deleted" {
		t.Fatal(closing)
	}
	if !reflect.DeepEqual(h.action(renewed, "release", 0, 200), closing) {
		t.Fatal("release was not idempotent")
	}
	h.action(closing, "renew", 1, 409)
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 1)
	h.report(protocol.Report{Observations: []protocol.Observation{leaseProof(closing)}})
	final := h.box(b.ID)
	if final.LeasePhase != "released" {
		t.Fatal(final)
	}
	t.Logf("API query null %s", leaseJSON(final))
}

func TestLeaseCAS(t *testing.T) {
	h := leaseSetup(t)
	for _, expire := range []bool{false, true} {
		for i := range 4 {
			b := h.createLease(fmt.Sprintf("race-%t-%d", expire, i))
			start := make(chan struct{})
			outcomes := make(chan string, 2)
			post := func(action string) {
				req := leaseReq(b)
				if action == "renew" {
					req.TTLSeconds = 60
				}
				r := httptest.NewRequest("POST", leasePath(b.ID)+"/"+action, bytes.NewBufferString(leaseJSON(req)))
				r.Header.Set("Authorization", "Bearer "+h.alice)
				w := httptest.NewRecorder()
				<-start
				h.s.Handler().ServeHTTP(w, r)
				outcomes <- fmt.Sprintf("%s-%d", action, w.Code)
			}
			go post("renew")
			if !expire {
				go post("release")
			} else {
				go func() {
					<-start
					h.s.mu.Lock()
					h.s.now = func() time.Time { return b.LeaseExpiresAt }
					v, err := h.s.transitionLease(b.ID, actor{subject: "control"}, "expire", leaseReq(b), b.LeaseExpiresAt)
					h.s.now = time.Now
					h.s.mu.Unlock()
					if err != nil {
						outcomes <- err.Error()
					} else if v.LeasePhase == protocol.LeaseTearingDown {
						outcomes <- "release-200"
					} else {
						outcomes <- "release-409"
					}
				}()
			}
			close(start)
			results := map[string]bool{<-outcomes: true}
			results[<-outcomes] = true
			got := h.box(b.ID)
			if got.LeaseEpoch != 2 || !(results["renew-200"] && results["release-409"] && got.Desired == "running" && got.LeasePhase == "active" && !got.AccessRevoked ||
				results["renew-409"] && results["release-200"] && got.Desired == "deleted" && got.LeasePhase == "tearing_down" && got.AccessRevoked) {
				t.Fatal(results, got)
			}
			if got.LeasePhase == "active" {
				got = h.action(got, "release", 0, 200)
			}
			h.report(protocol.Report{Observations: []protocol.Observation{leaseProof(got)}})
		}
	}
}

func leaseProof(b protocol.Sandbox) protocol.Observation {
	return protocol.Observation{SandboxID: b.ID, Revision: b.Revision, Generation: b.Generation, Runtime: protocol.RuntimeState{ID: b.ID, State: "deleted"},
		TeardownReceipt: &protocol.TeardownReceipt{SandboxID: b.ID, SandboxGeneration: b.Generation, Project: b.Project, NodeID: b.NodeID, WorkDiskID: b.WorkDiskID, LeaseID: b.LeaseID, LeaseEpoch: b.LeaseEpoch,
			LimaInstanceName: runtimeutil.ShortID("s", b.ID), LimaDiskName: runtimeutil.ShortID("w", b.WorkDiskID), VerifiedAt: time.Now().UTC(), ComputeAbsent: true, WorkDiskAbsent: true, NodeSlotContribution: new(int), NodeDiskContributionBytes: new(int64)}}
}

type heldQuota struct{ tenantAuthorizer }

func (heldQuota) ReleaseQuota(*storeTx, string, string) error { return nil }

func TestLeaseProofGateAndMonotonicity(t *testing.T) {
	for _, alert := range []string{"", "disk_inode_mismatch"} {
		t.Run("terminal-"+alert, func(t *testing.T) {
			h := leaseSetup(t)
			live := h.createLease("proof")
			b := h.action(live, "release", 0, 200)
			report := func(o protocol.Observation) { h.report(protocol.Report{Observations: []protocol.Observation{o}}) }
			assertPending := func() {
				t.Helper()
				current := h.box(b.ID)
				if current.LeasePhase != "tearing_down" || current.TeardownReceipt != nil {
					t.Fatal(current)
				}
				tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 1)
			}
			obs := leaseProof(b)
			var fields map[string]any
			if err := json.Unmarshal([]byte(leaseJSON(obs.TeardownReceipt)), &fields); err != nil {
				t.Fatal(err)
			}
			for field, v := range fields {
				delete(fields, field)
				o := leaseProof(b)
				o.TeardownReceipt = new(protocol.TeardownReceipt)
				if err := json.Unmarshal([]byte(leaseJSON(fields)), o.TeardownReceipt); err != nil {
					t.Fatal(err)
				}
				report(o)
				assertPending()
				fields[field] = v
			}
			for _, mutate := range []func(*protocol.TeardownReceipt){
				func(p *protocol.TeardownReceipt) { *p.NodeSlotContribution = 1 },
				func(p *protocol.TeardownReceipt) { *p.NodeDiskContributionBytes = 2048 },
				func(p *protocol.TeardownReceipt) { p.LeaseEpoch-- },
				func(p *protocol.TeardownReceipt) { p.SandboxGeneration++ },
				func(p *protocol.TeardownReceipt) { p.LimaDiskName = "wrong" },
				func(p *protocol.TeardownReceipt) { p.LeaseID = protocol.NewID("lease") },
				func(p *protocol.TeardownReceipt) { p.ProjectQuotaState = "released" },
				func(p *protocol.TeardownReceipt) { p.ProjectQuotaState = "active" },
			} {
				o := leaseProof(b)
				mutate(o.TeardownReceipt)
				report(o)
				assertPending()
			}
			real := h.s.tenant
			h.s.mu.Lock()
			h.s.tenant = heldQuota{real}
			h.s.mu.Unlock()
			report(obs)
			assertPending()
			h.s.mu.Lock()
			h.s.tenant = real
			h.s.mu.Unlock()
			if alert != "" {
				obs.TeardownReceipt.AlertCode = alert
				obs.TeardownReceipt.WorkDiskAbsent = false
				*obs.TeardownReceipt.NodeDiskContributionBytes = 2 << 30
			}
			report(obs)
			got := h.box(b.ID)
			if got.TeardownReceipt == nil || got.TeardownReceipt.ProjectQuotaState != "released" || got.AlertCode != alert ||
				(alert == "" && (got.LeasePhase != "released" || got.WorkDiskState != "deleted")) ||
				(alert != "" && (got.LeasePhase != "quarantined" || got.WorkDiskState != "quarantine_retained")) {
				t.Fatal(got)
			}
			if alert != "" {
				t.Logf("API quarantine null %s", leaseJSON(got))
			}
			for i := range 2 {
				if i == 1 {
					restartTenant(t, h.fixture)
				}
				report(obs)
				o := leaseProof(b)
				if alert == "" {
					o.TeardownReceipt.AlertCode = "late"
				}
				report(o)
				o.TeardownReceipt.LeaseEpoch--
				report(o)
				o.TeardownReceipt.SandboxGeneration++
				report(o)
				o.TeardownReceipt = nil
				o.Runtime.State, o.Runtime.BootID, o.Runtime.Ready = "running", "late", true
				report(o)
				if !reflect.DeepEqual(got, h.box(b.ID)) || !reflect.DeepEqual(got, h.action(live, "release", 0, 200)) {
					t.Fatal("terminal receipt mutated")
				}
				h.action(got, "renew", 1, 409)
				tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations WHERE state='released'", 1)
			}
		})
	}
}

func TestLeaseTTLBoundAndExpiry(t *testing.T) {
	h := leaseSetup(t)
	spec := h.spec("limit")
	spec.LeaseTTLSeconds = 1 << 60
	code, data := h.request(h.client, h.alice, "POST", "/v1/sandboxes", "limit-lease", spec)
	op := decode[protocol.CreateSandboxResponse](t, code, data, 202)
	b := h.box(op.SandboxID)
	if b.LeaseExpiresAt.Sub(b.UpdatedAt) != maxLeaseTTL {
		t.Fatal(b)
	}
	h.s.mu.Lock()
	h.s.now = func() time.Time { return b.LeaseExpiresAt }
	h.s.mu.Unlock()
	h.action(b, "renew", 1, 409)
	h.s.mu.Lock()
	h.s.now = time.Now
	h.s.mu.Unlock()
	if !strings.HasPrefix(b.LeaseID, "lease-") || len(b.LeaseID) != 30 {
		t.Fatal(b.LeaseID)
	}
}

func TestLeaseExpiredReceiptAfterRestart(t *testing.T) {
	h := leaseSetup(t)
	b := h.createLease("expires")
	h.s.mu.Lock()
	h.s.now = func() time.Time { return b.LeaseExpiresAt }
	end, err := h.s.transitionLease(b.ID, actor{subject: "control"}, "expire", leaseReq(b), b.LeaseExpiresAt)
	h.s.now = time.Now
	h.s.mu.Unlock()
	if err != nil || !end.AccessRevoked || !end.LeaseExpired || end.LeasePhase != protocol.LeaseTearingDown {
		t.Fatal(end, err)
	}
	restartTenant(t, h.fixture)
	h.report(protocol.Report{Observations: []protocol.Observation{leaseProof(end)}})
	code, wire := h.request(h.client, h.alice, "GET", leasePath(b.ID), "", nil)
	got := decode[protocol.Sandbox](t, code, wire, 200)
	if got.LeasePhase != protocol.LeaseExpired || !validTeardown(got, got.TeardownReceipt) || got.TeardownReceipt.ProjectQuotaState != "released" || strings.Count(string(wire), "\"alert_code\":null") != 2 {
		t.Fatal("incomplete expiry", got)
	}
	code, wire = h.request(h.client, h.alice, "POST", leasePath(b.ID)+"/renew", "", protocol.LeaseRequest{LeaseID: b.LeaseID, ExpectedLeaseEpoch: got.LeaseEpoch, TTLSeconds: 60})
	if api := decode[protocol.APIError](t, code, wire, 409); api.Code != "lease_inactive" {
		t.Fatal(api)
	}
	h.report(protocol.Report{Status: cleanMacStatus()})
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	pre := rollbackAPI(t, h.fixture, "preflight", "", 200)
	if v := rollbackAPI(t, h.fixture, "verify", pre.Snapshot, 200); !v.Verified || v.BlockingCount != 0 {
		t.Fatal(v)
	}
}
