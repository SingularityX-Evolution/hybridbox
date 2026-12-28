package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const testPolicy = `{"schema":1,"revision":42,"channel":"stable","component_status_v1":true,
"min_compatible_agent_version":"v1.4.0","min_compatible_daemon_version":"v1.4.2","min_compatible_cli_version":"v1.3.0",
"targets":[{"role":"agent","os":"linux","arch":"amd64","latest_version":"v1.6.0","recommended_version":"v1.5.4","security_version":"v1.5.2","protocol_min":1,"protocol_max":2,"release_seq":106,"rollout_percent":5,"drain_deadline":"2027-02-28T00:00:00Z"}]}`

func policyFile(t *testing.T, raw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "updates.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStrictUpdatePolicyJSON(t *testing.T) {
	for name, raw := range map[string]string{
		"duplicate":              strings.Replace(testPolicy, `"schema":1`, `"schema":1,"schema":1`, 1),
		"duplicate target field": strings.Replace(testPolicy, `"role":`, `"role":"daemon","role":`, 1),
		"escaped duplicate":      strings.Replace(testPolicy, `"role":`, `"r\u006fle":"daemon","role":`, 1),
		"wrong case":             strings.Replace(testPolicy, `"schema"`, `"Schema"`, 1),
		"wrong target case":      strings.Replace(testPolicy, `"role"`, `"Role"`, 1),
		"unknown":                strings.Replace(testPolicy, `"schema":`, `"token":"private","schema":`, 1),
		"unknown target field":   strings.Replace(testPolicy, `"role":`, `"path":"private","role":`, 1),
		"null scalar":            strings.Replace(testPolicy, `"rollout_percent":5`, `"rollout_percent":null`, 1),
		"second object":          testPolicy + "{}",
		"trailing junk":          testPolicy + "!",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadUpdatePolicy(policyFile(t, raw)); err == nil {
				t.Fatal("invalid policy JSON accepted")
			}
		})
	}
}

func TestAdvisoryDiscovery(t *testing.T) {
	for _, replace := range [][2]string{
		{"42", "0"}, {"v1.6.0", "dev"}, {"v1.5.4", "v1.3.0"}, {"v1.5.2", "v1.9.9"}, {"2027-02-28T00:00:00Z", "soon"},
		{`"rollout_percent":5`, `"rollout_percent":101`}, {`"protocol_min":1`, `"protocol_min":3`},
	} {
		raw := strings.Replace(testPolicy, replace[0], replace[1], 1)
		if _, err := loadUpdatePolicy(policyFile(t, raw)); err == nil {
			t.Fatal("invalid policy accepted", replace)
		}
	}
	p, err := loadUpdatePolicy(policyFile(t, testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []*component.Policy{nil, p} {
		s := &Server{updates: policy}
		for _, query := range []string{"", "?updates=0", "?updates=1&updates=0", "?updates=1"} {
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/discovery"+query, nil))
			var d map[string]json.RawMessage
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &d) != nil {
				t.Fatal(w.Code)
			}
			if query == "?updates=1" && policy != nil {
				var update component.Policy
				if json.Unmarshal(d["updates"], &update) != nil || update.Revision != 42 || update.Validate() != nil || len(d) != 5 {
					t.Fatal("missing watermarks")
				}
			} else if len(d) != 4 || d["updates"] != nil {
				t.Fatal("legacy discovery changed")
			}
		}
	}
}

func TestComponentStatusLifecycle(t *testing.T) {
	f := newFixture(t, "operator")
	const path = "/v1/component-status"
	post := func(c *http.Client, token string, v any, want int) {
		t.Helper()
		status, body := f.request(c, token, "POST", path, "", v)
		if status != want {
			t.Fatalf("%d want %d: %s", status, want, body)
		}
	}
	post(f.client, f.alice, struct{}{}, 404)
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.cfg.UpdatePolicyFile = policyFile(t, testPolicy)
	f.start()
	post(f.client, "", struct{}{}, 401)
	n, c := f.readyNode()
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	build := component.Build{Version: "v1.3.0", BuildRevision: "a1234567", ProtocolMin: 1, ProtocolMax: 1, Features: []string{"component_status_v1"}}
	v := component.Status{Build: build, NodeID: n.ID, Role: "agent", OS: "linux", Arch: "amd64", ArtifactSHA256: strings.Repeat("a", 64), ObservedAt: now.Add(time.Hour), EffectiveMode: component.AutoMinor}
	status, body := f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, body, 200)
	if !d.SupportsComponentStatusV1 || d.UpdatePolicyRevision != 42 {
		t.Fatal("agent negotiation")
	}
	post(f.client, f.bob, v, 403)
	bad := v
	bad.NodeID = "another"
	post(c, "", bad, 403)
	bad = v
	bad.Features = []string{"token"}
	post(c, "", bad, 400)
	bad = v
	bad.BuildRevision = "/private/path"
	post(c, "", bad, 400)
	bad = v
	bad.Role = "daemon"
	post(c, "", bad, 403)
	post(c, "", map[string]any{"private_key": "secret"}, 400)
	b := spec(n.ID, "vm")
	b.ID, b.Generation, b.Project, b.BootID, b.Observed = "sbx-vm", 2, "poc", "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb", "running"
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	v.GuestHelpers = []component.Guest{{Build: component.Build{Version: "wp1a-v2"}, SandboxID: b.ID, Generation: 1, BootID: b.BootID, Expected: v.ArtifactSHA256, Measured: v.ArtifactSHA256}}
	post(c, "", v, 403)
	v.GuestHelpers[0].Generation = 2
	post(c, "", v, 200)
	key := componentID("poc", n.ID, "agent")
	getStatus := func() component.Status {
		r, err := get[component.Status](f.s.store.db, componentKind, key)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if stored := getStatus(); !stored.ObservedAt.Equal(now) || len(stored.GuestHelpers) != 1 || stored.GuestHelpers[0].Version != component.Unknown {
		t.Fatalf("bad snapshot %+v", stored)
	}
	for _, endpoint := range []string{"/v1/catalog", "/v1/nodes", "/v1/nodes/" + n.ID} {
		status, raw := f.request(f.client, f.alice, "GET", endpoint, "", nil)
		if status != 200 || !bytes.Contains(raw, []byte(`"would_block":true`)) || !bytes.Contains(raw, []byte(`"state":"compatibility"`)) || !bytes.Contains(raw, []byte(`"digest_prefix":"aaaaaaaaaaaa"`)) {
			t.Fatalf("no advisory for %s: %d", endpoint, status)
		}
		for _, private := range []string{"auto-minor", "a1234567", "guest_helpers", "artifact_sha256"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("private summary", private)
			}
		}
	}
	// Continued reports and commands are independent of the observed floor.
	postReport, _ := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{})
	if postReport != 200 {
		t.Fatal("floor blocked heartbeat")
	}
	v.Version = "v1.6.0"
	for range 4 {
		now = now.Add(200 * time.Millisecond)
		post(c, "", v, 200)
	}
	if got := getStatus(); got.Version != "v1.3.0" {
		t.Fatal("snapshot churn")
	}
	now = now.Add(31 * time.Second)
	post(c, "", v, 200)
	if getStatus().Version != "v1.6.0" {
		t.Fatal("snapshot did not refresh")
	}
	// A clock correction invalidates the future snapshot. The next report
	// from the same process must immediately restore a usable summary.
	now = now.Add(-31 * time.Second)
	view := protocol.Node{ID: n.ID}
	f.s.summarizeNode(&view, getStatus())
	if view.VersionSummary.Running != component.Unknown || view.VersionSummary.Digest != "" {
		t.Fatal("future snapshot visible")
	}
	post(c, "", v, 200)
	repaired := getStatus()
	f.s.summarizeNode(&view, repaired)
	if !repaired.ObservedAt.Equal(now) || view.VersionSummary.Running != v.Version || view.VersionSummary.State != "current" || view.VersionSummary.Digest != v.ArtifactSHA256[:12] {
		t.Fatalf("clock rollback left a stale snapshot: %v %+v", repaired.ObservedAt, view.VersionSummary)
	}
	v.Role = "host_helper"
	v.GuestHelpers = nil
	post(c, "", v, 200)
	v.Role = "guest_helper"
	post(c, "", v, 200)
	if getStatus().Role != "agent" {
		t.Fatal("role collision")
	}

	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	device := pairClient(t, p, en)
	instance := protocol.NewID("agent")
	status, body = f.request(device, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
	l := decode[protocol.NodeLease](t, status, body, 200)
	v.NodeID, v.Role, v.InstanceID, v.LeaseEpoch = en.Node.ID, "agent", instance, l.Epoch
	post(c, "", v, 403)
	post(device, "", v, 200)
	v.LeaseEpoch++
	post(device, "", v, 409)
	v.LeaseEpoch--
	v.InstanceID = "wrong"
	post(device, "", v, 409)
	status, _ = f.request(device, "", "GET", fmt.Sprintf("/v1/nodes/self/commands?instance_id=%s&lease_epoch=%d", instance, l.Epoch), "", nil)
	if status != 200 {
		t.Fatal("commands blocked")
	}

	// Project relays hold distinct execution and egress-session epochs.
	relay := en.Node
	relay.Role, relay.ComputeQuota, relay.LastSeen = protocol.NodeRoleEgressOnly, new(int), now
	relay.PeerKey, relay.Address = "managed-peer", "managed-address"
	f.s.cfg.ManagedRelays = []string{relay.ID}
	if err := put(f.s.store.db, "node", relay.ID, relay); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "egress-session", relay.ID, daemonLease{Epoch: 12, InstanceID: instance, ProxyKind: "managed"}); err != nil {
		t.Fatal(err)
	}
	v.Role, v.InstanceID, v.LeaseEpoch = "daemon", instance, 12
	post(device, "", v, 409)
	v.NodeLeaseEpoch = l.Epoch
	post(device, "", v, 200)
	// Only the execution epoch changes. The egress session and server
	// timestamp stay fixed, so normal coalescing would hide the new lease.
	l.Epoch++
	if err := put(f.s.store.db, "node-lease", relay.ID, l); err != nil {
		t.Fatal(err)
	}
	post(device, "", v, 409)
	v.NodeLeaseEpoch, v.ActiveStreams = l.Epoch, 2
	post(device, "", v, 200)
	latest, err := get[component.Status](f.s.store.db, componentKind, componentID("poc", relay.ID, "daemon"))
	if err != nil || latest.NodeLeaseEpoch != l.Epoch || latest.LeaseEpoch != 12 || latest.ActiveStreams != 2 {
		t.Fatalf("execution lease change was coalesced: %+v %v", latest, err)
	}
	post(f.client, f.alice, v, 403)
	v.LeaseEpoch--
	post(device, "", v, 403)
	v.NodeLeaseEpoch = 0
	if err := put(f.s.store.db, "node", en.Node.ID, en.Node); err != nil {
		t.Fatal(err)
	}

	creator := protocol.Node{ID: "creator", Role: protocol.NodeRoleEgressOnly, ComputeQuota: new(int), Owner: "alice", Project: "poc", LastSeen: now, PeerKey: "peer", Address: "address"}
	if err := put(f.s.store.db, "node", creator.ID, creator); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "egress-session", creator.ID, daemonLease{Epoch: 3, InstanceID: "daemon-test"}); err != nil {
		t.Fatal(err)
	}
	v.NodeID, v.Role, v.InstanceID, v.LeaseEpoch, v.ActiveStreams = creator.ID, "daemon", "daemon-test", 3, 4
	post(f.client, f.bob, v, 403)
	post(f.client, f.alice, v, 200)
	v.LeaseEpoch--
	post(f.client, f.alice, v, 403)
	v.LeaseEpoch++
	v.InstanceID = "other"
	post(f.client, f.alice, v, 403)
	v.InstanceID = "daemon-test"
	creator.Project = "other"
	if err := put(f.s.store.db, "node", creator.ID, creator); err != nil {
		t.Fatal(err)
	}
	post(f.client, f.alice, v, 403)
	now = now.Add(time.Minute)
	v.NodeID, v.Role, v.InstanceID, v.LeaseEpoch = en.Node.ID, "agent", instance, l.Epoch
	post(device, "", v, 409)
}
