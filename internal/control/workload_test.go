package control

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func workloadNode(t *testing.T, f *fixture, n protocol.Node, device *http.Client) {
	t.Helper()
	topology := &protocol.NodeCapabilities{EgressModes: []protocol.EgressMode{protocol.EgressModeCreator, protocol.EgressModeRelay, protocol.EgressModeDisabled},
		VMLimits:  protocol.VMLimits{MaxVCPUPerVM: 6, MaxMemoryMiBPerVM: 8192, MaxDiskGiBPerVM: 16},
		TotalVCPU: 12, AllocatableVCPU: 10, TotalMemoryMiB: 32768, AllocatableMemoryMiB: 24576,
		NUMANodes: 1, VsockSupported: true, L4AllowlistSupported: true, VsockEndpointKeys: []string{"gateway"},
		GPUDevices: []protocol.GPUDeviceCapability{},
	}
	limits := protocol.DefaultNodeLimits()
	limits.MaxVCPU, limits.MaxMemoryMiB = 10, 24576
	status, raw := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Status: &protocol.NodeStatus{NodeCapabilities: topology, Platform: "darwin", Arch: "arm64",
			Phase: "notready", Reason: "node recipes are locally managed", Limits: limits,
			Capacity: protocol.NodeCapacity{TotalVCPU: 12, TotalMemoryMiB: 32768}},
		Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true,
			NetworkIsolation: true, Topology: topology, ResourceSizing: true, ResourceLimits: &limits}},
	})
	decode[protocol.ReportReceipt](t, status, raw, 200)
	status, raw = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	catalog := decode[protocol.Catalog](t, status, raw, 200)
	for _, node := range catalog.Nodes {
		if node.ID == n.ID && node.Status != nil && node.Status.NodeCapabilities != nil &&
			node.Status.MaxVCPUPerVM == 6 && node.Status.TotalVCPU == 12 && node.Status.VsockSupported &&
			node.Status.L4AllowlistSupported && node.Status.GPUDevices != nil {
			return
		}
	}
	t.Fatalf("catalog lost node topology: %s", raw)
}

func TestWP1aNodeCapacityGPUAndNetworkAdmission(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	workloadNode(t, f, n, device)
	status, raw := f.request(f.client, f.alice, "GET", "/v1/nodes/"+n.ID, "", nil)
	node := decode[protocol.Node](t, status, raw, 200)
	if node.Status.MaxMemoryMiBPerVM != 8192 || node.Status.MaxDiskGiBPerVM != 16 {
		t.Fatal("missing per-VM limits")
	}
	spec := spec(n.ID, "high-resources")
	spec.Resources = protocol.Resources{VCPU: 4, MemoryMiB: 4096, DiskGiB: 12}
	spec.NetworkPolicy = &protocol.NetworkPolicy{
		EgressMode:  protocol.EgressModeDisabled,
		PreferVsock: true, VsockForwards: []protocol.VsockForward{{GuestPort: 8443, HostEndpointKey: "gateway"}},
	}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "higher-quota", spec)
	decode[protocol.Operation](t, status, raw, 202)
	spec.Name, spec.Resources.VCPU = "over-resources", 7
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "over-quota", spec)
	if e := decode[protocol.APIError](t, status, raw, 409); e.Code != "node_capacity" {
		t.Fatal(e)
	}
	spec.Resources.VCPU = 4
	spec.Resources.GPU = &protocol.GPURequest{Count: 1, Isolation: "nvidia"}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "bad-gpu-req", spec)
	if e := decode[protocol.APIError](t, status, raw, 400); e.Code != "invalid_gpu_request" {
		t.Fatal(e)
	}
	spec.Resources.GPU.Isolation = "mig"
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "good-gpu-req", spec)
	if e := decode[protocol.APIError](t, status, raw, 409); e.Code != "gpu_runtime_unavailable" {
		t.Fatal(e)
	}
	spec.Resources.GPU = nil
	spec.NetworkPolicy.VsockForwards[0].HostEndpointKey = "unknown"
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "unapproved-endpoint", spec)
	if e := decode[protocol.APIError](t, status, raw, 409); e.Code != "vsock_endpoint_unapproved" {
		t.Fatal(e)
	}
}

func resultFor(op protocol.Operation, state protocol.RuntimeState) protocol.Report {
	return protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: state}}}
}

func TestWP1aManagedProcessLifecycle(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	op := f.create(n, "daemon-test", f.alice, "daemon-sandbox")
	base := "/v1/sandboxes/" + op.SandboxID + "/processes"
	spec := protocol.ProcessRequest{Name: "trader", Argv: []string{"/bin/echo", "literal;arg"}, RestartPolicy: "on-failure"}
	call := func(client *http.Client, token, method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := f.request(client, token, method, path, key, body)
		if status != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, status, want, raw)
		}
		return raw
	}
	call(f.client, f.alice, "POST", base, "needs-ready", spec, 409)
	runtime := protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-a"}
	call(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(op, runtime), 200)
	call(f.client, f.alice, "POST", base, "", spec, 400)
	call(f.client, f.alice, "POST", base, "unknown-field", map[string]any{"name": "daemon", "argv": []string{"/bin/true"}, "extra": true}, 400)
	for _, path := range []string{"/etc/passwd", "/run/sbx-secrets/../escape", "/run/sbx-secrets/mtls/client.key", "/run/sbx-secrets/a/../escape"} {
		spec.SecretFiles = []protocol.SecretFile{{TargetPath: path, ContentBase64: "dGVzdA=="}}
		call(f.client, f.alice, "POST", base, "invalid-secret", spec, 400)
	}
	secret := "unique-value-must-not-be-in-control-record"
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	spec.SecretFiles = []protocol.SecretFile{{TargetPath: protocol.SecretRoot + "/exchange/key", ContentBase64: encoded}}
	var proc, replay protocol.ProcessStatus
	if err := json.Unmarshal(call(f.client, f.alice, "POST", base, "start-trader", spec, 202), &proc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(call(f.client, f.alice, "POST", base, "start-trader", spec, 202), &replay); err != nil {
		t.Fatal(err)
	}
	if proc.ID != replay.ID || proc.State != "starting" || proc.Desired != "running" || !strings.HasPrefix(proc.ID, "proc-") {
		t.Fatalf("invalid creation: %+v", proc)
	}
	spec.Argv[1] = "different"
	call(f.client, f.alice, "POST", base, "start-trader", spec, 409)
	call(f.client, f.bob, "GET", base, "", nil, 404)
	var persisted []byte
	if err := f.s.store.db.QueryRow("SELECT data FROM objects WHERE kind=$1 AND id=$2", "managed-process", proc.ID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(persisted, []byte(encoded)) || bytes.Contains(persisted, []byte(secret)) || bytes.Contains(persisted, []byte("literal;arg")) {
		t.Fatal("process request persisted in plaintext")
	}
	var desired protocol.Desired
	if err := json.Unmarshal(call(device, "", "GET", "/v1/nodes/self/commands", "", nil, 200), &desired); err != nil {
		t.Fatal(err)
	}
	if len(desired.Processes) != 1 || desired.Processes[0].Spec.SecretFiles[0].ContentBase64 != encoded {
		t.Fatal("missing scoped management delivery")
	}
	report := func(p protocol.ProcessStatus, revision int64, boot string, want int) {
		rt := runtime
		rt.BootID = boot
		req := protocol.Report{Observations: []protocol.Observation{{SandboxID: op.SandboxID, Revision: 1, Generation: 1, Runtime: rt,
			Workload: &protocol.WorkloadObservation{Processes: []protocol.ProcessObservation{{ID: p.ID, Revision: revision, Status: p}}}}}}
		call(device, "", "POST", "/v1/nodes/self/reports", "", req, want)
	}
	proc.PID, proc.State = 345, "running"
	report(proc, 1, runtime.BootID, 200)
	view := call(f.client, f.alice, "GET", base+"/"+proc.ID, "", nil, 200)
	if !bytes.Contains(view, []byte(`"pid":345`)) {
		t.Fatalf("PID not observed: %s", view)
	}
	call(f.client, f.alice, "POST", base+"/"+proc.ID+"/actions", "stop-trader", protocol.ProcessActionRequest{Action: "stop"}, 202)
	call(f.client, f.alice, "POST", base+"/"+proc.ID+"/actions", "stop-trader", protocol.ProcessActionRequest{Action: "stop"}, 202)
	call(f.client, f.alice, "POST", base+"/"+proc.ID+"/actions", "stop-trader", protocol.ProcessActionRequest{Action: "kill"}, 409)
	call(f.client, f.alice, "POST", base+"/"+proc.ID+"/actions", "kill-trader", protocol.ProcessActionRequest{Action: "kill"}, 202)
	desired = protocol.Desired{}
	if err := json.Unmarshal(call(device, "", "GET", "/v1/nodes/self/commands", "", nil, 200), &desired); err != nil {
		t.Fatal(err)
	}
	if len(desired.Processes) != 1 || desired.Processes[0].Action != "kill" || desired.Processes[0].Spec != nil {
		t.Fatal("kill did not supersede stop")
	}
	proc.State, proc.PID, proc.OOMKilled, proc.Signal = "failed", 0, true, "SIGKILL"
	report(proc, 2, runtime.BootID, 200) // stale stop result
	report(proc, 3, runtime.BootID, 200)
	view = call(f.client, f.alice, "GET", "/v1/catalog", "", nil, 200)
	var catalog protocol.Catalog
	if err := json.Unmarshal(view, &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Processes) != 1 || !catalog.Processes[0].OOMKilled || catalog.Processes[0].Desired != "stopped" || catalog.Processes[0].Signal != "SIGKILL" {
		t.Fatalf("catalog process status: %+v", catalog.Processes)
	}
}

func TestWP1aWorkloadPKI(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	b := spec(n.ID, "workload")
	b.WorkloadIdentity = &protocol.WorkloadIdentity{Labels: map[string]string{"job": "batch/A", "version": "v42"}, Instance: "phase-a", TTLSeconds: 240}
	status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "workload-create", b)
	op := decode[protocol.Operation](t, status, raw, 202)
	status, ca := f.request(f.client, "", "GET", "/v1/pki/workload-ca", "", nil)
	if status != 200 {
		t.Fatalf("CA response %d: %s", status, ca)
	}
	caBlock, _ := pem.Decode(ca)
	if caBlock == nil {
		t.Fatal("missing CA PEM")
	}
	pki, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !pki.IsCA {
		t.Fatalf("invalid workload CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(pki)
	getDelivery := func() protocol.CredentialDelivery {
		t.Helper()
		status, raw := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
		d := decode[protocol.Desired](t, status, raw, 200)
		if len(d.Credentials) != 1 || len(d.Credentials[0].Files) != 3 {
			t.Fatalf("unexpected credential deliveries: %d", len(d.Credentials))
		}
		return d.Credentials[0]
	}
	initial := getDelivery()
	readFiles := func(c protocol.CredentialDelivery) map[string][]byte {
		out := map[string][]byte{}
		for _, file := range c.Files {
			content, err := file.Decode()
			if err != nil {
				t.Fatal(err)
			}
			out[file.TargetPath] = content
		}
		return out
	}
	files := readFiles(initial)
	prefix := protocol.SecretRoot + "/mtls/"
	pair, err := tls.X509KeyPair(files[prefix+"client.crt"], files[prefix+"client.key"])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if len(cert.URIs) != 2 || cert.URIs[0].String() != "spiffe://hybridbox/"+f.cfg.Project+"/sandbox/"+op.SandboxID ||
		cert.PublicKeyAlgorithm != x509.Ed25519 || time.Until(cert.NotAfter) > 240*time.Second || time.Until(cert.NotAfter) < 230*time.Second {
		t.Fatalf("invalid certificate claims or TTL: %s %v", cert.URIs, cert.NotAfter)
	}
	binding, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(cert.URIs[1].Opaque, "hybridbox:workload:"))
	var claims protocol.WorkloadIdentity
	if err != nil || json.Unmarshal(binding, &claims) != nil || claims.Labels["job"] != b.WorkloadIdentity.Labels["job"] ||
		claims.Labels["version"] != b.WorkloadIdentity.Labels["version"] || claims.Instance != b.WorkloadIdentity.Instance {
		t.Fatalf("invalid workload binding %s: %v", binding, err)
	}
	var stored []byte
	if err = f.s.store.db.QueryRow("SELECT data FROM objects WHERE kind=$1 AND id=$2", "workload-credential", initial.Serial).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, v := range initial.Files {
		if bytes.Contains(stored, []byte(v.ContentBase64)) {
			t.Fatal("plaintext credential in database")
		}
	}
	runtime := protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-a"}
	status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(op, runtime))
	decode[protocol.ReportReceipt](t, status, raw, 200)
	ack := func(serial string) {
		t.Helper()
		obs := protocol.Observation{SandboxID: op.SandboxID, Revision: 1, Generation: 1, Runtime: runtime, Workload: &protocol.WorkloadObservation{CredentialSerial: serial}}
		status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: []protocol.Observation{obs}})
		decode[protocol.ReportReceipt](t, status, raw, 200)
	}
	ack(initial.Serial)
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+op.SandboxID+"/credentials", "rotate-workload", map[string]int{"ttl_seconds": 120})
	rotated := decode[protocol.WorkloadCredential](t, status, raw, 202)
	if rotated.Serial == initial.Serial || getDelivery().Serial != rotated.Serial || bytes.Contains(raw, []byte("client.key")) {
		t.Fatal("invalid rotation")
	}
	ack(rotated.Serial)
	checkRevoked := func(wanted ...string) {
		t.Helper()
		status, raw := f.request(f.client, "", "GET", "/v1/pki/revocations?format=json", "", nil)
		response := decode[struct{ Revocations []protocol.WorkloadCredential }](t, status, raw, 200)
		if len(response.Revocations) != len(wanted) {
			t.Fatalf("wrong revocations: %+v", response.Revocations)
		}
		for _, serial := range wanted {
			found := false
			for _, rev := range response.Revocations {
				if rev.Serial == serial && len(rev.Fingerprint) == 64 {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing revoked serial %s", serial)
			}
		}
	}
	checkRevoked(initial.Serial)
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", "stop-workload", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
	decode[protocol.Operation](t, status, raw, 202)
	checkRevoked(initial.Serial, rotated.Serial)
	status, raw = f.request(f.client, "", "GET", "/v1/pki/revocations?format=crl", "", nil)
	crl, err := x509.ParseRevocationList(raw)
	if status != 200 || err != nil || len(crl.RevokedCertificateEntries) != 2 || crl.CheckSignatureFrom(pki) != nil {
		t.Fatalf("invalid CRL status=%d error=%v", status, err)
	}
}

func TestWP1aCredentialRotationIdempotency(t *testing.T) {
	for _, tc := range []struct {
		name           string
		request, retry any
	}{
		{name: "explicit TTL", request: map[string]int{"ttl_seconds": 3600}, retry: map[string]int{"ttl_seconds": 3600}},
		{name: "empty body"},
		{name: "default TTL", retry: map[string]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			b := spec(n.ID, "workload-replay")
			b.WorkloadIdentity = &protocol.WorkloadIdentity{Labels: map[string]string{"job": "batch", "version": "v1"}}
			status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "create-replay", b)
			op := decode[protocol.Operation](t, status, raw, 202)
			ready := protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-a"}
			status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(op, ready))
			decode[protocol.ReportReceipt](t, status, raw, 200)
			base := "/v1/sandboxes/" + op.SandboxID
			rotate := func(key string, body any) (int, []byte) {
				return f.request(f.client, f.alice, "POST", base+"/credentials", key, body)
			}
			for _, invalid := range []string{"", "1234567", strings.Repeat("x", 129)} {
				status, raw = rotate(invalid, tc.request)
				if e := decode[protocol.APIError](t, status, raw, 400); e.Code != "invalid_request" || !strings.Contains(e.Message, "Idempotency-Key") {
					t.Fatal(e)
				}
			}
			const key = "rotate-1"
			status, first := rotate(key, tc.request)
			issued := decode[protocol.WorkloadCredential](t, status, first, 202)
			status, before := f.request(f.client, "", "GET", "/v1/pki/revocations", "", nil)
			initial := decode[struct{ Revocations []protocol.WorkloadCredential }](t, status, before, 200)
			if len(initial.Revocations) != 1 || initial.Revocations[0].Serial == issued.Serial {
				t.Fatalf("unexpected initial rotation revocations: %s", before)
			}
			status, replay := rotate(key, tc.retry)
			if status != 202 || !bytes.Equal(first, replay) {
				t.Fatalf("replay response %d %s differs from %s", status, replay, first)
			}
			status, raw = rotate(key, map[string]int{"ttl_seconds": 120})
			if e := decode[protocol.APIError](t, status, raw, 409); e.Code != "idempotency_conflict" {
				t.Fatal(e)
			}
			status, after := f.request(f.client, "", "GET", "/v1/pki/revocations", "", nil)
			if status != 200 || !bytes.Equal(before, after) {
				t.Fatalf("replay changed revocations: before %s, after %d %s", before, status, after)
			}
			status, raw = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
			desired := decode[protocol.Desired](t, status, raw, 200)
			if len(desired.Credentials) != 1 || desired.Credentials[0].Serial != issued.Serial {
				t.Fatalf("the issued credential is no longer pending, got %d deliveries", len(desired.Credentials))
			}
			status, raw = f.request(f.client, f.alice, "POST", base+"/actions", "stop-replay", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
			decode[protocol.Operation](t, status, raw, 202)
			f.http.Close()
			if err := f.s.Close(); err != nil {
				t.Fatal(err)
			}
			f.start()
			status, replay = rotate(key, tc.retry)
			if status != 202 || !bytes.Equal(first, replay) {
				t.Fatalf("replay after stop and restart returned %d %s, want %s", status, replay, first)
			}
		})
	}
}

func TestWP1aDeleteAndForceStopRevokeBeforeNodePoll(t *testing.T) {
	for _, action := range []string{"delete-compute", "force-stop"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			request := spec(n.ID, "workload")
			request.WorkloadIdentity = &protocol.WorkloadIdentity{Labels: map[string]string{"job": "batch", "version": "v1"}}
			status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "create-for-action", request)
			op := decode[protocol.Operation](t, status, raw, 202)
			status, raw = f.request(device, "", "POST", "/v1/nodes/self/reports", "", resultFor(op, protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-a"}))
			decode[protocol.ReportReceipt](t, status, raw, 200)
			status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", action+"-key", protocol.ActionRequest{Action: action, ExpectedRevision: 1})
			decode[protocol.Operation](t, status, raw, 202)
			values, err := list[storedCredential](f.s.store.db, "workload-credential")
			if err != nil || len(values) != 1 || values[0].RevokedAt == nil || len(values[0].Envelope) != 0 {
				t.Fatalf("credential not revoked in lifecycle transaction: %v", err)
			}
		})
	}
}
