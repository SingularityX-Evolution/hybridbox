package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestEphemeralCLI(t *testing.T) {
	reject := remoteCLIConfig(t, func(http.ResponseWriter, *http.Request) {
		t.Error("contacted server before checking persistent binding")
	})
	for _, option := range []string{"--bds", "--volume vol-one"} {
		_, stderr, err := callRemoteCLI(reject, strings.Fields("create test --json --work-disk-policy ephemeral --lease-ttl-seconds 180 "+option), "")
		if err == nil || !strings.Contains(stderr, "invalid_work_disk_policy") || !strings.Contains(stderr, "400") {
			t.Fatal(stderr, err)
		}
	}
	const path = "/v1/sandboxes/sbx-local/lease"
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/v1/nodes":
			_ = enc.Encode([]protocol.Node{{ID: "node-one", OwnerKind: "project",
				Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true, BDS: true, EphemeralWorkDiskSupported: true}},
				Status:       &protocol.NodeStatus{Phase: "ready", EphemeralWorkDiskSupported: true, Environments: []protocol.Environment{{ID: "debian-slim-arm64", Arch: "arm64", Image: "https://example.test/image", ImageSHA256: strings.Repeat("a", 64)}}}}})
		case "/v1/sandboxes":
			var b protocol.Sandbox
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.WorkDiskPolicy != protocol.Ephemeral || b.VolumeID != "" || b.LeaseTTLSeconds != 180 {
				t.Error("invalid local request", err)
			}
			_ = enc.Encode(protocol.CreateSandboxResponse{Operation: protocol.Operation{ID: "op-one", SandboxID: "sbx-local", State: "pending"}, WorkDiskPolicy: protocol.Ephemeral, LeaseID: "lease-one", LeaseEpoch: 1})
		case "/v1/operations/op-one":
			_ = enc.Encode(protocol.Operation{ID: "op-one", SandboxID: "sbx-local", State: "succeeded"})
		case path, path + "/renew", path + "/release":
			if r.URL.Path != path {
				var req protocol.LeaseRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.LeaseID != "lease-one" || req.ExpectedLeaseEpoch != 1 || (r.URL.Path == path+"/renew") != (req.TTLSeconds == 60) {
					t.Error("wrong lease request", err)
				}
			}
			_ = enc.Encode(protocol.Sandbox{ID: "sbx-local", LeaseID: "lease-one", LeaseEpoch: 1})
		default:
			t.Error("unexpected call", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	for _, cmd := range []string{"create test --node node-one --work-disk-policy ephemeral --lease-ttl-seconds 180 --egress offline", "lease get sbx-local", "lease renew sbx-local --lease-id lease-one --expected-lease-epoch 1 --ttl-seconds 60", "lease release sbx-local --lease-id lease-one --expected-lease-epoch 1"} {
		out, stderr, err := callRemoteCLI(cfg, strings.Fields(cmd+" --json"), "")
		if err != nil || !strings.Contains(out, "lease-one") {
			t.Fatal(cmd, stderr, err)
		}
	}
}
