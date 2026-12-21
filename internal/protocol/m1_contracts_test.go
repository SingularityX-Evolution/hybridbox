package protocol

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestM1NetworkPolicy(t *testing.T) {
	for _, p := range []NetworkPolicy{{}, {EgressMode: EgressModeHost}, {EgressMode: EgressModeDisabled}, {EgressMode: EgressModeCreator, EgressNodeID: "daemon-a"}} {
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []NetworkPolicy{{EgressMode: "invalid"}, {EgressMode: EgressModeHost, EgressNodeID: "a"}, {EgressNodeID: "a"}, {EgressMode: EgressModeCreator}, {EgressMode: EgressModeCreator, EgressNodeID: "user@host"}} {
		if p.Validate() == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}

func TestM1WireContracts(t *testing.T) {
	for _, v := range []any{Node{}, NodeStatus{}, Sandbox{}, Operation{}, NetworkPolicy{}, IdentityInfo{}} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"org_id", "compute_quota", "transport_path", "egress_mode", "egress_node_id", "projects", "quota"} {
			if strings.Contains(string(raw), key) {
				t.Errorf("unexpected %s in %s", key, raw)
			}
		}
	}
	for _, v := range []any{
		Node{Role: NodeRoleEgressOnly, OrgID: "o", Status: &NodeStatus{TransportPath: &TransportPathStatus{Kind: TransportPathDERPRelay}}},
		Sandbox{OrgID: "o", NetworkPolicy: &NetworkPolicy{EgressMode: EgressModeCreator, EgressNodeID: "daemon-a"}}, Operation{OrgID: "o"},
		EgressTunnelStatus{Mode: EgressModeHost, State: "connected", ProxyKind: "direct"},
		Organization{ID: "o", Personal: true}, Project{ID: "p", OrgID: "o"},
		IdentityInfo{Subject: "s", Project: "p", Projects: []ProjectMember{{ProjectID: "p", Role: "owner"}}, Quota: &QuotaSpec{MaxActiveVCPU: 4}},
		QuotaUsage{ReservedMemoryMiB: 1024},
		MeteringLedgerEntry{MetricKind: MetricVCPUSeconds, Delta: math.MinInt64}, MeteringSummary{CPUSeconds: math.MaxInt64, MemoryMiBSeconds: 1, RelayBytes: 2, GPUSeconds: 3}, RelayUsageReport{BytesUp: math.MaxInt64},
	} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out := reflect.New(reflect.TypeOf(v))
		if err = json.Unmarshal(raw, out.Interface()); err != nil || !reflect.DeepEqual(out.Elem().Interface(), v) {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	for _, q := range []QuotaSpec{{MaxActiveSandboxes: -1}, {MaxActiveVCPU: -1}, {MaxActiveMemoryMiB: -1}, {MaxDiskGiB: -1}} {
		if q.Validate() == nil {
			t.Fatal("negative limit accepted")
		}
	}
	if (QuotaSpec{}).Validate() != nil {
		t.Fatal("zero defaults rejected")
	}
}

func TestM1PublicStatusFields(t *testing.T) {
	for _, v := range []any{EgressTunnelStatus{ProxyKind: "http://user:secret@host"}, EgressTunnelStatus{Reason: "http://user:secret@host"}, TransportPathStatus{FallbackReason: "tailcat://peer?psk=secret"}} {
		if _, err := json.Marshal(v); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("unsafe status serialization")
		}
	}
	for _, v := range []any{TransportPathStatus{}, EgressTunnelStatus{}} {
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
			switch typ.Field(i).Name {
			case "Kind", "STUNEnabled", "DERPRegionID", "FallbackReason", "RTTMillis", "ObservedAt", "Mode", "State", "ProxyKind", "UpdatedAt", "Reason":
			default:
				t.Errorf("unreviewed status field %s", typ.Field(i).Name)
			}
		}
	}
}
