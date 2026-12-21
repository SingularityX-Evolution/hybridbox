package protocol

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
)

func TestWorkloadIdentityLabels(t *testing.T) {
	id := WorkloadIdentity{
		Instance: "worker", TTLSeconds: 300,
		Labels: map[string]string{"example.com/job": "任务/1", "build": "release-1.2"},
	}
	raw, err := json.Marshal(id)
	var got WorkloadIdentity
	if err != nil || json.Unmarshal(raw, &got) != nil || got.Validate() != nil ||
		got.Instance != id.Instance || got.TTLSeconds != id.TTLSeconds || !maps.Equal(got.Labels, id.Labels) {
		t.Fatalf("round trip: %s, %v", raw, err)
	}
	binding, err := got.BindingJSON()
	if err != nil || string(binding) != `{"instance":"worker","labels":{"build":"release-1.2","example.com/job":"任务/1"}}` ||
		got.TTLSeconds != 300 || !maps.Equal(got.Labels, id.Labels) {
		t.Fatalf("unstable certificate binding: %s, %v", binding, err)
	}
	for _, input := range []string{
		`{"job":"batch","version":"v1"}`,
		"{\"labels\":{\"job\":\"\xff\"}}",
		`{"labels":{"job":"a"},"unknown":true}`,
	} {
		if json.Unmarshal([]byte(input), &id) == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}

func TestWorkloadIdentityInvalidClaims(t *testing.T) {
	tooMany := map[string]string{}
	for i := 0; i < 33; i++ {
		tooMany[strings.Repeat("x", i+1)] = "v"
	}
	for _, labels := range []map[string]string{
		nil, {}, tooMany,
		{"": "v"}, {"bad key": "v"}, {"Job": "v"}, {"job/ID": "v"}, {"JOB_ID": "v"},
		{strings.Repeat("k", 64): "v"}, {"job": ""},
		{"job": " "}, {"job": "a\n"}, {"job": "a\x00"}, {"job": "a\t"}, {"job": "a\u202e"},
		{"job": strings.Repeat("v", 129)},
	} {
		if (WorkloadIdentity{Labels: labels}).Validate() == nil {
			t.Fatalf("accepted invalid labels: %q", labels)
		}
	}
	if (WorkloadIdentity{Labels: map[string]string{"job": "x"}, TTLSeconds: MaxWorkloadTTLSeconds + 1}).Validate() == nil {
		t.Fatal("accepted excessive TTL")
	}
}

func TestWorkloadIdentityBindingSize(t *testing.T) {
	id := WorkloadIdentity{Instance: "example", Labels: map[string]string{"job": "x"}}
	for i := 0; i < 31; i++ {
		id.Labels[fmt.Sprintf("k%02d", i)] = strings.Repeat("x", 120)
	}
	raw, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	id.Labels["job"] += strings.Repeat("y", 4096-len(raw))
	id.TTLSeconds = 300
	binding, err := id.BindingJSON()
	if err != nil || len(binding) != 4096 || id.Validate() != nil {
		t.Fatalf("exact 4096 byte binding rejected: %d, %v", len(binding), err)
	}
	id.Labels["job"] += "z"
	if id.Validate() == nil {
		t.Fatal("accepted 4097 byte binding")
	}
	// Escaping makes the payload exceed 4096 even with small raw values.
	id = WorkloadIdentity{Labels: map[string]string{}}
	for i := 0; i < 6; i++ {
		id.Labels[fmt.Sprintf("k%d", i)] = strings.Repeat("&", 128)
	}
	if id.Validate() == nil {
		t.Fatal("accepted oversized escaped binding")
	}
}
