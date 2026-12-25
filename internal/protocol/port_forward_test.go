package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReservedAndBlockedGuestPorts(t *testing.T) {
	for _, port := range []int{22, 53, 3128} {
		if !IsReservedGuestPort(port) {
			t.Errorf("port %d should be reserved", port)
		}
		if !IsBlockedGuestPort(port, nil) {
			t.Errorf("port %d should be blocked", port)
		}
	}
	for _, port := range []int{80, 443, 3000, 5173, 5432, 8080, 65535} {
		if IsReservedGuestPort(port) {
			t.Errorf("port %d should not be reserved", port)
		}
		if IsBlockedGuestPort(port, nil) {
			t.Errorf("port %d should not be blocked without policy", port)
		}
	}
	for _, port := range []int{-1, 0, 65536} {
		if !IsBlockedGuestPort(port, nil) {
			t.Errorf("out-of-range port %d should be blocked", port)
		}
	}
	policy := &NetworkPolicy{
		VsockForwards: []VsockForward{
			{GuestPort: 4444, HostEndpointKey: "metrics"},
		},
	}
	if !IsBlockedGuestPort(4444, policy) {
		t.Fatal("vsock forward port should be blocked")
	}
	if IsBlockedGuestPort(4445, policy) {
		t.Fatal("unrelated port should not be blocked")
	}
}

func TestSanitizeListeningPorts(t *testing.T) {
	policy := &NetworkPolicy{
		VsockForwards: []VsockForward{{GuestPort: 9090, HostEndpointKey: "agent"}},
	}
	longName := strings.Repeat("a", 50)
	in := []ListeningPort{
		{Port: 22, Address: "0.0.0.0", Process: "sshd"},
		{Port: 53, Address: "127.0.0.1", Process: "systemd-resolved"},
		{Port: 3128, Address: "127.0.0.1", Process: "egress"},
		{Port: 9090, Address: "127.0.0.1", Process: "vsock"},
		{Port: 8080, Address: "127.0.80.1", Process: "storage-bridge"},
		{Port: 8081, Address: "127.80.0.1", Process: "storage-bridge"},
		{Port: 8082, Address: "172.30.0.2", Process: "external"},
		{Port: 5173, Address: "::1", Process: "node\x00\n\t --secret=abc"},
		{Port: 3000, Address: "::", Process: ""},
		{Port: 3000, Address: "127.0.0.1", Process: "next-server"},
		{Port: 4000, Address: "0.0.0.0", Process: longName},
	}
	got := SanitizeListeningPorts(in, policy)
	if len(got) != 3 {
		t.Fatalf("got %d ports: %+v", len(got), got)
	}
	if got[0].Port != 3000 || got[0].Address != "127.0.0.1" || got[0].Process != "next-server" {
		t.Fatalf("unexpected port 3000 entry: %+v", got[0])
	}
	if got[1].Port != 4000 || len(got[1].Process) != MaxListeningProcessLen {
		t.Fatalf("unexpected truncated process: %+v", got[1])
	}
	if got[2].Port != 5173 || got[2].Address != "::1" || strings.ContainsAny(got[2].Process, "\x00\n\t") {
		t.Fatalf("unexpected sanitized process: %+v", got[2])
	}
	var many []ListeningPort
	for p := 20000; p >= 10000; p-- {
		many = append(many, ListeningPort{Port: p, Address: "127.0.0.1", Process: "   " + strings.Repeat("x", 4096)})
	}
	capped := SanitizeListeningPorts(many, nil)
	if len(capped) != MaxListeningPorts || cap(capped) != MaxListeningPorts || capped[0].Port != 10000 || capped[len(capped)-1].Port != 10031 {
		t.Fatalf("unexpected streaming cap result len=%d cap=%d first=%d last=%d", len(capped), cap(capped), capped[0].Port, capped[len(capped)-1].Port)
	}
	if len(capped[0].Process) != MaxListeningProcessLen || strings.HasPrefix(capped[0].Process, " ") {
		t.Fatalf("unexpected bounded process name: %q", capped[0].Process)
	}
}

func TestGrantTargetPortOmitEmptyBackwardCompatible(t *testing.T) {
	raw, err := json.Marshal(Grant{ID: "grant-1", Action: "connect", ServiceID: "svc-1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "target_port") {
		t.Fatalf("zero target_port must be omitted for backward compatibility: %s", raw)
	}
	raw, err = json.Marshal(Grant{ID: "grant-2", Action: "port-forward", TargetPort: 3000})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"target_port":3000`) || strings.Contains(string(raw), "service_id") {
		t.Fatalf("unexpected port-forward grant JSON: %s", raw)
	}
}
