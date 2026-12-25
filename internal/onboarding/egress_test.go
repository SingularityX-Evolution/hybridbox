package onboarding

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestInstallationEgressPolicyProtectsAllPublicEndpoints(t *testing.T) {
	a := Attempt{Server: "https://sandbox.example.com:9443", ControlURL: "https://nodes.example.com:9443"}
	r := Release{RelayRegion: json.RawMessage(`{"Nodes":[{"HostName":"relay.example.com"},{"HostName":"sandbox.example.com"}]}`)}
	p, e := installationEgressPolicy(a, r)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(p.DenyHosts, []string{"nodes.example.com", "relay.example.com", "sandbox.example.com"}) {
		t.Fatalf("incorrect protected endpoints: %#v", p)
	}
	a.Server, a.ControlURL = "https://127.0.0.1:9443", "https://[::1]:9444"
	p, e = installationEgressPolicy(a, r)
	if e != nil || !reflect.DeepEqual(p.DenyHosts, []string{"relay.example.com", "sandbox.example.com"}) {
		t.Fatalf("private fixture endpoint incorrectly added: %#v %v", p, e)
	}
	r.RelayRegion = json.RawMessage(`{"Nodes":[{"HostName":"relay.example.com/credentials"}]}`)
	if _, e = installationEgressPolicy(a, r); e == nil {
		t.Fatal("invalid relay accepted")
	}
}

func TestInstallationEgressPolicyPrivateResumableAndPreservesAdministratorEdits(t *testing.T) {
	state := t.TempDir()
	if e := os.Chmod(state, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(state, "egress-policy.json")
	required := nodeEgressPolicy{DenyHosts: []string{"sandbox.example.com"}, DenyCIDRs: []string{}}
	if e := ensureEgressPolicy(state, required); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("egress policy is not private")
	}
	custom := []byte("{\n \"deny_hosts\": [\"sandbox.example.com\", \"private.example.com\"], \"deny_cidrs\": [\"8.8.8.8/32\"]\n}\n")
	if e = os.WriteFile(path, custom, 0600); e != nil {
		t.Fatal(e)
	}
	if e = ensureEgressPolicy(state, required); e != nil {
		t.Fatal(e)
	}
	actual, _ := os.ReadFile(path)
	if string(actual) != string(custom) {
		t.Fatal("resume overwrote administrator policy")
	}
	required.DenyHosts = append(required.DenyHosts, "new-control.example.com")
	if e = ensureEgressPolicy(state, required); e == nil {
		t.Fatal("changed protected endpoints silently weakened policy")
	}
	actual, _ = os.ReadFile(path)
	if string(actual) != string(custom) {
		t.Fatal("failed policy validation modified existing file")
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if e = ensureEgressPolicy(state, required); e == nil {
		t.Fatal("public policy file accepted")
	}
}

func TestInstallationAgentArgumentsUsePrivateEgressPolicy(t *testing.T) {
	state := "/Users/test/.hbx-node"
	args := targetArguments(state, filepath.Join(state, "releases", "test-v1"), Release{OS: "darwin", Arch: "arm64"})
	for i, arg := range args {
		if strings.Contains(arg, "allow-private") || strings.Contains(arg, "allow-host") {
			t.Fatal("unsafe network bypass option")
		}
		if arg == "--egress-policy" {
			if i+1 >= len(args) || args[i+1] != filepath.Join(state, "egress-policy.json") {
				t.Fatal("policy argument is outside dedicated node state")
			}
			return
		}
	}
	t.Fatal("Agent missing the controlled egress policy argument")
}
