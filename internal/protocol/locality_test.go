package protocol

import (
	"strings"
	"testing"
)

func validTestLocality() LocalityProfile {
	return LocalityProfile{ID: "locked", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
}
func TestLocalityCanonicalZone(t *testing.T) {
	p := validTestLocality()
	for _, zone := range []string{p.Timezone, "Etc/GMT+1", "America/Argentina/Buenos_Aires"} {
		p.Timezone = zone
		if err := p.Validate(); err != nil {
			t.Errorf("zone %q: %v", zone, err)
		}
	}
	for _, zone := range []string{"./Asia/Kuala_Lumpur", "Asia/./Kuala_Lumpur", "Asia//Kuala_Lumpur", "right/Asia/Kuala_Lumpur", "posix/Asia/Kuala_Lumpur", "Asia/Kuala_Lumpur\nTZ=UTC", "Asia/Kuala_Lumpur\"", "Asia/Kuala'Lumpur", "Asia/Kuala Lumpur", "Asia/../UTC", "Asia/Unknown", "Asia/" + strings.Repeat("a", 60)} {
		p.Timezone = zone
		if p.Validate() == nil {
			t.Errorf("accepted %q", zone)
		}
	}
}
func TestLocalitySandboxIsolation(t *testing.T) {
	p := validTestLocality()
	b := Sandbox{ID: "box", Name: "box", NodeID: "compute", WorkDiskID: "work", Runtime: "linux-firecracker", Resources: Resources{VCPU: 1, MemoryMiB: 512, DiskGiB: 1}, NetworkPolicy: &NetworkPolicy{Locality: &p, EgressMode: EgressModeRelay, EgressProfileID: p.EgressProfileID, EgressNodeID: p.EgressNodeID, ProxyPublicWeb: true}}
	b.Runtime = "mac-vz"
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	b.Runtime = "linux-firecracker"
	for _, project := range []string{"", p.Project} {
		b.Project = project
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		runtime, project string
		lab              bool
	}{{"mac-vz", p.Project, true}, {"mac-vz", "other", false}, {"linux-gpu", p.Project, false}, {b.Runtime, "other", false}, {b.Runtime, p.Project, true}} {
		invalid := b
		invalid.Runtime = test.runtime
		invalid.Project = test.project
		invalid.TrustedLab = test.lab
		if invalid.Validate() == nil {
			t.Errorf("accepted %+v", test)
		}
	}
}
