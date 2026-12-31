package control

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/testutil/pgtest"
	"os"
	"testing"
)

func TestCapsuleColdBinding(t *testing.T) {
	db := ""
	if os.Getenv("POSTGRES_DSN") != "" {
		db = pgtest.New(t)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	st, err := openConfiguredStore(dir, db)
	if err != nil {
		t.Fatal(err)
	}
	p := protocol.LocalityProfile{ID: "profile", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	if err = immutable(st.db, localityKind, localityKey(p), p); err != nil {
		t.Fatal(err)
	}
	change := p
	change.Country = "GB"
	if immutable(st.db, localityKind, localityKey(p), change) == nil {
		t.Fatal("version overwritten")
	}
	runtimeName := "linux-firecracker"
	bind := func(id string) *protocol.CapsuleBinding {
		v := protocol.Volume{ID: id, Project: p.Project, State: protocol.VolumeAvailable}
		b := protocol.Sandbox{Project: v.Project, VolumeID: id, Runtime: runtimeName, NetworkPolicy: &protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, ProxyPublicWeb: true, EgressNodeID: p.EgressNodeID, EgressProfileID: p.EgressProfileID}}
		if err := bindCapsule(st.db, v, &b); err != nil {
			t.Fatal(err)
		}
		if err := persistCapsule(st.db, &b); err != nil {
			t.Fatal(err)
		}
		stored := b.Capsule
		b.Capsule = nil
		b.NetworkPolicy = nil
		if bindCapsule(st.db, v, &b) == nil {
			t.Fatal("downgrade accepted")
		}
		return stored
	}
	id := protocol.NewID("vol")
	c := bind(id)
	if err = st.close(); err != nil {
		t.Fatal(err)
	}
	st, err = openConfiguredStore(dir, db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	if *bind(id) != *c {
		t.Fatal("identity drift after reopening store")
	}
	runtimeName = "mac-vz"
	if *bind(id) != *c {
		t.Fatal("identity drift")
	}
	d := bind(protocol.NewID("vol"))
	if d.MachineID == c.MachineID || d.Hostname == c.Hostname {
		t.Fatal("identity reused")
	}
}
