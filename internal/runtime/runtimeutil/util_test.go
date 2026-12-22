package runtimeutil

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestMachineIdentityBindsRetryToIsolationAndOwner(t *testing.T) {
	s := protocol.Sandbox{ID: "s-one", Owner: "alice", Project: "p", NodeID: "n-one", WorkDiskID: "w-one"}
	stateOnly := s
	stateOnly.Observed = "running"
	stateOnly.Generation = 2
	if !SameMachine(s, stateOnly) {
		t.Fatal("observation changed immutable definition")
	}
	helperUpgrade := s
	helperUpgrade.Environment.HelperPath = "/opt/sbx/releases/new/sbx-guest-helper"
	if !SameMachine(s, helperUpgrade) {
		t.Fatal("locally approved helper location became immutable machine identity")
	}
	for _, mutate := range []func(*protocol.Sandbox){
		func(s *protocol.Sandbox) { s.TrustedLab = true },
		func(s *protocol.Sandbox) { s.Owner = "bob" },
		func(s *protocol.Sandbox) { s.FromSnapshotID = "snap-one" },
		func(s *protocol.Sandbox) { s.Resources.VCPU = 2 },
		func(s *protocol.Sandbox) { s.Environment.KernelSHA256 = "different" },
	} {
		other := s
		mutate(&other)
		if SameMachine(s, other) {
			t.Fatal("security/resource definition change accepted as retry")
		}
	}
}

func TestRootRefusesAdoptionAndWrongOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "root")
	if e := InitRoot(p, "a"); e != nil {
		t.Fatal(e)
	}
	if e := InitRoot(p, "a"); e != nil {
		t.Fatal(e)
	}
	if InitRoot(p, "b") == nil {
		t.Fatal("adopted foreign root")
	}
	p2 := t.TempDir()
	os.WriteFile(filepath.Join(p2, "foreign"), []byte("keep"), 0600)
	if InitRoot(p2, "a") == nil {
		t.Fatal("adopted populated directory")
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(p, link)
	if InitRoot(link, "a") == nil {
		t.Fatal("adopted symlink")
	}
}
func TestDigestIsCheckedAndAtomicWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data")
	if e := AtomicWrite(p, []byte("abc"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := VerifyFile(p, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"); e != nil {
		t.Fatal(e)
	}
	if VerifyFile(p, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == nil {
		t.Fatal("wrong hash accepted")
	}
}
func TestFileLockSerializesDifferentOwners(t *testing.T) {
	p := t.TempDir()
	unlock, e := Lock(p)
	if e != nil {
		t.Fatal(e)
	}
	got := make(chan bool)
	go func() {
		u, e := Lock(p)
		if e == nil {
			u()
		}
		got <- e == nil
	}()
	select {
	case <-got:
		t.Fatal("lock did not serialize")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("second lock failed")
		}
	case <-time.After(time.Second):
		t.Fatal("lock not released")
	}
}
