package main

import (
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestAdvertisedDebianDefault(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		old := protocol.Environment{ID: "ubuntu-2404-" + arch, Arch: arch, ImageSHA256: "old"}
		slim := protocol.Environment{ID: "debian-slim-" + arch, Arch: arch, ImageSHA256: "new"}
		node := protocol.Node{Status: &protocol.NodeStatus{Arch: arch, Environments: []protocol.Environment{old, slim}}}
		for id, want := range map[string]protocol.Environment{"": slim, old.ID: old, "sha256:old": old} {
			if got, err := advertised(node, id); err != nil || got != want {
				t.Fatalf("%s: %v %v", id, got, err)
			}
		}
		node.Status.Environments = []protocol.Environment{old}
		if got, err := advertised(node, ""); err != nil || got != old {
			t.Fatal("legacy node blocked")
		}
		node.Status.Environments = []protocol.Environment{old, slim, slim}
		if _, err := advertised(node, ""); err == nil {
			t.Fatal("ambiguous default accepted")
		}
	}
}
