package firecracker

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCapsulePrivateRoot(t *testing.T) {
	for _, bin := range []string{"debugfs", "mkfs.ext4", "truncate"} {
		if _, e := exec.LookPath(bin); e != nil {
			t.Skip("requires ext4 tools")
		}
	}
	root := t.TempDir()
	h := &Helper{Config: HostConfig{StateDir: root}}
	p := protocol.LocalityProfile{ID: "profile", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	provision := func(c protocol.CapsuleBinding, name string) [32]byte {
		b := protocol.Sandbox{ID: name, VolumeID: c.VolumeID, Project: c.Project, Capsule: &c, NetworkPolicy: &protocol.NetworkPolicy{Locality: &p}}
		r := fcRecord{Sandbox: b, CoW: protocol.CoWModeCopy}
		if e := os.MkdirAll(h.dir(name), 0700); e != nil {
			t.Fatal(e)
		}
		disk := filepath.Join(root, name+".ext4")
		for _, cmd := range [][]string{{"truncate", "-s", "32M", disk}, {"mkfs.ext4", "-q", disk}, {"debugfs", "-w", "-R", "mkdir /etc", disk}, {"debugfs", "-w", "-R", "mkdir /etc/default", disk}} {
			if e := exec.Command(cmd[0], cmd[1:]...).Run(); e != nil {
				t.Fatal(e)
			}
		}
		if e := h.capsuleFiles(t.Context(), r, disk, true); e != nil {
			t.Fatal(e)
		}
		if e := h.capsuleFiles(t.Context(), r, disk, false); e != nil {
			t.Fatal(e)
		}
		if e := h.capsuleLocaltime(t.Context(), disk, "/usr/share/zoneinfo/Etc/UTC", false); e == nil {
			t.Fatal("wrong time zone accepted")
		}
		got := map[string]string{}
		files, _ := c.Files()
		for file := range files {
			out, e := exec.Command("debugfs", "-R", "cat "+file, disk).Output()
			if e != nil {
				t.Fatal(e)
			}
			got[file] = string(out)
		}
		if got["/etc/hosts"] != "127.0.0.1 localhost\n127.0.1.1 "+c.Hostname+"\n" || got["/etc/default/locale"] != "TZ=Asia/Kuala_Lumpur\nLANG=ms_MY.UTF-8\nLC_ALL=ms_MY.UTF-8\n" {
			t.Fatal("guest identity files")
		}
		if e := exec.Command("debugfs", "-w", "-R", "rm /etc/machine-id", disk).Run(); e != nil {
			t.Fatal(e)
		}
		if h.capsuleFiles(t.Context(), r, disk, false) == nil {
			t.Fatal("drift accepted")
		}
		raw, _ := json.Marshal(got)
		return sha256.Sum256(raw)
	}
	makeID := func() protocol.CapsuleBinding {
		c, e := protocol.NewCapsuleBinding(protocol.Volume{ID: protocol.NewID("vol"), Project: p.Project}, p)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	c := makeID()
	a := provision(c, "one")
	if provision(c, "cold") != a || provision(makeID(), "other") == a {
		t.Fatal("identity mismatch")
	}
}
