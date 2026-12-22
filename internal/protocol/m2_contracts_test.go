package protocol

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSnapshotCanonicalTree(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	m := SnapshotManifest{RootPath: "/workspace", Entries: []SnapshotEntry{
		{Path: "src/main", Type: "file", Size: 10, Mode: 0644, ChunkDigests: []string{a, b}},
		{Path: "src", Type: "dir", Mode: 0755},
		{Path: "lib/ref", Type: "symlink", LinkTarget: "../src/main"},
	}}
	h, err := m.CanonicalTreeSHA256()
	if err != nil || !snapshotDigest(h) || m.Entries[0].Path != "src/main" {
		t.Fatal(h, err)
	}
	slices.Reverse(m.Entries)
	m.SnapshotID = "other"
	if got, err := m.CanonicalTreeSHA256(); err != nil || got != h {
		t.Fatal("tree hash depends on ordering or envelope", got, err)
	}
	slices.Reverse(m.Entries[2].ChunkDigests)
	if got, err := m.CanonicalTreeSHA256(); err != nil || got == h {
		t.Fatal("chunk order was ignored", err)
	}
	for _, parent := range []SnapshotEntry{{Path: "src", Type: "dir"}, {Path: "lib", Type: "file"}, {Path: "lib", Type: "symlink", LinkTarget: "src"}} {
		invalid := m
		invalid.Entries = append(slices.Clone(m.Entries), parent)
		if _, err := invalid.CanonicalTreeSHA256(); err == nil {
			t.Fatal("accepted conflicting tree", parent)
		}
	}
	m.RootPath = "/"
	if _, err := m.CanonicalTreeSHA256(); err == nil {
		t.Fatal("accepted another root")
	}
}

func TestSnapshotWorkspacePaths(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../escape", "a/../b", "/etc/key", "a//b", "a/./b", "C:/tmp", "a\\b", "a\x00b", "\xff"} {
		if (SnapshotEntry{Path: name, Type: "file"}).Validate() == nil {
			t.Fatalf("invalid entry %q", name)
		}
	}
	for _, target := range []string{"", "/workspace/x", "../../run/sbx-secrets", "a/../../data", "../..", "C:/x", "..\\outside", "\x00"} {
		if (SnapshotEntry{Path: "a/link", Type: "symlink", LinkTarget: target}).Validate() == nil {
			t.Fatalf("invalid link %q", target)
		}
	}
	for _, e := range []SnapshotEntry{
		{Path: "x", Type: "fifo"}, {Path: "x", Type: "device"}, {Path: "x", Type: "socket"}, {Path: "x", Type: "hardlink"},
		{Path: "x", Type: "file", Mode: 04755}, {Path: "x", Type: "dir", Mode: 02755},
		{Path: "x", Type: "file", Size: -1}, {Path: "x", Type: "dir", Size: 1}, {Path: "x", Type: "file", LinkTarget: "x"},
		{Path: "x", Type: "file", ChunkDigests: []string{"invalid"}},
	} {
		if e.Validate() == nil {
			t.Fatal(e)
		}
	}
}

func TestM2OptionalWireFields(t *testing.T) {
	for _, v := range []any{Sandbox{}, Command{}, OperationResult{}, NodeStatus{}, MeteringSummary{}} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"from_snapshot_id", "snapshot", "snapshot_ticket", "warm_pool", "cow_mode", "storage_mib_seconds"} {
			if strings.Contains(string(data), `"`+key+`":`) {
				t.Fatalf("unexpected %s in %s", key, data)
			}
		}
	}
	b := Sandbox{ID: "box", Name: "box", NodeID: "node", Runtime: "mac-vz", WorkDiskID: "disk", Resources: Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4}, FromSnapshotID: "snap-one"}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	b.FromSnapshotID = "../snap"
	if b.Validate() == nil {
		t.Fatal("invalid snapshot ID accepted")
	}
}

func TestSnapshotAndPoolValidation(t *testing.T) {
	s := Snapshot{SnapshotID: "snap-one", Project: "project", Owner: "owner", SourceSandboxID: "sbx-one", Arch: "amd64", Format: SnapshotFormatFileTreeCDC, State: SnapshotStateCreating}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	s.State = SnapshotStateReady
	if s.Validate() == nil {
		t.Fatal("missing manifest accepted")
	}
	s.ManifestSHA256, s.WrappedDEK, s.Signature = strings.Repeat("a", 64), "wrapped", "signed"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	s.ParentSnapshotID = s.SnapshotID
	if s.Validate() == nil {
		t.Fatal("self parent accepted")
	}
	if (SnapshotQuotaSpec{MaxSnapshotMiB: -1}).Validate() == nil {
		t.Fatal("negative quota accepted")
	}
	for _, mode := range []CoWMode{"auto", "overlay-ro", "reflink", "copy"} {
		if !ValidCoWMode(mode) {
			t.Fatal(mode)
		}
	}
	b := WarmPoolBucket{Environment: "env", VCPU: 2, MemoryMiB: 2048, DiskGiB: 4, Target: 1}
	if ValidCoWMode("") || ValidCoWMode("overlay") || b.Validate() != nil {
		t.Fatal("invalid disk or pool policy")
	}
	b.Target = -1
	if b.Validate() == nil {
		t.Fatal("negative target accepted")
	}
}

func TestM2SnapshotTicketScope(t *testing.T) {
	now := time.Now()
	end := now.Add(time.Minute)
	c := Command{
		Operation:      Operation{Action: "create"},
		Sandbox:        Sandbox{Project: "project", FromSnapshotID: "snap"},
		Snapshot:       &Snapshot{SnapshotID: "snap", Project: "project", Owner: "user", SourceSandboxID: "source", Arch: "arm64", Format: SnapshotFormatFileTreeCDC, State: SnapshotStateReady, ManifestSHA256: strings.Repeat("a", 64), WrappedDEK: "key", Signature: "signature"},
		SnapshotTicket: &SnapshotTransferTicket{SnapshotID: "snap", ExpiresAt: end, WrappedDEK: "key", ManifestSHA256: strings.Repeat("a", 64), ManifestURL: &SnapshotPresignedURL{URL: "https://example.test/manifest", Method: "GET", ExpiresAt: end}},
	}
	if err := c.ValidateSnapshotTransfer(now); err != nil {
		t.Fatal(err)
	}
	if c.ValidateSnapshotTransfer(end) == nil || c.ValidateSnapshotTransfer(now.Add(-time.Hour)) == nil {
		t.Fatal("invalid lifetime")
	}
	c.SnapshotTicket.ManifestURL.Method = "PUT"
	if c.ValidateSnapshotTransfer(now) == nil {
		t.Fatal("writable restore ticket")
	}
	c.SnapshotTicket.ManifestURL.Method = "GET"
	c.Sandbox.Project = "another"
	if c.ValidateSnapshotTransfer(now) == nil {
		t.Fatal("foreign ticket")
	}
}
