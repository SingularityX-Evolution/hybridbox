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
		{Path: "x", Type: "file", Size: 1, ChunkDigests: []string{"invalid"}},
		{Path: "x", Type: "file", Size: 1}, {Path: "x", Type: "file", ChunkDigests: []string{strings.Repeat("a", 64)}},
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
	for _, url := range []string{"http://localhost:8000/m", "http://127.0.0.2/m", "http://[::1]/m"} {
		c.SnapshotTicket.ManifestURL.URL = url
		if err := c.ValidateSnapshotTransfer(now); err != nil {
			t.Fatal(url, err)
		}
	}
	for _, url := range []string{"http://example.test/m", "http://localhost.example.test/m", "http://192.0.2.1/m", "http://[2001:db8::1]/m", "ftp://localhost/m", "https://user@example.test/m"} {
		c.SnapshotTicket.ManifestURL.URL = url
		if c.ValidateSnapshotTransfer(now) == nil {
			t.Fatal("accepted unsafe URL", url)
		}
	}
	c.SnapshotTicket.ManifestURL.URL = "https://example.test/manifest"
	reject := func(name string, mutate func(*SnapshotTransferTicket)) {
		t.Helper()
		bad := c
		ticket := *c.SnapshotTicket
		mutate(&ticket)
		bad.SnapshotTicket = &ticket
		if bad.ValidateSnapshotTransfer(now) == nil {
			t.Fatal("accepted", name)
		}
	}
	reject("missing restore manifest", func(v *SnapshotTransferTicket) { v.ManifestURL = nil })
	reject("substituted restore key", func(v *SnapshotTransferTicket) { v.WrappedDEK = "different" })
	reject("insecure chunk", func(v *SnapshotTransferTicket) {
		v.Chunks = []SnapshotPresignedURL{{ChunkKey: "chunk", URL: "http://example.test/c", Method: "GET", ExpiresAt: end}}
	})
	c.Sandbox.Project = "another"
	if c.ValidateSnapshotTransfer(now) == nil {
		t.Fatal("foreign ticket")
	}
	c.Sandbox = Sandbox{Project: "project", ID: "source"}
	c.Operation.Action = "snapshot-create"
	c.Snapshot.State = SnapshotStateCreating
	c.Snapshot.ManifestSHA256 = ""
	c.SnapshotTicket.ManifestSHA256 = ""
	c.SnapshotTicket.ManifestURL.Method = "PUT"
	if err := c.ValidateSnapshotTransfer(now); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	parent := &SnapshotPresignedURL{URL: "https://example.test/parent", Method: "GET", ExpiresAt: end}
	reject("missing export manifest", func(v *SnapshotTransferTicket) { v.ManifestURL = nil })
	reject("missing export key", func(v *SnapshotTransferTicket) { v.WrappedDEK = "" })
	reject("substituted export key", func(v *SnapshotTransferTicket) { v.WrappedDEK = "different" })
	reject("premature manifest digest", func(v *SnapshotTransferTicket) { v.ManifestSHA256 = digest })
	reject("unexpected parent digest", func(v *SnapshotTransferTicket) { v.ParentManifestSHA256 = digest })
	reject("unexpected parent manifest", func(v *SnapshotTransferTicket) { v.ParentManifestSHA256, v.ParentManifestURL = digest, parent })
	c.Snapshot.ParentSnapshotID = "base"
	c.Snapshot.WrappedDEK = ""
	c.SnapshotTicket.ParentManifestSHA256, c.SnapshotTicket.ParentManifestURL = digest, parent
	if err := c.ValidateSnapshotTransfer(now); err != nil {
		t.Fatal(err)
	}
	reject("missing new export key", func(v *SnapshotTransferTicket) { v.WrappedDEK = "" })
	parent.URL = "http://example.test/parent"
	if c.ValidateSnapshotTransfer(now) == nil {
		t.Fatal("accepted insecure parent manifest")
	}
}

func TestSnapshotExportValidation(t *testing.T) {
	digest := strings.Repeat("a", 64)
	chunk := SnapshotChunkRef{ChunkKey: strings.Repeat("z", 1024), PlainSHA256: digest, CipherSHA256: digest, SizeBytes: 1}
	r := SnapshotOperationResult{SnapshotID: "snap", ManifestSHA256: digest, PlainTreeSHA256: digest, LogicalBytes: 1, StoredBytes: 1, ChunkCount: 1, Chunks: []SnapshotChunkRef{chunk}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", "a b", "a\x00b", "a\u2003b", "a\x7fb", "a\xffb", chunk.ChunkKey + "a", strings.Repeat("é", 513)} {
		c := chunk
		c.ChunkKey = key
		if c.Validate() == nil {
			t.Fatalf("accepted key %q", key)
		}
	}
	for _, mutate := range []func(*SnapshotOperationResult){
		func(r *SnapshotOperationResult) { r.SnapshotID = "../bad" },
		func(r *SnapshotOperationResult) { r.PlainTreeSHA256 = strings.ToUpper(digest) },
		func(r *SnapshotOperationResult) { r.ManifestSHA256 = digest[1:] },
		func(r *SnapshotOperationResult) { r.LogicalBytes = -1 },
		func(r *SnapshotOperationResult) { r.StoredBytes = -1 },
		func(r *SnapshotOperationResult) { r.ChunkCount = 0 },
		func(r *SnapshotOperationResult) { r.Chunks[0].SizeBytes = 0 },
		func(r *SnapshotOperationResult) { r.Chunks[0].SizeBytes = -1 },
		func(r *SnapshotOperationResult) { r.Chunks[0].CipherSHA256 = strings.ToUpper(digest) },
		func(r *SnapshotOperationResult) { r.Chunks[0].PlainSHA256 = strings.Repeat("g", 64) },
	} {
		bad := r
		bad.Chunks = slices.Clone(r.Chunks)
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatalf("accepted invalid result %+v", bad)
		}
	}
}
