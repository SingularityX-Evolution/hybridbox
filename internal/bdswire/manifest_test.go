package bdswire

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestManifestCompatibility(t *testing.T) {
	var v protocol.Volume
	if err := json.Unmarshal([]byte(`{"id":"vol-old","size_bytes":4096,"writer_epoch":1,"root":"","sequence":0}`), &v); err != nil {
		t.Fatal(err)
	}
	m, err := Manifest(v)
	if err != nil || m.Recovery != (bds.RecoveryHead{}) {
		t.Fatal("old record", err)
	}
	r := bds.RecoveryHead{Epoch: 1, LastSeq: 2, Count: 2, Chain: bds.Digest{1}}
	r.Segments[0], r.Segments[1] = bds.Digest{2}, bds.Digest{3}
	v.Recovery = Log(r)
	buf, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(buf, &v); err != nil {
		t.Fatal(err)
	}
	m, err = Manifest(v)
	if err != nil || m.Recovery != r || m.Recovery.Tip() != r.Segments[1] {
		t.Fatal("lost recovery metadata", err)
	}
	q := protocol.VolumeLeaseRequest{InstanceID: "n", SandboxID: "s", NodeLeaseEpoch: 1, WriterEpoch: 1, RecoveryVersion: RecoveryVersion}
	raw, err := json.Marshal(q)
	if err != nil || bytes.Contains(raw, []byte("recovery")) || bytes.Contains(raw, []byte("log")) {
		t.Fatal("legacy strict decoder would reject claim", err)
	}
	for _, invalid := range []string{"", "../" + Encode(r.Chain), strings.Repeat("a", 63), strings.Repeat("B", 64), strings.Repeat("0", 64)} {
		v.Recovery = Log(r)
		v.Recovery.Segments[0] = invalid
		if _, err := Manifest(v); err == nil {
			t.Fatal("noncanonical digest admitted", invalid)
		}
	}
	for _, change := range []func(*protocol.VolumeLog){
		func(l *protocol.VolumeLog) { l.Segments = nil },
		func(l *protocol.VolumeLog) { l.Segments = make([]string, bds.MaxRecoverySegments+1) },
		func(l *protocol.VolumeLog) { l.WriterEpoch++ },
		func(l *protocol.VolumeLog) { l.Chain = "" },
		func(l *protocol.VolumeLog) { l.LastSeq = 0 },
	} {
		v.Recovery = Log(r)
		change(v.Recovery)
		if _, err := Manifest(v); err == nil {
			t.Fatal("bad record admitted")
		}
	}
}

func TestReplicaManifestBinding(t *testing.T) {
	v := protocol.Volume{ID: "vol-test", SizeBytes: 4096, Durability: protocol.ReplicatedWAL}
	if _, err := Manifest(v); err != nil {
		t.Fatal("unclaimed volume", err)
	}
	v.WriterEpoch = 7
	for _, bad := range []string{"", strings.Repeat("a", 63), strings.Repeat("0", 64), strings.Repeat("A", 64)} {
		v.ReplicaID = bad
		if _, err := Manifest(v); err == nil {
			t.Fatal("invalid replica identity", bad)
		}
	}
	v.ReplicaID = strings.Repeat("a", 64)
	m, err := Manifest(v)
	if err != nil || m.Durability() != bds.ReplicatedWAL || Encode(m.ReplicaID) != v.ReplicaID {
		t.Fatal(m.ReplicaID, err)
	}
	for _, mode := range []protocol.DurabilityMode{"", protocol.LocalWAL, "invalid"} {
		v.Durability = mode
		if _, err := Manifest(v); err == nil {
			t.Fatal("accepted incompatible mode", mode)
		}
	}
}
