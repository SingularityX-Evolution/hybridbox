package control

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func TestSSHEventScope(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	box, owner := sharingSandbox(t, f)
	other, otherDevice := f.readyNode()
	project := addTenantProject(t, f, "other-proj", true)
	foreign, foreignDevice := f.readyNode()
	foreign.Project, foreign.OrgID = project.ID, project.OrgID
	for _, node := range []protocol.Node{other, foreign} {
		node.Address, node.PeerKey, node.LastSeen = "private-transport", key.NewNode().Public().String(), time.Now()
		if err := put(f.s.store.db, "node", node.ID, node); err != nil {
			t.Fatal(err)
		}
	}
	seq, _, _ := f.s.revocations.Snapshot()
	poll := func(device *http.Client, query string) []byte {
		t.Helper()
		status, raw := f.request(device, "", "GET", fmt.Sprintf("/v1/nodes/self/events?after=%d&timeout_ms=50%s", seq, query), "", nil)
		// Legacy readers also accept the opt-in response.
		legacy := decode[protocol.NodeEvents](t, status, raw, 200)
		if legacy.Seq != seq || legacy.StopStreams || len(legacy.RevokedGrants) != 0 {
			t.Fatalf("global broadcast: %s", raw)
		}
		return raw
	}
	sentinel := errors.New("rollback")
	if err := f.s.tx(func(tx *storeTx) error {
		f.s.markSSHChange(tx, box)
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	if err := f.s.tx(func(tx *storeTx) error {
		stopped := box
		stopped.Readiness = "notready"
		f.s.markSSHChange(tx, stopped)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := "/v1/sandboxes/" + box.ID + "/ssh/keys"
	for range 2 {
		st, raw := f.request(f.client, f.alice, "POST", path, "", protocol.SSHAdd{Keys: []string{publicSSH(t, 1)}})
		decode[protocol.SSHKeyList](t, st, raw, 202)
	}
	raw := poll(owner, "&ssh_after=0")
	fields := decode[map[string]uint64](t, 200, raw, 200)
	if len(fields) != 2 || fields["ssh_seq"] != 1 {
		t.Fatalf("expected only cursors and one commit: %s", raw)
	}
	for _, device := range []*http.Client{otherDevice, foreignDevice} {
		if raw := poll(device, "&ssh_after=0"); strings.Contains(string(raw), "ssh_seq") {
			t.Fatalf("unrelated node: %s", raw)
		}
	}
	if raw := poll(owner, ""); strings.Contains(string(raw), "ssh_seq") {
		t.Fatalf("legacy response: %s", raw)
	}
	if raw := poll(owner, "&ssh_after=1"); strings.Contains(string(raw), "ssh_seq") {
		t.Fatalf("cursor replay: %s", raw)
	}
	// Losing access changes the projected key set in the same transaction
	// as grant revocation. Both notifications must survive the same poll.
	x := issuedSSH(t)
	setShare(t, x.fixture, x.b.ID, "view")
	st, raw := x.request(x.device, "", "GET", "/v1/nodes/self/events?after=0&ssh_after=1&timeout_ms=50", "", nil)
	ev := decode[nodeEvents](t, st, raw, 200)
	if ev.SSHSeq == nil || *ev.SSHSeq != 2 || len(ev.RevokedGrants) != 1 || ev.RevokedGrants[0] != x.g.ID {
		t.Fatalf("missing wake or revocation: %s", raw)
	}
}
