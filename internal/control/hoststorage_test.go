package control

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"testing"
)

func TestOpaqueHostReadOnlyStorageProfileAPI(t *testing.T) {
	f := newFixture(t, "operator")
	p := protocol.StorageProfile{ID: "clean", Name: "clean", MetaURL: "host-readonly://clean", ReadOnly: true}
	status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
	got := decode[protocol.StorageProfile](t, status, body, 201)
	if got.Project != "poc" || !got.ReadOnly || got.SecretRef != "" {
		t.Fatalf("wrong host profile: %+v", got)
	}
	for _, uri := range []string{"host-readonly://other", "host-readonly://clean/secret", "host-readonly://clean?path=/private", "host-readonly://user@clean"} {
		p.MetaURL = uri
		status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
		if status != 400 {
			t.Fatalf("unsafe URI %q accepted: %d", uri, status)
		}
	}
	p.MetaURL = "host-readonly://clean"
	p.ReadOnly = false
	status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
	if status != 400 {
		t.Fatalf("writable host profile accepted: %d", status)
	}
	p.ReadOnly = true
	p.SecretRef = "secret"
	status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
	if status != 400 {
		t.Fatalf("host credential accepted: %d", status)
	}
}
