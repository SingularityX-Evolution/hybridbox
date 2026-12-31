package control

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"testing"
)

func TestLogicalEgressOwnerOnly(t *testing.T) {
	f, _ := newSnapshotFixture(t, "operator", 8, 1024)
	if code, _ := f.request(f.client, f.bob, "POST", "/v1/egress/profiles", "", map[string]string{"logical_id": "loc-stage"}); code != 403 {
		t.Fatal("operator admitted", code)
	}
	if code, _ := f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "", map[string]string{"logical_id": "loc-stage", "url": "file:///tmp/no"}); code != 403 {
		t.Fatal("mixed profile", code)
	}
	for _, id := range []string{"localhost", "127.0.0.1", "loc-foo:443", "loc-a/../../b", "loc-test.local", "loc-x@host", "loc-a=b", "/run/test"} {
		code, _ := f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "", map[string]string{"logical_id": id})
		if code != 403 {
			t.Fatal("bad identifier", code)
		}
	}
	for _, addr := range []string{"http://127.0.0.1:8080", "https://10.0.0.1:9000", "file:///run/foo", "https://localhost:443"} {
		code, _ := f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "", map[string]string{"url": addr})
		if code != 400 {
			t.Fatal("bad proxy", code)
		}
	}
	code, raw := f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "logical-test", map[string]string{"logical_id": "loc-stage"})
	p := decode[egress.Profile](t, code, raw, 201)
	if p.Kind != "logical" || p.ID == "" {
		t.Fatal("logical enrollment")
	}
	code, _ = f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "logical-test", map[string]string{"logical_id": "loc-other"})
	if code != 409 {
		t.Fatal("scope changed", code)
	}
}
