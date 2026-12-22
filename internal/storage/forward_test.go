package storage

import (
	"context"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestApprovedEndpointValidation(t *testing.T) {
	for _, raw := range []string{"https://a.example:443/bucket", "rediss://data.example:6379", "postgres://db.example"} {
		if _, err := parseEndpoint(raw); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	if ep, err := parseEndpoint("postgresql://db.example"); err != nil || ep.host != "db.example" || ep.port != 5432 {
		t.Fatalf("unexpected PostgreSQL endpoint: %v %v", ep, err)
	}
	for _, raw := range []string{"https://user:secret@a.example", "https://a.example?token=secret", "https://127.0.0.1", "file:///a", "https://a.example:0", "https://a.example:65536", "https://a.example/#fragment", "mysql://db.example"} {
		if _, err := parseEndpoint(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestStrictMetadataRequiresExactApprovedHostAndPort(t *testing.T) {
	mappings := []guest.EndpointMapping{{Hostname: "redis.example", Port: 6379}}
	for _, raw := range []string{"rediss://redis.example/0", "redis://user@redis.example:6379/0", "sqlite3:///workspace/test.db"} {
		if err := RequireMetadataEndpoint(raw, mappings); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"rediss://wrong.example/0", "rediss://redis.example:6380/0"} {
		if RequireMetadataEndpoint(raw, mappings) == nil {
			t.Fatal("unapproved metadata accepted")
		}
	}
}

func TestStrictMountCannotSilentlyUseUnapprovedNetwork(t *testing.T) {
	sb := protocol.Sandbox{Project: "research", Mounts: []protocol.Mount{{Dataset: "data-a", Target: "/data/a", Required: true}}}
	p := protocol.StorageProfile{ID: "data-a", Project: "research", Name: "market", MetaURL: "rediss://redis.example/0"}
	called := false
	_, err := (Manager{}).MountAll(context.Background(), callerFunc(func(context.Context, guest.Request) (guest.Reply, error) {
		called = true
		return guest.Reply{Mounted: true}, nil
	}), sb, []protocol.StorageProfile{p})
	if err == nil || called {
		t.Fatal("strict mount bypassed explicit endpoint setup")
	}
}
