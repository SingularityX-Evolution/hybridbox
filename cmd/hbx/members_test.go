//go:build !windows && !hbx_client_only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestControlMembersFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "members.json")
	if err := os.WriteFile(p, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	roles, err := controlMembers("", p)
	if err != nil || len(roles) != 0 {
		t.Fatal("explicit deny-all config rejected", err)
	}
	if _, err = controlMembers("alice=owner", p); err == nil {
		t.Fatal("ambiguous membership accepted")
	}
	for _, raw := range []string{`null`, `[]`, `{"a":"admin"}`, `{"":"owner"}`} {
		os.WriteFile(p, []byte(raw), 0600)
		if _, err = controlMembers("", p); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	os.WriteFile(p, []byte(`{"stable-sub":"owner"}`), 0600)
	roles, err = controlMembers("", p)
	if err != nil || roles["stable-sub"] != "owner" {
		t.Fatal(err)
	}
	os.Chmod(p, 0644)
	if _, err = controlMembers("", p); err == nil {
		t.Fatal("public policy file accepted")
	}
}
