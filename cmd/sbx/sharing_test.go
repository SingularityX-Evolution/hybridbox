package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSharingCLIAuthenticatedRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		args               []string
		body               map[string]string
	}{
		{"members", "GET", "/v1/members", []string{"members"}, nil},
		{"list", "GET", "/v1/sandboxes/sbx-one/shares", []string{"share", "list", "research"}, nil},
		{"set", "POST", "/v1/sandboxes/sbx-one/shares", []string{"share", "set", "research", "--member", "org/alice", "--permission", "use"}, map[string]string{"subject": "org/alice", "permission": "use"}},
		{"revoke", "POST", "/v1/sandboxes/sbx-one/shares/revoke", []string{"share", "revoke", "sbx-one", "--member", "org/alice"}, map[string]string{"subject": "org/alice"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" && r.URL.Path == "/v1/sandboxes" {
					_, _ = w.Write([]byte(`[{"id":"sbx-one","name":"research"}]`))
					return
				}
				calls++
				if r.Method != tc.method || r.URL.Path != tc.path {
					t.Errorf("request = %s %s; want %s %s", r.Method, r.URL.Path, tc.method, tc.path)
				}
				if tc.body != nil {
					var got map[string]string
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Fatal(err)
					}
					if len(got) != len(tc.body) {
						t.Fatalf("body = %#v", got)
					}
					for key, value := range tc.body {
						if got[key] != value {
							t.Errorf("body %s = %q; want %q", key, got[key], value)
						}
					}
				}
				if tc.name == "members" {
					_, _ = w.Write([]byte(`[{"subject":"org/alice","role":"operator"}]`))
				} else {
					_, _ = w.Write([]byte(`{"shares":[{"subject":"org/alice","permission":"use"}]}`))
				}
			})
			out, _, err := callRemoteCLI(config, append([]string{"--json"}, tc.args...), "")
			if err != nil || calls != 1 || !strings.Contains(out, `"subject":"org/alice"`) {
				t.Fatalf("calls=%d out=%q err=%v", calls, out, err)
			}
		})
	}
}

func TestSharingCLIRejectsInvalidArgumentsBeforeOpeningConfig(t *testing.T) {
	for _, args := range [][]string{
		{"members", "unexpected"}, {"share"}, {"share", "unknown", "vm"},
		{"share", "set", "vm", "--permission", "use"},
		{"share", "set", "vm", "--member", "bob"},
		{"share", "set", "vm", "--member", "bob", "--permission", "owner"},
		{"share", "list", "vm", "--member", "bob"},
		{"share", "revoke", "vm"},
		{"share", "revoke", "vm", "--member", "bob", "--permission", "use"},
	} {
		var out bytes.Buffer
		err := run(context.Background(), append([]string{"--config", "/missing/sharing-config"}, args...), strings.NewReader(""), &out, &out)
		if err == nil || strings.Contains(err.Error(), "no such file") {
			t.Errorf("%v: expected argument error before configuration access, got %v", args, err)
		}
	}
}

func TestSharingCLIDoesNotHideDeniedMutation(t *testing.T) {
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sandboxes" {
			_, _ = w.Write([]byte(`[{"id":"sbx-one","name":"research"}]`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"forbidden","message":"sandbox sharing permission required"}`))
	})
	out, _, err := callRemoteCLI(config, []string{"share", "set", "research", "--member", "bob", "--permission", "manage"}, "")
	if err == nil || !strings.Contains(err.Error(), "forbidden") || out != "" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}
