//go:build !windows && !hbx_client_only

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestTenantCLI(t *testing.T) {
	for _, tc := range []struct {
		args, method, path, project, body string
	}{
		{"register", "POST", "/v1/register", "", ""},
		{"orgs", "GET", "/v1/orgs", "", ""},
		{"orgs create --slug team", "POST", "/v1/orgs", "", "team"},
		{"projects create --org team --slug data", "POST", "/v1/projects", "", "team"},
		{"projects disable --project data", "DELETE", "/v1/projects/data", "data", ""},
		{"members list --project data", "GET", "/v1/projects/data/members", "data", ""},
		{"members set --project data --member org/bob --role operator", "PUT", "/v1/projects/data/members", "data", "operator"},
		{"members revoke --project data --member org/bob", "DELETE", "/v1/projects/data/members", "data", "org/bob"},
		{"quotas set --project poc --target-project dev --member bob --max-vcpu 4", "PUT", "/v1/quotas?project_id=dev&scope_id=bob&scope_kind=user", "poc", "max_active_vcpu"},
		{"quotas get --member org/bob", "GET", "/v1/quotas?scope_id=org%2Fbob&scope_kind=user", "", ""},
		{"quotas set --scope project --max-vcpu 4", "PUT", "/v1/quotas?scope_kind=project", "", "\"max_active_vcpu\":4"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			called := false
			cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
				called = true
				if r.Method != tc.method || r.URL.RequestURI() != tc.path || r.Header.Get("X-HBX-Project") != tc.project {
					t.Errorf("unexpected request %s %s %q", r.Method, r.URL, r.Header.Get("X-HBX-Project"))
				}
				if tc.body != "" {
					var data json.RawMessage
					if err := json.NewDecoder(r.Body).Decode(&data); err != nil || !strings.Contains(string(data), tc.body) {
						t.Errorf("body %q, %v", data, err)
					}
				}
				_, _ = w.Write([]byte(`{"ok":true}`))
			})
			out, _, err := callRemoteCLI(cfg, append([]string{"--json", "tenant"}, strings.Fields(tc.args)...), "")
			if !called || err != nil || !strings.Contains(out, `"ok":true`) {
				t.Fatal(out, err)
			}
		})
	}
}

func TestTenantCLIProjectSelection(t *testing.T) {
	for _, project := range []string{"wrong", "data"} {
		cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/identity" || r.Header.Get("X-HBX-Project") != "data" {
				t.Error("missing project binding")
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"project": project, "org_id": "team", "subject": "alice", "role": "viewer"})
		})
		_, _, err := callRemoteCLI(cfg, []string{"tenant", "projects", "use", "--project", "data"}, "")
		if (err == nil) != (project == "data") {
			t.Fatal(err)
		}
		got, err := client.Load(cfg)
		if err != nil || (got.Project == "data") != (project == "data") {
			t.Fatal(err, got.Project)
		}
	}
}

func TestTenantCLIRejectsInvalidArgs(t *testing.T) {
	for _, args := range []string{"members set --member bob --role root", "quotas set --max-vcpu -1", "quotas set", "quotas set --target-project dev", "quotas get --target-project ../dev", "quotas get --scope bad", "projects use --project ../dev", "orgs disable", "register --project dev"} {
		if _, _, err := callRemoteCLI("/missing", append([]string{"tenant"}, strings.Fields(args)...), ""); err == nil || !strings.Contains(err.Error(), "hbx tenant") {
			t.Fatalf("%s: %v", args, err)
		}
	}
}

// Exercise hbx's normal init, zero-value closed configuration, TLS, OIDC
// login, project selection and membership enforcement together.
func TestTenantClosedServerCLI(t *testing.T) {
	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "hybridbox-cli")
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	s, err := control.New(control.Config{StateDir: t.TempDir(), Issuer: idp.URL, ClientID: "hybridbox-cli", Project: "poc", Members: map[string]string{"alice": "owner"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hs := httptest.NewUnstartedServer(s.Handler())
	hs.TLS, err = s.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	hs.StartTLS()
	defer hs.Close()
	_, _, ca, _ := s.TLSFiles()
	config := filepath.Join(t.TempDir(), "client.json")
	login := func(sub string) error {
		_, _, err := callRemoteCLI(config, []string{"login", "--url", hs.URL, "--ca", ca, "--issuer", idp.URL, "--dev", "--subject", sub}, "")
		return err
	}
	if err := login("alice"); err != nil {
		t.Fatal(err)
	}
	run := func(wantError bool, args ...string) string {
		t.Helper()
		out, _, err := callRemoteCLI(config, append([]string{"--json", "tenant"}, args...), "")
		if wantError != (err != nil) {
			t.Fatalf("%v error %v", args, err)
		}
		return out
	}
	run(true, "register")
	run(true, "projects", "use", "--project", "unrelated")
	out := run(false, "projects", "create", "--slug", "team")
	var team protocol.Project
	if err := json.Unmarshal([]byte(out), &team); err != nil || team.OrgID != "poc" || team.ID == "" {
		t.Fatal(out, err)
	}
	run(false, "projects", "use", "--project", team.ID)
	run(false, "members", "set", "--member", "bob", "--role", "viewer")
	run(false, "quotas", "set", "--scope", "project", "--max-vcpu", "4")
	if err := login("bob"); err != nil {
		t.Fatal(err)
	}
	cfg, err := client.Load(config)
	if err != nil || cfg.Project != team.ID {
		t.Fatal(cfg.Project, err)
	}
	run(true, "projects", "use", "--project", "poc")
	run(true, "members", "set", "--member", "bob", "--role", "owner")
	run(true, "quotas", "set", "--max-vcpu", "8")
	if out := run(false, "quotas", "get"); !strings.Contains(out, `"max_active_vcpu":4`) {
		t.Fatal(out)
	}
}
