//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
)

func TestDoctorChecklist(t *testing.T) {
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/healthz" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		io.WriteString(w, "{}")
	})
	for _, ready := range []bool{true, false} {
		for _, asJSON := range []bool{false, true} {
			t.Run(fmt.Sprintf("ready=%t/json=%t", ready, asJSON), func(t *testing.T) {
				var out bytes.Buffer
				a := app{config: cfg, out: &out, errout: io.Discard}
				var args []string
				if asJSON {
					args = []string{"--json"}
				}
				err := a.doctor(t.Context(), args, func(context.Context) []onboarding.Check {
					return []onboarding.Check{
						{Name: "disk", OK: ready, Detail: "disk reserve"},
						{Name: "jailer", Detail: "default path"},
					}
				})
				checkDoctorExit(t, err, ready)
				status := "pass"
				if !ready {
					status = "fail"
				}
				if !asJSON {
					for _, want := range []string{"[" + status + "] disk: disk reserve", "[warn] jailer", "Verify the Jailer path", "[pass] control", fmt.Sprintf("Ready: %t", ready)} {
						if !strings.Contains(out.String(), want) {
							t.Fatalf("missing %q in %s", want, out.String())
						}
					}
					return
				}
				var report struct {
					Platform string              `json:"platform"`
					ReadOnly bool                `json:"read_only"`
					Tested   *bool               `json:"vm_runtime_tested"`
					Ready    *bool               `json:"ready"`
					Checks   []map[string]string `json:"checks"`
				}
				if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Platform != runtime.GOOS+"/"+runtime.GOARCH || !report.ReadOnly || report.Tested == nil || *report.Tested || report.Ready == nil || *report.Ready != ready || len(report.Checks) != 3 {
					t.Fatalf("unexpected report: %s (%v)", out.String(), err)
				}
				for i, want := range []string{status, "warn", "pass"} {
					c := report.Checks[i]
					hint, present := c["hint"]
					if c["name"] == "" || c["status"] != want || c["detail"] == "" || !present || (hint == "") != (want == "pass") {
						t.Fatalf("invalid check %v", c)
					}
				}
			})
		}
	}
}

func checkDoctorExit(t *testing.T, err error, ready bool) {
	t.Helper()
	ex, ok := err.(*exitError)
	if ready && err != nil || !ready && (!ok || ex.code != 1 || ex.message != "") {
		t.Fatalf("ready=%t, unexpected error %#v", ready, err)
	}
}

func TestNodeDoctorMissingInstallation(t *testing.T) {
	state := filepath.Join(t.TempDir(), "uninstalled")
	for _, args := range [][]string{{"node", "doctor"}, {"--json", "node", "doctor"}, {"node", "doctor", "--json"}} {
		out, stderr, err := callRemoteCLI("", append(args, "--state", state), "")
		checkDoctorExit(t, err, false)
		if stderr != "" || strings.Contains(out, state) || !strings.Contains(out, "node connect") {
			t.Fatalf("unexpected diagnostics: %s %s", out, stderr)
		}
		if len(args) == 2 {
			if !strings.Contains(out, "[fail] installation") {
				t.Fatal(out)
			}
			continue
		}
		var r doctorReport
		if err := json.Unmarshal([]byte(out), &r); err != nil || r.Ready || len(r.Checks) == 0 || r.Checks[0].Name != "installation" || r.Checks[0].Status != "fail" {
			t.Fatal(out)
		}
	}
}

func TestNodeDoctorForeground(t *testing.T) {
	status := onboarding.Status{Installed: true, Checks: []onboarding.Check{
		{Name: "service", Detail: "background service"},
		{Name: "config", OK: true, Detail: "private node configuration"},
		{Name: "mac_vz", OK: true, Detail: "fixture"},
		{Name: "control", OK: true, Detail: "fixture"},
	}}
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		a := app{json: asJSON, out: &out}
		checkDoctorExit(t, a.nodeDoctor(status, nil), true)
		if asJSON {
			var r doctorReport
			if err := json.Unmarshal(out.Bytes(), &r); err != nil || !r.Ready || len(r.Checks) != 4 || r.Checks[0].Status != "warn" {
				t.Fatal(out.String())
			}
		} else if !strings.Contains(out.String(), "[warn] service") || !strings.Contains(out.String(), "Ready: true") {
			t.Fatal(out.String())
		}
	}
}
