//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestNodeConnectRejectsUnknownAndInvalidLocalLimits(t *testing.T) {
	for _, args := range [][]string{
		{"node", "connect", "--unknown"},
		{"node", "connect", "--max-vcpu", "0"},
		{"node", "connect", "--approval-timeout", "0s"},
		{"node", "connect", "unexpected-positional"},
		{"node", "status", "unexpected-positional"},
		{"node", "doctor", "--unexpected"},
		{"node", "service"},
		{"node", "service", "remove-everything"},
	} {
		t.Run(strings.Join(args, "-"), func(t *testing.T) {
			var out bytes.Buffer
			if e := run(context.Background(), args, strings.NewReader(""), &out, &out); e == nil {
				t.Fatal("invalid node command accepted")
			}
		})
	}
}
func TestNodeStatusReportsIncompleteInstallWithoutInventingOnlineState(t *testing.T) {
	var out, errout bytes.Buffer
	path := filepath.Join(t.TempDir(), "uninstalled")
	if e := run(context.Background(), []string{"--json", "node", "status", "--state", path}, strings.NewReader(""), &out, &errout); e != nil {
		t.Fatal(e)
	}
	var status struct {
		Installed     bool   `json:"installed"`
		NodeID        string `json:"node_id"`
		ServiceLoaded bool   `json:"service_loaded"`
		Checks        []struct {
			OK bool `json:"ok"`
		} `json:"checks"`
	}
	if e := json.Unmarshal(out.Bytes(), &status); e != nil {
		t.Fatal(e)
	}
	if status.Installed || status.ServiceLoaded || status.NodeID != "" || len(status.Checks) != 1 || status.Checks[0].OK {
		t.Fatal("invented a connected node")
	}
}

func installedNodeFixture(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	state := filepath.Join(home, ".hbx-node")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	id := protocol.NewID("node")
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/self" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(protocol.Node{ID: id, Status: &protocol.NodeStatus{Phase: "ready"}})
	})
	config := filepath.Join(state, "node.json")
	if err := os.Rename(cfg, config); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(state, "releases", "test-v1")
	label := "sh.hybridbox." + id
	service := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
	if runtime.GOOS == "linux" {
		service = filepath.Join(home, ".config", "systemd", "user", label+".service")
	}
	program := filepath.Join(dir, "hbx")
	inst := onboarding.Installation{Version: "test-v1", NodeID: id, Program: program, ReleaseDir: dir, ServiceLabel: label, ServicePath: service, Arguments: []string{program, "agent", "--config", config}}
	data, err := json.Marshal(inst)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "installation.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return id, config
}

func TestNodeStatusWithoutStoragePlugin(t *testing.T) {
	id, _ := installedNodeFixture(t)
	var out, errout bytes.Buffer
	if err := run(t.Context(), []string{"--json", "node", "status"}, strings.NewReader(""), &out, &errout); err != nil {
		t.Fatal(err)
	}
	var status onboarding.Status
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || !status.Installed || status.NodeID != id || status.Node == nil || status.Node.Status == nil || status.Node.Status.Phase != "ready" {
		t.Fatalf("unexpected status: %v, %v", status, err)
	}
}

func TestNodeDoctorRejectsPublicConfig(t *testing.T) {
	_, config := installedNodeFixture(t)
	if err := os.Chmod(config, 0644); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := callRemoteCLI("", []string{"--json", "node", "doctor"}, "")
	checkDoctorExit(t, err, false)
	var r doctorReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Ready || stderr != "" || strings.Contains(out, config) {
		t.Fatalf("unexpected output: %s %s", out, stderr)
	}
	for _, c := range r.Checks {
		if c.Name == "config" && c.Status == "fail" && strings.Contains(c.Hint, "0600") {
			return
		}
	}
	t.Fatal(out)
}
