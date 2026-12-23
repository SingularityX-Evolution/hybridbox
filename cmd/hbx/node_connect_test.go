//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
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
