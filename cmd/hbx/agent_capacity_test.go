//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentCapacityFlags(t *testing.T) {
	a := &app{config: filepath.Join(t.TempDir(), "node.json")}
	if err := os.WriteFile(a.config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, args       string
		vms, disk, perVM int
		unlimited        bool
		file             string
	}{
		{"defaults", "", 0, 0, 0, false, ""},
		{"explicit", "--max-vms 6 --max-disk-gib 40 --max-disk-gib-per-vm 8", 6, 40, 8, false, ""},
		{"count", "-max-vms=3", 3, 0, 0, false, ""},
		{"disk", "--max-disk-gib=30 --max-disk-gib-per-vm 30", 0, 30, 30, false, ""},
		{"bounds", "--max-vms 1024 --max-disk-gib 1048576", 1024, 1048576, 0, false, ""},
		{"unlimited", "--unlimited-vms", 0, 0, 0, true, ""},
		{"unlimited with disk", "--max-vms 0 --unlimited-vms --max-disk-gib 40", 0, 40, 0, true, ""},
		{"managed defaults", "--limits-file limits.json --max-vms 0 --max-disk-gib 0 --max-disk-gib-per-vm 9 --unlimited-vms", 0, 0, 9, true, "limits.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := a.agentConfig(strings.Fields(tc.args))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Limits != nil || cfg.LimitsFile != tc.file || cfg.MaxVMs != tc.vms || cfg.MaxDiskGiB != tc.disk ||
				cfg.UnlimitedVMs != tc.unlimited || cfg.VMLimits.MaxDiskGiBPerVM != tc.perVM {
				t.Fatalf("got vms=%d disk=%d perVM=%d unlimited=%t file=%q limits=%v", cfg.MaxVMs, cfg.MaxDiskGiB, cfg.VMLimits.MaxDiskGiBPerVM, cfg.UnlimitedVMs, cfg.LimitsFile, cfg.Limits)
			}
		})
	}
}

func TestAgentCapacityRejectedBeforeConfigLoad(t *testing.T) {
	for _, tc := range []struct{ args, want string }{
		{"--max-vms -1", "--max-vms"},
		{"--max-disk-gib=-1", "--max-disk-gib"},
		{"--max-vms 1025", "1024"},
		{"--max-disk-gib 1048577", "1048576"},
		{"--max-vms 3 --unlimited-vms", "--unlimited-vms"},
		{"--max-vms 1 --limits-file private.json", "--limits-file"},
		{"--limits-file private.json --max-disk-gib 40", "--limits-file"},
		{"--max-disk-gib 30 --max-disk-gib-per-vm 31", "--max-disk-gib-per-vm"},
		{"--max-vms abc", "invalid value"},
		{"--max-disk-gib", "missing value"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			err := (&app{}).agent(t.Context(), strings.Fields(tc.args))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAgentCapacityHelp(t *testing.T) {
	var out bytes.Buffer
	err := (&app{out: &out}).agent(t.Context(), []string{"--help"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatal(err)
	}
	for _, text := range []string{"-max-vms int", "-max-disk-gib int", "--limits-file", "--unlimited-vms"} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("help missing %q", text)
		}
	}
}
