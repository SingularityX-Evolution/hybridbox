//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBDSAgentFlags(t *testing.T) {
	a := &app{config: filepath.Join(t.TempDir(), "node.json")}
	if err := os.WriteFile(a.config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := a.agentConfig(nil)
	if err != nil || cfg.Volumes.UploadInterval == nil || *cfg.Volumes.UploadInterval != 1500*time.Millisecond ||
		cfg.Volumes.SegmentBytes != 2<<20 || cfg.Volumes.SegmentLimit != 64 || cfg.Volumes.Cache.MaxBytes != 0 || cfg.Volumes.ClassicRoots {
		t.Fatal("wrong defaults", err)
	}
	cfg, err = a.agentConfig(strings.Fields("--bds-wal-upload-interval 0 --bds-wal-segment-bytes 1048576 --bds-wal-segment-limit 3 --bds-cache-dir cache --bds-cache-bytes 9876543 --bds-cache-object-bytes 2048000 --bds-classic-roots"))
	if err != nil || *cfg.Volumes.UploadInterval != 0 || cfg.Volumes.SegmentBytes != 1<<20 || cfg.Volumes.SegmentLimit != 3 || cfg.Volumes.Cache.Directory != "cache" ||
		cfg.Volumes.Cache.MaxBytes != 9876543 || cfg.Volumes.Cache.MaxObjectBytes != 2048000 || !cfg.Volumes.ClassicRoots {
		t.Fatal("settings lost", err)
	}
	for _, arg := range []string{"--bds-wal-upload-interval=-1s", "--bds-wal-segment-bytes=0", "--bds-wal-segment-bytes=4194305", "--bds-wal-segment-limit=-1", "--bds-wal-segment-limit=65"} {
		if _, err := a.agentConfig([]string{arg}); err == nil {
			t.Fatal("accepted", arg)
		}
	}
}

func TestBDSReplicaFlags(t *testing.T) {
	dir := t.TempDir()
	a := &app{config: filepath.Join(dir, "node.json"), out: io.Discard}
	if err := os.WriteFile(a.config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("private-test-wal-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	set := []string{"--bds-replica-url", "https://receiver.example.invalid:8741", "--bds-replica-token-file", token, "--bds-replica-max-rtt", "3ms"}
	cfg, err := a.agentConfig(set)
	if err != nil || cfg.Volumes.Replica == nil {
		t.Fatal("missing configured receiver", err)
	}
	defer cfg.Volumes.Replica.CloseIdleConnections()
	for _, bad := range [][]string{set[:2], set[2:], append(set, "--bds-replica-max-rtt=0"), append(set, "--bds-replica-url=http://host.invalid"), append(set, "--bds-replica-ca="+token)} {
		if _, err = a.agentConfig(bad); err == nil {
			t.Fatal("invalid WAL settings accepted")
		}
	}
	if err = os.Chmod(token, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = a.agentConfig(set); err == nil {
		t.Fatal("public token accepted")
	}
	if err = os.Chmod(token, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	base := []string{"replica", "--dir", filepath.Join(dir, "store"), "--token-file", token}
	for _, arg := range []string{"--listen=0.0.0.0:0", "--listen=localhost:0", "--tls-key=missing", "--max-bytes=0"} {
		if err = a.bds(ctx, append(base, arg)); err == nil {
			t.Fatal("unsafe receiver", arg)
		}
	}
	if err = a.hostCommand(ctx, "bds", append(base, "--listen=127.0.0.1:0")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "store", "identity")); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("missing durable receiver identity", err)
	}
}
