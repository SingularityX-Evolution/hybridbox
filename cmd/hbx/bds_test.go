//go:build !windows && !hbx_client_only

package main

import (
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
