package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
)

func TestOfflineSelfTestAndNoUpdateNotice(t *testing.T) {
	old, notices := version, enableNotices
	version, enableNotices = "v1.2.3", true
	defer func() { version, enableNotices = old, notices }()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("HBX_CONFIG", filepath.Join(dir, "absent"))
	t.Setenv("HBX_UPDATE_API_URL", "invalid")
	var out, errout bytes.Buffer
	if err := run(t.Context(), []string{"self-test", "--role", "daemon", "--json"}, nil, &out, &errout); err != nil || !json.Valid(out.Bytes()) || errout.Len() != 0 {
		t.Fatal(err, out.String(), errout.String())
	}
	out.Reset()
	if err := run(t.Context(), []string{"self-test", "--quiet"}, nil, &out, &errout); err != nil || out.Len() != 0 {
		t.Fatal("quiet output")
	}
	for _, pair := range [][]string{{"--role", "agent"}, {"--state-format", "3"}, {"--arch", "unknown"}, {"--os", "unknown"}, {"--expect-version", "v1.2.4"}, {"--revision", "bad"}} {
		if run(t.Context(), append([]string{"self-test"}, pair...), nil, io.Discard, io.Discard) == nil {
			t.Fatal("accepted", pair)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatal("self-test touched real state")
	}
}
func TestForceIsExplicitAndWarns(t *testing.T) {
	for _, args := range [][]string{{"--force-active"}, {"--daemon", "--force"}, {"--daemon", "--watchdog", "--force-active"}, {"--daemon", "--rollback", "--force-active"}, {"--v2", "--version", "v1.2.3"}} {
		if run(t.Context(), append([]string{"update"}, args...), nil, io.Discard, io.Discard) == nil {
			t.Fatal("accepted incompatible update flags")
		}
	}
	for _, jsonMode := range []bool{true, false} {
		var diag, out bytes.Buffer
		a := app{json: jsonMode, quiet: true, errout: &diag, out: &out}
		a.warnDisconnect()
		if out.Len() != 0 || !strings.Contains(diag.String(), "disconnect") || !strings.Contains(diag.String(), "never fall back") || jsonMode && !json.Valid(diag.Bytes()) {
			t.Fatal("missing warning")
		}
	}
}

func TestPrivateHeartbeatPipe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	commands, send := io.Pipe()
	receipts, write := io.Pipe()
	defer send.Close()
	defer write.Close()
	defer receipts.Close()
	d := &egress.Daemon{}
	if e := connectSupervisor(ctx, cancel, d, "one-shot", commands, write); e != nil {
		t.Fatal(e)
	}
	if !d.DrainStats().Draining {
		t.Fatal("new generation opened before health commit")
	}
	dec := json.NewDecoder(receipts)
	for i := 1; i <= 5; i++ {
		d.Accepted("new")
		var beat daemonBeat
		if e := dec.Decode(&beat); e != nil || beat.Sequence != uint64(i) || beat.Identity.Start != "one-shot" || beat.Identity.PID != os.Getpid() || beat.Identity.Instance != "new" || len(beat.Identity.Digest) != 64 {
			t.Fatal("receipt mismatch", e)
		}
	}
	send.Close()
	<-ctx.Done()
}
