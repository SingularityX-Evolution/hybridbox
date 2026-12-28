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
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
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
	for _, pair := range [][]string{{"--role", "host_helper"}, {"--protocol-min", "2"}, {"--protocol-max", "0"}, {"--state-format", "3"}, {"--arch", "unknown"}, {"--os", "unknown"}, {"--expect-version", "v1.2.4"}, {"--revision", "bad"}} {
		if run(t.Context(), append([]string{"self-test"}, pair...), nil, io.Discard, io.Discard) == nil {
			t.Fatal("accepted", pair)
		}
	}
	out.Reset()
	err := run(t.Context(), []string{"self-test", "--role", "agent", "--protocol-min", "1", "--protocol-max", "1", "--json"}, nil, &out, io.Discard)
	if (err == nil) != supportsAgent || supportsAgent && !json.Valid(out.Bytes()) {
		t.Fatal("offline agent self-test", err)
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

func TestSupervisorGlobalFlags(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("HBX_CONFIG", "")
	for _, args := range [][]string{
		{"daemon", "--supervise", "--json", "--node", "creator"},
		{"daemon", "--node", "creator", "--supervise", "-o", "json"},
		{"daemon", "--node", "creator", "--supervise", "--output=json"},
	} {
		var diag, out bytes.Buffer
		// A missing installation must report the error in the requested format.
		if run(t.Context(), args, nil, &out, &diag) == nil || out.Len() != 0 || !json.Valid(diag.Bytes()) {
			t.Fatalf("%v: %q %q", args, out.String(), diag.String())
		}
	}
	for _, args := range [][]string{
		{"daemon", "--supervise", "--config", "custom.json", "--node", "creator"},
		{"update", "--daemon", "--config", "custom.json"},
		{"update", "--v2", "--config", "custom.json"},
	} {
		a := app{out: io.Discard, errout: io.Discard}
		err := a.dispatch(t.Context(), args)
		want, e := filepath.Abs("custom.json")
		if e != nil || err == nil || a.config != want || !a.explicitConfig || a.implicitConfig {
			t.Fatalf("%v: config not applied (%v)", args, err)
		}
	}
	for _, quiet := range []string{"--quiet", "-q"} {
		a := app{out: io.Discard, errout: io.Discard}
		if a.dispatch(t.Context(), []string{"daemon", "--node", "creator", "--supervise", quiet}) == nil || !a.quiet {
			t.Fatal("quiet flag dropped")
		}
	}
}

func TestDaemonChildOptions(t *testing.T) {
	a := app{out: io.Discard, errout: io.Discard}
	fs := a.flags("daemon")
	a.updateGlobals(fs)
	supervised := fs.Bool("supervise", false, "")
	fs.String("node", "", "")
	fs.String("name", "", "")
	if e := fs.Parse([]string{"--name", "--json", "--supervise", "--node", "creator", "-o", "json", "--config", "cfg", "-q", "--", "--supervise=false"}); e != nil {
		t.Fatal(e)
	}
	if !*supervised || !a.json || !a.quiet || strings.Join(daemonOptions(fs), " ") != "--name=--json --node=creator" {
		t.Fatal("supervisor flags leaked or daemon payload changed")
	}
}

func TestTrialDrainsBufferedBeats(t *testing.T) {
	child := daemonChild{beats: make(chan daemonBeat, 4)}
	// Simulate a ready timer just after Bind returns from a slow ledger sync.
	for i := uint64(2); i <= 5; i++ {
		child.beats <- daemonBeat{Sequence: i}
	}
	count := uint64(1)
	accept := func(b daemonBeat) error {
		count++
		if b.Sequence != count {
			t.Fatalf("out of order receipt %d", b.Sequence)
		}
		return nil
	}
	if e := child.drainBeats(accept); e != nil || count != 5 {
		t.Fatalf("check before drain: %d, %v", count, e)
	}
	if e := child.drainBeats(accept); e != nil || count != 5 {
		t.Fatal("empty queue")
	}
	close(child.beats)
	if e := child.drainBeats(accept); e != upgrader.ErrUnhealthy {
		t.Fatal("closed pipe accepted")
	}
}
