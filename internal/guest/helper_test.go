package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"strings"
	"testing"
	"time"
)

func TestExactArgvDoesNotInterpretShell(t *testing.T) {
	r := RunLocal(context.Background(), protocol.ExecRequest{Argv: []string{"/usr/bin/printf", "%s", "$(touch /tmp/sbx-should-never-exist); hello"}})
	if r.State != "completed" || r.ExitCode != 0 || string(r.Stdout) != "$(touch /tmp/sbx-should-never-exist); hello" {
		t.Fatalf("%+v", r)
	}
}
func TestStdinAndExit(t *testing.T) {
	r := RunLocal(context.Background(), protocol.ExecRequest{Argv: []string{"/bin/cat"}, Stdin: []byte("input\n")})
	if string(r.Stdout) != "input\n" || r.ExitCode != 0 {
		t.Fatalf("%+v", r)
	}
	r = RunLocal(context.Background(), protocol.ExecRequest{Argv: []string{"/bin/sh", "-c", "exit 7"}})
	if r.State != "completed" || r.ExitCode != 7 {
		t.Fatalf("%+v", r)
	}
}
func TestPTYIsRealAndCollectsMergedOutput(t *testing.T) {
	r := RunLocal(context.Background(), protocol.ExecRequest{
		Argv: []string{"/bin/sh", "-c", "test -t 0 && test -t 1 && test -t 2 && printf 'terminal\\n' && printf 'error\\n' >&2"},
		PTY:  true, TimeoutSeconds: 3,
	})
	if r.State != "completed" || r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "terminal\r\n") || !strings.Contains(string(r.Stdout), "error\r\n") || len(r.Stderr) != 0 {
		t.Fatalf("%+v", r)
	}
}
func TestPTYCanonicalInputAndTimeout(t *testing.T) {
	r := RunLocal(context.Background(), protocol.ExecRequest{Argv: []string{"/bin/cat"}, Stdin: []byte("input\n"), PTY: true, TimeoutSeconds: 3})
	if r.State != "completed" || r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "input\r\n") {
		t.Fatalf("%+v", r)
	}
	r = RunLocal(context.Background(), protocol.ExecRequest{Argv: []string{"/bin/sh", "-c", "sleep 30 & wait"}, PTY: true, TimeoutSeconds: 1})
	if r.State != "timed_out" {
		t.Fatalf("%+v", r)
	}
}
func TestTimeoutKillsProcessGroup(t *testing.T) {
	start := time.Now()
	r := RunLocal(context.Background(), protocol.ExecRequest{Argv: []string{"/bin/sh", "-c", "sleep 30 & wait"}, TimeoutSeconds: 1})
	if r.State != "timed_out" || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v elapsed=%v", r, time.Since(start))
	}
}
func TestHelperRejectsTrailingRequest(t *testing.T) {
	var out bytes.Buffer
	err := ServeHelper(context.Background(), strings.NewReader(`{"action":"ready"} {"action":"exec"}`), &out)
	if err == nil {
		t.Fatal("trailing request accepted")
	}
	if out.Len() != 0 {
		t.Fatal("executed invalid request")
	}
}
func TestHelperRejectsUnknownFieldsAndOversizedInput(t *testing.T) {
	for _, input := range []string{
		`{"action":"exec","exec":{"argv":["true"]},"command":"untrusted"}`,
		`{"action":"ready"}` + strings.Repeat(" ", 8<<20),
	} {
		var out bytes.Buffer
		if err := ServeHelper(context.Background(), strings.NewReader(input), &out); err == nil || out.Len() != 0 {
			t.Fatal("malformed or oversized request executed")
		}
	}
}
func TestHelperRoundTrip(t *testing.T) {
	req := Request{Action: "exec", Exec: &protocol.ExecRequest{Argv: []string{"/bin/echo", "hello"}}}
	b, _ := json.Marshal(req)
	var out bytes.Buffer
	if err := ServeHelper(context.Background(), bytes.NewReader(b), &out); err != nil {
		t.Fatal(err)
	}
	var reply Reply
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil || reply.Result.ExitCode != 0 || string(reply.Result.Stdout) != "hello\n" {
		t.Fatalf("%s %v", out.String(), err)
	}
}
func TestMountTableRequiresRealJuiceFS(t *testing.T) {
	for _, tc := range []struct {
		line                 string
		mounted, ro, wantErr bool
	}{
		{"31 20 0:42 / /data/market rw,relatime - fuse.juicefs volume rw\n", true, false, false},
		{"31 20 0:42 / /data/market ro,relatime - fuse.juicefs volume ro\n", true, true, false},
		{"31 20 0:42 / /data/market rw,relatime - ext4 /dev/vdb rw\n", false, false, true},
		{"31 20 0:42 / /other rw,relatime - fuse.juicefs volume rw\n", false, false, false},
	} {
		mounted, ro, err := parseMountInfo(strings.NewReader(tc.line), "/data/market")
		if mounted != tc.mounted || ro != tc.ro || (err != nil) != tc.wantErr {
			t.Fatalf("got %v %v %v", mounted, ro, err)
		}
	}
}
func TestMountValidationExcludesSecretsAndUnsafePaths(t *testing.T) {
	for _, target := range []string{"/", "/workspace", "/data/../etc", "/data", "/data/a\n"} {
		if err := ValidateMount(MountRequest{ID: "data-a", Target: target}); err == nil {
			t.Errorf("accepted %q", target)
		}
	}
	for _, url := range []string{"redis://user:secret@host/0", "redis://host/0?password=secret", "file:///tmp/a", "mysql://db.example/data"} {
		if ValidateMetaURL(url) == nil {
			t.Errorf("accepted %s", url)
		}
	}
	for _, raw := range []string{"sqlite3:///var/lib/sbx/data.db", "postgresql://db.example/data"} {
		if err := ValidateMetaURL(raw); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
}
