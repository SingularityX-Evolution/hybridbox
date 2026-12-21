//go:build linux

package guest

import (
	"os"
	"slices"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestWP1aUnitStatusDistinguishesOOMFromSIGKILL(t *testing.T) {
	raw := "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=oom-kill\nMainPID=0\nExecMainCode=2\nExecMainStatus=9\nExecMainStartTimestamp=Sat 2026-12-12 01:00:00 UTC\nExecMainExitTimestamp=Sat 2026-12-12 01:00:03 UTC\n"
	s, loaded, err := parseUnitStatus(raw)
	if err != nil || !loaded || s.State != "failed" || s.Signal != "SIGKILL" || !s.OOMKilled || s.ExitCode != nil || s.StartedAt == nil || s.FinishedAt == nil {
		t.Fatalf("bad OOM result: %+v, %v", s, err)
	}
	s, loaded, err = parseUnitStatus("LoadState=loaded\nActiveState=failed\nResult=signal\nExecMainCode=2\nExecMainStatus=9")
	if err != nil || !loaded || s.OOMKilled || s.Signal != "SIGKILL" {
		t.Fatalf("signal treated as OOM: %+v", s)
	}
	s, _, err = parseUnitStatus("LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainCode=1\nExecMainStatus=0")
	if err != nil || s.State != "exited" || s.ExitCode == nil || *s.ExitCode != 0 {
		t.Fatalf("bad exit result: %+v", s)
	}
}

func TestWP1aProcessArgvPreservesLiteralOperands(t *testing.T) {
	spec := protocol.ProcessRequest{Name: "job", Argv: []string{"/bin/echo", "${UNEXPANDED}", "x;y", ""}, Env: map[string]string{"FLAG": "literal value"}, RestartPolicy: "on-failure"}
	args := managedUnitArgs("sbx-proc-test.service", spec)
	index := slices.Index(args, "--")
	if index == -1 || !slices.Equal(args[index+1:], spec.Argv) || !slices.Contains(args, "--expand-environment=no") ||
		!slices.Contains(args, "--property=OOMPolicy=kill") || !slices.Contains(args, "--property=Restart=on-failure") || !slices.Contains(args, "--uid=1000") {
		t.Fatalf("wrong command construction: %v", args)
	}
}

func TestWP1aGuestSecretsArePrivateAndCannotFollowSymlinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("guest helper writes through its root management entry point")
	}
	dir, err := os.MkdirTemp("/dev/shm", "sbx-secrets-test-")
	if err != nil {
		t.Skipf("tmpfs unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := writeSecret(root, "exchange/key", []byte("guest-only")); err != nil {
		t.Fatal(err)
	}
	info, err := root.Stat("exchange/key")
	if err != nil || info.Mode().Perm() != 0400 {
		t.Fatalf("secret permissions: %v %v", info, err)
	}
	if err := root.Symlink("/etc", "escape"); err != nil {
		t.Fatal(err)
	}
	if err := writeSecret(root, "escape/guard", []byte("blocked")); err == nil {
		t.Fatal("secret escaped via symlink")
	}
	if err := root.Symlink("/etc/passwd", "exchange/old-link"); err != nil {
		t.Fatal(err)
	}
	if err := writeSecret(root, "exchange/old-link", []byte("safe")); err != nil {
		t.Fatal(err)
	}
	info, err = root.Lstat("exchange/old-link")
	if err != nil || !info.Mode().IsRegular() {
		t.Fatal("atomic replacement followed symlink")
	}
}
