package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestForceSignalRefusesUnrelatedProcessFromStalePidFile(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	h := Helper{Config: HostConfig{StateDir: t.TempDir(), Firecracker: "/usr/local/libexec/firecracker"}}
	rec := fcRecord{Name: "s-test"}
	if err := os.MkdirAll(h.root(rec), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.root(rec), "firecracker.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	if state, err := h.stop(context.Background(), rec, true); err != nil || state.State != "stopped" {
		t.Fatal("stale PID blocked force-stop", state, err)
	}
	if _, err := os.Lstat(h.pidPath(rec)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale PID file not retired", err)
	}
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("unrelated process was disturbed: %v", err)
	}
}

func TestProcessDescriptorCannotSignalAfterProcessExits(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc, err := os.Open(fmt.Sprintf("/proc/%d", cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	defer proc.Close()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if err := signalJailProcess(proc); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("open process descriptor did not reject the exited target: %v", err)
	}
}
