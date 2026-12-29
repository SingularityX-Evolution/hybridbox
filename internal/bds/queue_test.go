package bds

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoteQueue(t *testing.T) {
	dir := t.TempDir()
	write := func(key, value string) {
		t.Helper()
		must(t, os.WriteFile(filepath.Join(dir, key), []byte(value), 0600))
	}
	write("max_sectors_kb", "1024\n")
	write("read_ahead_kb", "256\n")
	write("io_timeout", "10000\n")
	prev, err := readQueueLimits(dir)
	must(t, err)
	if prev != (queueLimits{1024, 256}) {
		t.Fatal(prev)
	}
	for i := 0; i < 2; i++ {
		write("read_ahead_kb", "128")
		must(t, tuneRemoteQueue(dir, 60))
		got, err := readQueueLimits(dir)
		must(t, err)
		timeout, err := queueValue(filepath.Join(dir, "io_timeout"))
		must(t, err)
		if got != (queueLimits{max(16, uint64(os.Getpagesize()/1024)), 0}) || timeout != 60000 {
			t.Fatal(got, timeout)
		}
	}
	must(t, prev.apply(dir))
	got, err := readQueueLimits(dir)
	must(t, err)
	if got != prev {
		t.Fatal(got)
	}
	must(t, os.Remove(filepath.Join(dir, "io_timeout")))
	write("max_sectors_kb", "8")
	must(t, tuneRemoteQueue(dir, 60))
	got, err = readQueueLimits(dir)
	must(t, err)
	if got != (queueLimits{8, 0}) {
		t.Fatal(got)
	}
	write("read_ahead_kb", "unknown")
	if tuneRemoteQueue(dir, 60) == nil {
		t.Fatal("accepted unverifiable queue")
	}
}

func TestQueueRecoveryOnSlotReuse(t *testing.T) {
	if remoteLimit(1280, 64) != 64 || remoteLimit(1280, 4) != 16 || remoteLimit(8, 4) != 8 {
		t.Fatal("incorrect native page floor or request cap")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "slot.queue")
	baseline := queueLimits{512, 128}
	must(t, os.WriteFile(filepath.Join(dir, "max_sectors_kb"), []byte("512"), 0600))
	must(t, os.WriteFile(filepath.Join(dir, "read_ahead_kb"), []byte("128"), 0600))
	for _, remote := range []bool{false, true} {
		must(t, prepareQueue(dir, file, 42, true))
		must(t, tuneRemoteQueue(dir, 60))
		// Lose the worker before close, then bind the same slot again.
		if err := prepareQueue(dir, file, 43, remote); err == nil {
			t.Fatal("restored another device")
		}
		must(t, prepareQueue(dir, file, 42, remote))
		got, err := readQueueLimits(dir)
		must(t, err)
		if got != baseline {
			t.Fatal(got)
		}
		if remote {
			must(t, restoreQueue(dir, file, 42))
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("stale receipt")
		}
	}
}
