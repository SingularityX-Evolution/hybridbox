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
		if got != (queueLimits{16, 0}) || timeout != 60000 {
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
