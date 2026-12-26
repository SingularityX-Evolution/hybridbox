package main

import (
	"os"
	"path/filepath"
	"testing"
)

// os.Open denies delete sharing on Windows, like a backup still held
// by another process. Use the actual Windows cleanup implementation.
func TestWindowsRetryBackupAfterClose(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "hbx.exe")
	old, staged := dest+".old", dest+".new"
	for path, contents := range map[string]string{old: "previous", dest: "current", staged: "next"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	held, err := os.Open(old)
	if err != nil {
		t.Fatal(err)
	}
	err = replaceExecutable(dest, staged)
	if e := held.Close(); e != nil {
		t.Fatal(e)
	}
	if err == nil {
		t.Fatal("replaced in spite of a locked backup")
	}
	if err = replaceExecutable(dest, staged); err != nil {
		t.Fatal(err)
	}
	if b, e := os.ReadFile(dest); e != nil || string(b) != "next" {
		t.Fatal("installation failed", e)
	}
	if _, err = os.Lstat(old); !os.IsNotExist(err) {
		t.Fatal("stale backup", err)
	}
}
