//go:build !windows

package runtimeutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceInitialization(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		initialize, format, fail bool
	}{
		{"empty", true, true, false},
		{"magic", true, false, false},
		{"nonzero", true, false, true},
		{"signature", true, false, true},
		{"probe-error", true, false, true},
		{"wrong-size", true, false, true},
		{"published", false, false, true},
		{"existing", false, false, false},
		{"wrong-mount", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := make([]byte, 4096)
			if tc.name == "magic" || tc.name == "existing" {
				data[1080], data[1081] = 0x53, 0xef
			}
			if tc.name == "nonzero" {
				data[4095] = 1
			}
			if err := os.WriteFile(filepath.Join(dir, "disk"), data, 0600); err != nil {
				t.Fatal(err)
			}
			// Run the actual shell logic against a regular file. No privilege,
			// real device, or mount syscall is needed.
			command := WorkspaceCommand(4096, tc.initialize)
			if !tc.initialize && strings.Contains(command, "mkfs") {
				t.Fatal("format command embedded on resume")
			}
			script := strings.TrimSuffix(strings.TrimPrefix(command, "sudo -n sh -c '"), "'")
			script = strings.NewReplacer("test -b ", "test -f ", "/dev/vdb", "disk", "/workspace", "workspace").Replace(script)
			for name, body := range map[string]string{
				"blockdev":   "if [ \"$CASE\" = wrong-size ]; then echo 2048; else echo 4096; fi",
				"mountpoint": "[ \"$CASE\" = wrong-mount ]",
				"wipefs":     "case $CASE in signature) echo xfs;; probe-error) exit 1;; esac",
				"mkfs.ext4":  "echo \"$*\" >> formatted",
				"mount":      "case $CASE in existing|magic) exit 0;; *) test -f formatted;; esac",
				"findmnt":    "if [ \"$CASE\" = wrong-mount ]; then echo 'other ext4'; else echo 'disk ext4'; fi",
				"chown":      "test \"$*\" = 'sbx:sbx workspace'",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "CASE=" + tc.name}
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail {
				t.Fatalf("mount: %v %s", err, out)
			}
			formatted, err := os.ReadFile(filepath.Join(dir, "formatted"))
			if tc.format {
				if string(formatted) != "-F -b 4096 -L workspace -E nodiscard disk\n" {
					t.Fatal("format", err, string(formatted))
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("unexpected format")
			}
		})
	}
}
