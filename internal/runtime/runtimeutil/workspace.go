package runtimeutil

import "fmt"

// Both VMMs attach the entire managed volume immediately after the boot
// drive. Require an exact mount, including during later health checks.
const WorkspaceMounted = `test "$(findmnt -rn -M /workspace -o SOURCE,FSTYPE)" = "/dev/vdb ext4"`

// WorkspaceCommand is sent only over the pinned management channel. Never
// store a one-time permission to initialize in the guest or its boot image.
func WorkspaceCommand(size uint64, initialize bool) string {
	script := fmt.Sprintf(`set -eu
test -b /dev/vdb
test "$(blockdev --getsize64 /dev/vdb)" = "%d"
mkdir -p /workspace
if ! mountpoint -q /workspace; then
`, size)
	if initialize {
		// Avoid discarding the entire virtual address space into the bounded WAL.
		script += `  magic=$(od -An -tx1 -j1080 -N2 /dev/vdb)
  signatures=$(wipefs --noheadings --output TYPE /dev/vdb)
  if [ "$(echo "$magic" | tr -d " ")" != 53ef ] && [ -z "$signatures" ] && cmp -s -n 4096 /dev/vdb /dev/zero; then
    mkfs.ext4 -F -b 4096 -L workspace -E nodiscard /dev/vdb
  fi
`
	}
	return "sudo -n sh -c '" + script + `  mount -t ext4 -o nodev,nosuid /dev/vdb /workspace
fi
` + WorkspaceMounted + "\nchown sbx:sbx /workspace'"
}
