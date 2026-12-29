//go:build unix

package fuseplugin

import (
	"os"
	"syscall"
)

const noFollow = syscall.O_NOFOLLOW

func rootOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && st.Gid == 0
}
