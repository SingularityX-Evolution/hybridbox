package upgrader

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func SystemClock() (Stamp, error) {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return Stamp{}, e
	}
	var ts unix.Timespec
	e = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return Stamp{strings.TrimSpace(string(boot)), time.Duration(ts.Nano())}, e
}
