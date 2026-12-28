package upgrader

import (
	"time"

	"golang.org/x/sys/unix"
)

func SystemClock() (Stamp, error) {
	boot, e := unix.Sysctl("kern.bootsessionuuid")
	if e != nil {
		return Stamp{}, e
	}
	var ts unix.Timespec
	e = unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts)
	return Stamp{boot, time.Duration(ts.Nano())}, e
}
