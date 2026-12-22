//go:build !unix

package snapshot

import "time"

func setSymlinkModTime(string, string, time.Time) error {
	return nil
}
