//go:build !unix

package guest

import "time"

func setGuestSymlinkModTime(string, string, time.Time) error {
	return nil
}
