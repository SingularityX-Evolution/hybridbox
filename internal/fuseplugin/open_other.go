//go:build !unix

package fuseplugin

import "os"

const noFollow = 0

// Only Unix guests can verify root ownership.
func rootOwned(os.FileInfo) bool { return false }
