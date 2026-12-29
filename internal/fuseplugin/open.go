package fuseplugin

import (
	"errors"
	"os"
)

const MaxBinarySize = 160 << 20

// OpenBinary pins the staged file across the path-to-descriptor transition.
// Guest copies additionally require root ownership and the installed mode.
func OpenBinary(path string, installed bool) (*os.File, error) {
	valid := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 && info.Mode()&0022 == 0 &&
			info.Size() >= 64 && info.Size() <= MaxBinarySize &&
			(!installed || (info.Mode().Perm() == 0755 && rootOwned(info)))
	}
	invalid := errors.New("invalid or unavailable storage plugin executable")
	before, err := os.Lstat(path)
	if err != nil || !valid(before) {
		return nil, invalid
	}
	file, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, invalid
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !valid(after) || after.Size() != before.Size() {
		_ = file.Close()
		return nil, invalid
	}
	return file, nil
}
