//go:build !linux

package firecracker

import (
	"errors"
	"os"
)

func blockDevice(string) (string, error) {
	return "", errors.New("Firecracker block device checks require Linux")
}

func verityDigest(*os.File) string { return "" }

func preallocate(*os.File, int64) error {
	return errors.New("Firecracker disk reservation requires Linux")
}
