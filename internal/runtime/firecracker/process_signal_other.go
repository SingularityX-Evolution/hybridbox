//go:build !linux

package firecracker

import (
	"errors"
	"os"
)

func signalJailProcess(*os.File) error {
	return errors.New("Firecracker process signaling requires Linux")
}
