//go:build !linux

package guest

import "errors"

func cloneMount(int, string) error {
	return errors.New("namespaced FUSE publishing requires a Linux guest")
}
