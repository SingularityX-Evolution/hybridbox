//go:build !linux

package firecracker

import "errors"

func bindEndpoint(string, string) error { return errors.New("Firecracker vsock requires Linux") }
func unbindEndpoint(string) error       { return errors.New("Firecracker vsock requires Linux") }
