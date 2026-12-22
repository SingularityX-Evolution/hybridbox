//go:build !darwin && !linux

package runtimeutil

import "errors"

func cloneDisk(string, string) error { return errors.New("disk clones unsupported") }
