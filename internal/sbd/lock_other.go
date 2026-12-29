//go:build !darwin && !linux

package sbd

import "os"

func available(string) (uint64, error) { return 0, os.ErrInvalid }

func lockDirectory(string, bool) (*os.File, error) { return nil, os.ErrInvalid }
