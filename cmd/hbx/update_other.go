//go:build !windows

package main

import "os"

func replaceExecutable(dest, staged string) error { return os.Rename(staged, dest) }
