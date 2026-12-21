// Package guestfiles supplies the same confined read-only guest program to both consoles.
package guestfiles

import _ "embed"

// Script operates only inside the guest; callers supply a validated path and action.
//
//go:embed files.py
var Script string
