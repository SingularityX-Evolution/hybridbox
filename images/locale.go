// Package images shares guest provisioning code with the image builders.
package images

import _ "embed"

// PrepareLocale is the Ubuntu tmpfiles fix used by both Linux builders.
//
//go:embed prepare-locale.py
var PrepareLocale string
