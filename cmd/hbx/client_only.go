//go:build windows || hbx_client_only

package main

import (
	"context"
	"fmt"
)

const hostHelp = ""
const supportsAgent = false
const adjustHelp = ""

func (a *app) hostCommand(_ context.Context, command string, _ []string) error {
	return &exitError{code: 2, message: fmt.Sprintf("hbx %s is unavailable in this client-only build. Compute-node and control-plane commands require the full hbx build on Linux or macOS.", command)}
}
