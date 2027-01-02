//go:build windows || hbx_client_only

package main

import (
	"context"
	"fmt"

	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

const hostHelp = ""
const supportsAgent = false

func (a *app) bindAgentGuard(context.Context, *upgrader.StateStore, []string) {}

const adjustHelp = ""

func (a *app) hostCommand(_ context.Context, command string, _ []string) error {
	return &exitError{code: 2, message: fmt.Sprintf("hbx %s is unavailable in this client-only build. Compute-node and control-plane commands require the full hbx build on Linux or macOS.", command)}
}
