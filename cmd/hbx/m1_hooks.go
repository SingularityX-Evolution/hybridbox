package main

import (
	"context"
	"errors"
)

// Each optional command installs its own handler during package initialization.
var daemonCommand = unavailableCommand
var meteringCommand = unavailableCommand

func unavailableCommand(*app, context.Context, []string) error {
	return errors.New("command unavailable in this build")
}
