//go:build windows || hbx_client_only

package main

import (
	"strings"
	"testing"
)

func TestHelpClientOnly(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"metering", "--help"}} {
		out, _, err := callRemoteCLI("", args, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, hidden := range []string{"control serve", "dev-idp serve", "node join", "node enrollment", "agent ", "doctor", "tenant ", "metering adjust", "Control Plane", "Contributor Node"} {
			if strings.Contains(out, hidden) {
				t.Errorf("help advertises %q", hidden)
			}
		}
	}
	for _, command := range []string{"control", "dev-idp", "node", "agent", "doctor", "tenant", "metering adjust"} {
		_, _, err := callRemoteCLI("", strings.Fields(command), "")
		ex, ok := err.(*exitError)
		if !ok || ex.code != 2 || !strings.Contains(ex.message, command) || !strings.Contains(ex.message, "full hbx build on Linux or macOS") {
			t.Errorf("%s: expected actionable exit 2, got %v", command, err)
		}
	}
}
