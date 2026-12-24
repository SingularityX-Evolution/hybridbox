//go:build !windows && !hbx_client_only

package main

import (
	"flag"
	"slices"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
)

func TestRepeatedOIDCAudienceFlags(t *testing.T) {
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	apply := applyM1ControlFlags(fs)
	if err := fs.Parse([]string{"--oidc-extra-client-id", "a,b", "--oidc-extra-client-id=c"}); err != nil {
		t.Fatal(err)
	}
	var cfg control.Config
	if err := apply(&cfg); err != nil || !slices.Equal(cfg.ExtraClientIDs, []string{"a", "b", "c"}) {
		t.Fatal(cfg.ExtraClientIDs, err)
	}
}
