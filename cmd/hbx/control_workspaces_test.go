//go:build !windows && !hbx_client_only

package main

import (
	"flag"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
)

func TestControlMaxOrgsFlag(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		want    int
		invalid bool
	}{
		{nil, 0, false}, {[]string{"--max-orgs-per-user", "5"}, 5, false}, {[]string{"--max-orgs-per-user=-1"}, 0, true},
	} {
		fs := flag.NewFlagSet("control", flag.ContinueOnError)
		apply := applyM1ControlFlags(fs)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		var cfg control.Config
		if err := apply(&cfg); (err != nil) != tc.invalid || cfg.MaxOrgsPerUser != tc.want {
			t.Fatal(tc, cfg.MaxOrgsPerUser, err)
		}
	}
}
