//go:build !windows && !hbx_client_only

package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
)

func TestControlAdmissionFlags(t *testing.T) {
	parse := func(args ...string) (control.Config, error) {
		fs := flag.NewFlagSet("control", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		apply := applyM1ControlFlags(fs)
		var cfg control.Config
		if err := fs.Parse(args); err != nil {
			return cfg, err
		}
		err := apply(&cfg)
		return cfg, err
	}
	values := func(c control.Config) [9]float64 {
		return [9]float64{c.RegistrationRPS, float64(c.RegistrationBurst), c.RegistrationSubjectRPS,
			float64(c.RegistrationSubjectBurst), float64(c.MaxOpenRegistrations), float64(c.MaxInflightSandboxCreates),
			float64(c.MaxInflightSandboxCreatesPerUser), c.SandboxCreateRPS, float64(c.SandboxCreateBurst)}
	}
	if c, err := parse(); err != nil || values(c) != [9]float64{} {
		t.Fatal("defaults", values(c), err)
	}
	args := []string{"--registration-rps=1.5", "--registration-burst=2", "--registration-subject-rps=0.3",
		"--registration-subject-burst=4", "--max-open-registrations=5", "--max-inflight-sandbox-creates=6",
		"--max-inflight-sandbox-creates-per-user=7", "--sandbox-create-rps=0.8", "--sandbox-create-burst=9"}
	if c, err := parse(args...); err != nil || values(c) != [9]float64{1.5, 2, 0.3, 4, 5, 6, 7, 0.8, 9} {
		t.Fatal("flag mapping", values(c), err)
	}
	for _, arg := range args {
		key, _, _ := strings.Cut(arg, "=")
		for _, invalid := range []string{"-1", "NaN", "+Inf", "-Inf"} {
			if _, err := parse(append(args, key+"="+invalid)...); err == nil {
				t.Errorf("accepted %s=%s", key, invalid)
			}
		}
		if strings.HasSuffix(key, "-burst") {
			if _, err := parse(arg); err == nil {
				t.Errorf("accepted %s without a rate", arg)
			}
		}
	}
}
