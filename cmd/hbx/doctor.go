//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint"`
}

type doctorReport struct {
	Platform        string        `json:"platform"`
	ReadOnly        bool          `json:"read_only"`
	VMRuntimeTested bool          `json:"vm_runtime_tested"`
	Ready           bool          `json:"ready"`
	Checks          []doctorCheck `json:"checks"`
}

func (a *app) doctor(ctx context.Context, args []string, probe func(context.Context) []onboarding.Check) error {
	fs := a.flags("doctor")
	fs.BoolVar(&a.json, "json", a.json, "machine-readable JSON output")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("doctor takes no arguments")
	}
	checks := probe(ctx)
	return a.printDoctor(append(checks, a.controlCheck(ctx)))
}

func (a *app) controlCheck(ctx context.Context) onboarding.Check {
	cfg, err := client.Load(a.readConfigPath())
	if err != nil {
		if a.implicitConfig && errors.Is(err, os.ErrNotExist) {
			return onboarding.Check{Name: "login", Detail: "No client configuration yet"}
		}
		return onboarding.Check{Name: "client_config", Detail: "Cannot read private client configuration"}
	}
	c, err := client.New(cfg)
	if err != nil {
		return onboarding.Check{Name: "client_config", Detail: "Invalid client configuration or TLS identity"}
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var health any
	err = c.Do(ctx, "GET", "/healthz", nil, &health, "")
	return onboarding.Check{Name: "control", OK: err == nil, Detail: "Control plane HTTPS health check"}
}

func (a *app) nodeDoctor(status onboarding.Status, err error) error {
	checks := status.Checks
	if !status.Installed {
		checks = []onboarding.Check{{Name: "installation", Detail: "Node installation missing or invalid"}}
	} else if err != nil {
		// Do not expose local paths or errors from loading TLS credentials.
		checks = append(checks, onboarding.Check{Name: "config", Detail: "Invalid node configuration or TLS identity"})
	}
	return a.printDoctor(checks)
}

func diagnose(c onboarding.Check) doctorCheck {
	check := doctorCheck{Name: c.Name, Status: "pass", Detail: c.Detail}
	if c.OK {
		return check
	}
	check.Status = "fail"
	switch c.Name {
	case "login":
		check.Status, check.Hint = "warn", "Run hbx login to check control connectivity."
	case "service":
		check.Status, check.Hint = "warn", "Start the node service unless running in foreground mode."
	case "jailer":
		check.Status, check.Hint = "warn", "Verify the Jailer path in the host helper configuration."
	case "nftables":
		check.Status, check.Hint = "warn", "Ensure nftables is installed on the host helper's PATH."
	case "kvm":
		check.Hint = "Enable hardware virtualization and check the host KVM modules."
	case "host_helper":
		check.Hint = "Ask the host administrator to install sbx-host-helper."
	case "mac_vz":
		check.Hint = "Check Apple Silicon virtualization, Lima 2.2.1 and the macOS sandbox tools."
	case "disk":
		check.Hint = "Check filesystem access and free space for the disk reserve."
	case "installation":
		check.Hint = "Run hbx doctor for local checks. Check --state or resume the original hbx node connect command."
	case "config":
		check.Hint = "Check node.json permissions (0600), the pinned CA and device identity."
	case "client_config":
		check.Hint = "Check --config, file permissions and the pinned CA."
	case "control":
		check.Hint = "Check connectivity, the pinned CA and control credentials."
	default:
		check.Hint = "Check the node deployment instructions."
	}
	return check
}

func (a *app) printDoctor(checks []onboarding.Check) error {
	r := doctorReport{Platform: runtime.GOOS + "/" + runtime.GOARCH, ReadOnly: true, Ready: true}
	for _, c := range checks {
		check := diagnose(c)
		r.Checks = append(r.Checks, check)
		if check.Status == "fail" {
			r.Ready = false
		}
	}
	if a.json {
		if err := a.print(r); err != nil {
			return err
		}
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "%s host prerequisites (no VM started)\n", r.Platform)
		for _, check := range r.Checks {
			fmt.Fprintf(&b, "[%s] %s: %s\n", check.Status, check.Name, check.Detail)
			if check.Hint != "" {
				fmt.Fprintf(&b, "  %s\n", check.Hint)
			}
		}
		fmt.Fprintf(&b, "Ready: %t\n", r.Ready)
		if _, err := fmt.Fprint(a.out, b.String()); err != nil {
			return err
		}
	}
	if !r.Ready {
		return &exitError{code: 1}
	}
	return nil
}
