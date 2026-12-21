package main

import (
	"context"
	"errors"
	"flag"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Each optional command installs its own handler during package initialization.
var tenantCommand = unavailableCommand
var meteringCommand = unavailableCommand

func unavailableCommand(*app, context.Context, []string) error {
	return errors.New("command unavailable in this build")
}

func applyM1ControlFlags(fs *flag.FlagSet) func(*control.Config) error {
	mode := fs.String("registration-mode", string(protocol.RegistrationClosed), "closed, oidc-domain or open")
	domains := fs.String("registration-domains", "", "comma-separated OIDC domains")
	var q protocol.QuotaSpec
	fs.IntVar(&q.MaxActiveSandboxes, "default-max-sandboxes", 0, "default active sandbox limit")
	fs.IntVar(&q.MaxActiveVCPU, "default-max-vcpu", 0, "default active vCPU limit")
	fs.IntVar(&q.MaxActiveMemoryMiB, "default-max-memory-mib", 0, "default active memory limit in MiB")
	fs.IntVar(&q.MaxDiskGiB, "default-max-disk-gib", 0, "default disk limit in GiB")
	secret := fs.String("relay-report-secret-file", "", "private relay reporting secret file")
	return func(cfg *control.Config) error {
		cfg.RegistrationMode = protocol.RegistrationMode(*mode)
		for _, d := range strings.Split(*domains, ",") {
			if d = strings.TrimSpace(d); d != "" {
				cfg.RegistrationDomains = append(cfg.RegistrationDomains, d)
			}
		}
		cfg.DefaultQuota = q
		if *secret != "" {
			data, err := client.ReadPrivateFile(*secret, 4096)
			if err != nil || strings.TrimSpace(string(data)) == "" {
				return errors.New("valid private relay report secret file required")
			}
			cfg.RelayReportSecret = strings.TrimSpace(string(data))
		}
		return nil
	}
}
