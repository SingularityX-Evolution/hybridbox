//go:build !windows && !hbx_client_only

package main

import (
	"errors"
	"flag"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func applyM1ControlFlags(fs *flag.FlagSet) func(*control.Config) error {
	var extraClientIDs []string
	fs.Func("oidc-extra-client-id", "additional allowed OIDC token audience (repeatable or comma-separated, exact match)", func(value string) error {
		extraClientIDs = append(extraClientIDs, strings.Split(value, ",")...)
		return nil
	})
	maxOrgs := fs.Int("max-orgs-per-user", 0, "maximum active teams per user (0 disables self-service creation)")
	mode := fs.String("registration-mode", string(protocol.RegistrationClosed), "closed, oidc-domain or open")
	domains := fs.String("registration-domains", "", "comma-separated OIDC domains")
	var q protocol.QuotaSpec
	fs.IntVar(&q.MaxActiveSandboxes, "default-max-sandboxes", 0, "default active sandbox limit")
	fs.IntVar(&q.MaxActiveVCPU, "default-max-vcpu", 0, "default active vCPU limit")
	fs.IntVar(&q.MaxActiveMemoryMiB, "default-max-memory-mib", 0, "default active memory limit in MiB")
	fs.IntVar(&q.MaxDiskGiB, "default-max-disk-gib", 0, "default disk limit in GiB")
	secret := fs.String("relay-report-secret-file", "", "private relay reporting secret file")
	return func(cfg *control.Config) error {
		if *maxOrgs < 0 {
			return errors.New("max-orgs-per-user must be non-negative")
		}
		cfg.MaxOrgsPerUser = *maxOrgs
		cfg.ExtraClientIDs = extraClientIDs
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

func applyM2ControlFlags(fs *flag.FlagSet) func(*control.Config) error {
	url := fs.String("snapshot-store-url", "", "snapshot object store endpoint")
	bucket := fs.String("snapshot-store-bucket", "", "snapshot bucket")
	prefix := fs.String("snapshot-store-prefix", "", "snapshot object prefix")
	region := fs.String("snapshot-store-region", "", "snapshot store region")
	dir := fs.String("snapshot-store-local-dir", "", "private local snapshot store")
	kek := fs.String("snapshot-kek-path", "", "private snapshot wrapping key file")
	var limits protocol.SnapshotQuotaSpec
	fs.IntVar(&limits.MaxSnapshots, "default-max-snapshots", 0, "default snapshot count limit")
	fs.IntVar(&limits.MaxSnapshotMiB, "default-max-snapshot-mib", 0, "default snapshot storage limit in MiB")
	return func(cfg *control.Config) error {
		if err := limits.Validate(); err != nil {
			return err
		}
		cfg.SnapshotStoreURL, cfg.SnapshotStoreBucket, cfg.SnapshotStorePrefix = *url, *bucket, *prefix
		cfg.SnapshotStoreRegion, cfg.SnapshotStoreLocalDir, cfg.SnapshotKEKPath = *region, *dir, *kek
		cfg.DefaultMaxSnapshots, cfg.DefaultMaxSnapshotMiB = limits.MaxSnapshots, limits.MaxSnapshotMiB
		return nil
	}
}
