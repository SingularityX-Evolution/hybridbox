package main

import (
	"flag"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

var snapshotCommand = unavailableCommand
var warmPoolNodeCommand = unavailableCommand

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
