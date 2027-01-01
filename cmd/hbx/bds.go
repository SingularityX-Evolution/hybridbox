//go:build !windows && !hbx_client_only

package main

import (
	"flag"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
)

func volumeCacheFlags(fs *flag.FlagSet) *bds.DiskCacheOptions {
	var o bds.DiskCacheOptions
	fs.StringVar(&o.Directory, "bds-cache-dir", "", "private BDS object cache directory")
	fs.Int64Var(&o.MaxBytes, "bds-cache-bytes", 0, "BDS object cache byte limit (zero disables)")
	fs.Int64Var(&o.MaxObjectBytes, "bds-cache-object-bytes", 0, "largest cacheable object in bytes (default 8 MiB)")
	return &o
}
