//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
)

func (a *app) control(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "rollback" {
		return a.rollback(ctx, false, args)
	}
	if len(args) == 0 {
		return errors.New("control requires serve, backup, db-check, db-export, db-migrate, db-verify, db-backup-verify or db-restore-sqlite")
	}
	fs := a.flags("control " + args[0])
	m1 := applyM1ControlFlags(fs)
	var volumeCache *bds.DiskCacheOptions
	var m2 func(*control.Config) error
	if args[0] == "serve" {
		m2 = applyM2ControlFlags(fs)
		volumeCache = volumeCacheFlags(fs)
	}
	disableBDS := fs.Bool("disable-bds", false, "disable automatic BDS object storage")
	objects := fs.String("bds-config", "", "private BDS object service JSON file")
	state := fs.String("state", ".hbx/control", "private state directory")
	output := fs.String("output", "", "new backup directory")
	input := fs.String("input", "", "completed private logical backup directory")
	updatePolicy := fs.String("update-policy-file", "", "read-only advisory version policy JSON")
	databaseConfig := fs.String("database-config", "", "private PostgreSQL JSON connection file; omitted means SQLite")
	sourceDatabaseConfig := fs.String("source-database-config", "", "migration/verification source connection file; omitted means existing SQLite")
	listen := fs.String("listen", "127.0.0.1:8443", "TLS listen address")
	issuer := fs.String("issuer", "", "OIDC issuer")
	connectAddress := fs.String("oidc-connect-address", "", "optional private issuer IP:443 route; retains normal TLS verification")
	clientID := fs.String("client-id", "sbx", "OIDC client ID")
	project := fs.String("project", "poc", "single project ID")
	members := fs.String("members", "", "comma separated subject=owner|operator|viewer")
	membersFile := fs.String("members-file", "", "private JSON subject-to-role map; empty object denies all users")
	names := fs.String("tls-names", "", "additional certificate DNS names or IPs, comma separated")
	deviceListen := fs.String("device-listen", "", "optional additional device TLS listener; shares the same controller")
	deviceNames := fs.String("device-tls-names", "", "DNS names for the separate device listener certificate")
	workloadTTL := fs.Int("workload-ttl-seconds", 900, "default workload mTLS credential lifetime in seconds")
	trustDomain := fs.String("workload-trust-domain", "", "SPIFFE trust domain (default hybridbox)")
	caCN := fs.String("workload-ca-cn", "", "workload CA common name (default Hybridbox workload CA)")
	urnPrefix := fs.String("workload-urn-prefix", "", "binding URN prefix (default urn:hybridbox:workload:)")
	keyPrefix := fs.String("workload-key-prefix", "", "key derivation prefix (default hybridbox/workload/v1/); keep stable for existing state")
	choice := fs.String("egress-choice", "enforce", "warn or enforce explicit sandbox egress")
	hosts := fs.String("allow-node-public-egress-projects", "", "comma-separated projects permitting owner host proxy")
	relays := fs.String("managed-relays", "", "dedicated project node IDs permitted to act as relays")
	insecure := fs.Bool("allow-insecure-proxy-auth", false, "allow unencrypted upstream authentication")
	lab := fs.Bool("trusted-lab", false, "permit explicit trusted-lab experiments")
	remoteProvider := fs.String("remote-provider", "", "registered remote compute provider (disabled by default)")
	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	// Reject stray DSNs before a missing configuration can select local state.
	paths := []string{*state, *databaseConfig, *sourceDatabaseConfig, *input, *output}
	for _, path := range append(paths, fs.Args()...) {
		if err := control.CheckDatabasePath(path); err != nil {
			return err
		}
	}
	if fs.NArg() != 0 {
		return errors.New("control takes no positional arguments")
	}
	if *objects != "" && *disableBDS {
		return errors.New("choose --bds-config or --disable-bds")
	}
	if *remoteProvider != "" && args[0] != "serve" {
		return errors.New("--remote-provider is only valid for control serve")
	}
	if (*deviceListen == "") != (*deviceNames == "") || (*deviceListen != "" && args[0] != "serve") {
		return errors.New("device listener and TLS names must be supplied together for serve")
	}
	if *sourceDatabaseConfig != "" && args[0] != "db-migrate" && args[0] != "db-verify" {
		return errors.New("--source-database-config is only valid for db-migrate and db-verify")
	}
	switch args[0] {
	case "db-backup-verify", "db-restore-sqlite":
		if *input == "" {
			return errors.New("backup verification/restore requires --input")
		}
		if *databaseConfig != "" {
			return errors.New("backup verification/SQLite restore does not accept --database-config")
		}
		var result control.DatabaseManifest
		var err error
		if args[0] == "db-backup-verify" {
			result, err = control.VerifyBackup(*input)
		} else {
			result, err = control.RestoreDatabaseToSQLite(*input, *state)
		}
		if err != nil {
			return err
		}
		return a.print(result)
	case "db-check":
		if *databaseConfig == "" {
			return errors.New("control db-check requires --database-config")
		}
		result, err := control.CheckDatabase(ctx, *databaseConfig)
		if err != nil {
			return err
		}
		return a.print(result)
	case "db-export", "db-migrate":
		if *output == "" {
			return errors.New("database export/migration requires a new --output backup directory")
		}
		var result control.DatabaseManifest
		var err error
		if args[0] == "db-migrate" {
			if *databaseConfig == "" {
				return errors.New("control db-migrate requires --database-config")
			}
			result, err = control.MigrateConfiguredDatabase(*state, *sourceDatabaseConfig, *databaseConfig, *output)
		} else {
			result, err = control.ExportDatabase(*state, *databaseConfig, *output)
		}
		if err != nil {
			return err
		}
		return a.print(result)
	case "db-verify":
		if *databaseConfig == "" {
			return errors.New("control db-verify requires --database-config")
		}
		result, err := control.VerifyConfiguredDatabase(*state, *sourceDatabaseConfig, *databaseConfig)
		if err != nil {
			return err
		}
		return a.print(result)
	}
	if args[0] == "backup" {
		if *output == "" {
			return errors.New("control backup requires --output")
		}
		if *databaseConfig != "" {
			result, err := control.ExportDatabase(*state, *databaseConfig, *output)
			if err != nil {
				return err
			}
			return a.print(result)
		}
		if e := control.BackupState(*state, *output); e != nil {
			return e
		}
		return a.print(map[string]string{"backup": *output, "status": "complete"})
	}
	if args[0] != "serve" {
		return errors.New("control requires serve, backup, db-check, db-export, db-migrate, db-verify, db-backup-verify or db-restore-sqlite")
	}
	roles, e := controlMembers(*members, *membersFile)
	if e != nil {
		return e
	}
	cfg := control.Config{EgressChoice: *choice, AllowNodePublicEgressProjects: commaList(*hosts), ManagedRelays: commaList(*relays), AllowInsecureProxyAuth: *insecure, Version: version, StateDir: *state, Issuer: *issuer, ClientID: *clientID, Project: *project, Members: roles, TrustedLab: *lab, OIDCConnectAddress: *connectAddress,
		WorkloadTTLSeconds: *workloadTTL, WorkloadTrustDomain: *trustDomain, WorkloadCACN: *caCN,
		WorkloadURNPrefix: *urnPrefix, WorkloadKeyPrefix: *keyPrefix}
	if *objects != "" {
		cfg.VolumeObjects, e = control.LoadVolumeObjects(*objects)
		if e != nil {
			return e
		}
	}
	if e = m1(&cfg); e != nil {
		return e
	}
	if e = m2(&cfg); e != nil {
		return e
	}
	if *objects == "" && !*disableBDS {
		cfg.VolumeObjects, e = control.DefaultVolumeObjects(cfg)
		if e != nil {
			return e
		}
	}
	if cfg.VolumeObjects != nil {
		cfg.VolumeCache, e = bds.OpenDiskCache(*volumeCache)
		if e != nil {
			return e
		}
		defer cfg.VolumeCache.Close()
	}
	if e = configureRemoteProvider(&cfg, *remoteProvider); e != nil {
		return e
	}
	cfg.UpdatePolicyFile = *updatePolicy
	cfg.DatabaseConfigFile = *databaseConfig
	if *names != "" {
		cfg.ServerNames = strings.Split(*names, ",")
	}
	s, e := control.NewSupervisor(ctx, cfg)
	if e != nil {
		return e
	}
	defer s.Close()
	tc := s.TLSConfig()
	ln, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer ln.Close()
	server := s.HTTPServer(tc)
	fmt.Fprintf(a.errout, "Control listening with TLS on %s\n", ln.Addr())
	if *deviceListen != "" {
		deviceTLS, err := s.DeviceTLSConfig(strings.Split(*deviceNames, ","))
		if err != nil {
			return err
		}
		deviceListener, err := net.Listen("tcp", *deviceListen)
		if err != nil {
			return err
		}
		defer deviceListener.Close()
		deviceServer := s.HTTPServer(deviceTLS)
		shared, cancel := context.WithCancel(ctx)
		defer cancel()
		finished := make(chan error, 2)
		go func() { finished <- serveUntilCancelled(shared, server, ln, true) }()
		go func() { finished <- serveUntilCancelled(shared, deviceServer, deviceListener, true) }()
		first := <-finished
		cancel()
		second := <-finished
		return errors.Join(first, second)
	}
	return serveUntilCancelled(ctx, server, ln, true)
}

func configureRemoteProvider(cfg *control.Config, provider string) error {
	if provider == "" {
		return nil
	}
	if cfg.RemoteFactories[provider] == nil {
		return errors.New("unsupported remote provider")
	}
	cfg.RemoteProvider = provider
	return nil
}

func controlMembers(inline, file string) (map[string]string, error) {
	roles := map[string]string{}
	if file != "" {
		if inline != "" {
			return nil, errors.New("choose --members or --members-file")
		}
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1<<20 {
			return nil, errors.New("members file must be a private regular file under 1 MiB")
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &roles); err != nil || roles == nil {
			return nil, errors.New("members file requires a JSON subject-to-role object")
		}
	} else {
		for _, item := range strings.Split(inline, ",") {
			parts := strings.SplitN(item, "=", 2)
			if len(parts) != 2 || parts[0] == "" {
				return nil, errors.New("--members subject=role or --members-file is required")
			}
			roles[parts[0]] = parts[1]
		}
	}
	for subject, role := range roles {
		if subject == "" || (role != "owner" && role != "operator" && role != "viewer") {
			return nil, errors.New("invalid project membership")
		}
	}
	return roles, nil
}
func (a *app) idp(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("dev-idp requires serve")
	}
	fs := a.flags("dev-idp serve")
	listen := fs.String("listen", "127.0.0.1:9000", "loopback listen address")
	clientID := fs.String("client-id", "sbx", "public development client ID")
	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	host, _, e := net.SplitHostPort(*listen)
	if e != nil {
		return e
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("development issuer must bind loopback")
	}
	ln, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer ln.Close()
	issuer := "http://" + ln.Addr().String()
	s, e := devidp.New(issuer, *clientID)
	if e != nil {
		return e
	}
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	fmt.Fprintf(a.errout, "Development identity issuer: %s (alice/bob fixtures only)\n", issuer)
	return serveUntilCancelled(ctx, server, ln, false)
}
func serveUntilCancelled(ctx context.Context, s *http.Server, ln net.Listener, secure bool) error {
	done := make(chan error, 1)
	go func() {
		if secure {
			done <- s.ServeTLS(ln, "", "")
		} else {
			done <- s.Serve(ln)
		}
	}()
	select {
	case e := <-done:
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(stop); err != nil {
			// Stop residual HTTP reads/writes before the caller joins its server
			// generation. This never cancels or replays an in-progress store SQL.
			return errors.Join(err, s.Close())
		}
		return nil
	}
}
