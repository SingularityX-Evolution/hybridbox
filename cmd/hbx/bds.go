//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

func volumeCacheFlags(fs *flag.FlagSet) *bds.DiskCacheOptions {
	var o bds.DiskCacheOptions
	fs.StringVar(&o.Directory, "bds-cache-dir", "", "private BDS object cache directory")
	fs.Int64Var(&o.MaxBytes, "bds-cache-bytes", 0, "BDS object cache byte limit (zero disables)")
	fs.Int64Var(&o.MaxObjectBytes, "bds-cache-object-bytes", 0, "largest cacheable object in bytes (default 8 MiB)")
	return &o
}

type replicaFlags struct {
	url, tokenFile, caFile string
	maxRTT                 time.Duration
}

func bindReplicaFlags(fs *flag.FlagSet) *replicaFlags {
	f := new(replicaFlags)
	fs.StringVar(&f.url, "bds-replica-url", "", "HTTPS WAL receiver, or HTTP on loopback")
	fs.StringVar(&f.tokenFile, "bds-replica-token-file", "", "private WAL receiver bearer token file")
	fs.StringVar(&f.caFile, "bds-replica-ca", "", "optional PEM trust roots for the WAL receiver")
	fs.DurationVar(&f.maxRTT, "bds-replica-max-rtt", bds.DefaultMaxReplicaRTT, "strict upper bound on median WAL receiver RTT")
	return f
}

func replicaToken(path string) (string, error) {
	raw, err := client.ReadPrivateFile(path, 4098)
	if err != nil {
		return "", errors.New("cannot read private WAL replica token file")
	}
	defer clear(raw)
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r"), nil
}

func (f *replicaFlags) client() (*bds.ReplicaClient, error) {
	if f.url == "" && f.tokenFile == "" && f.caFile == "" && f.maxRTT == bds.DefaultMaxReplicaRTT {
		return nil, nil
	}
	if f.url == "" || f.tokenFile == "" || f.maxRTT <= 0 {
		return nil, usageError("configure --bds-replica-url, --bds-replica-token-file and a positive RTT limit")
	}
	token, err := replicaToken(f.tokenFile)
	if err != nil {
		return nil, err
	}
	c := bds.ReplicaConfig{URL: f.url, Token: token, MaxReplicaRTT: f.maxRTT}
	if f.caFile != "" {
		pem, err := os.ReadFile(f.caFile)
		c.RootCAs = x509.NewCertPool()
		if err != nil || !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid WAL replica CA file")
		}
	}
	return bds.NewReplicaClient(c)
}

func (a *app) bds(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(a.out, "hbx bds replica --dir DIR --token-file FILE [--listen HOST:PORT] [--tls-cert FILE --tls-key FILE] [--max-bytes BYTES]")
		return err
	}
	if args[0] != "replica" {
		return usageError("expected hbx bds replica")
	}
	fs := a.flags("bds replica")
	dir := fs.String("dir", "", "private WAL replica directory (0700)")
	tokenFile := fs.String("token-file", "", "private bearer token file (0600)")
	listen := fs.String("listen", "127.0.0.1:8741", "listen address (TLS required outside loopback)")
	cert := fs.String("tls-cert", "", "server certificate PEM")
	key := fs.String("tls-key", "", "private server key PEM")
	limit := fs.Int64("max-bytes", 512<<20, "maximum outstanding WAL bytes per volume")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if fs.NArg() != 0 || *dir == "" || *tokenFile == "" || *limit <= 0 || err != nil || (*cert == "") != (*key == "") ||
		*cert == "" && !net.ParseIP(host).IsLoopback() {
		return usageError("a private directory, token file and positive capacity are required, with TLS outside loopback")
	}
	token, err := replicaToken(*tokenFile)
	if err != nil {
		return err
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 8192}
	if *cert != "" {
		keyPEM, err := client.ReadPrivateFile(*key, 1<<20)
		if err != nil {
			return errors.New("cannot read private WAL replica TLS key")
		}
		defer clear(keyPEM)
		certPEM, err := os.ReadFile(*cert)
		if err != nil {
			return err
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return err
		}
		server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	}
	replica, err := bds.OpenReplicaServer(bds.ReplicaServerOptions{Directory: *dir, Token: token, MaxBytes: *limit})
	if err != nil {
		return err
	}
	defer replica.Close()
	server.Handler = replica
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	return serveUntilCancelled(ctx, server, ln, server.TLSConfig != nil)
}
