//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"flag"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"io"
	"net/url"
	"path/filepath"
	"strings"
)

// Separate process mode: a DERP listener never inherits a node identity.
func init() { runLocality = localityRelay }
func localityRelay(ctx context.Context, args []string) error {
	bad := errors.New("invalid managed locality relay configuration")
	fs := flag.NewFlagSet("locality", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("node-config", "", "dedicated mTLS node file")
	mapping := fs.String("locality-local-upstream", "", "logical-id=loopback:port")
	proof := fs.String("locality-probe-file", "", "atomic proof file")
	anchor := fs.String("locality-anchor-file", "", "trusted pin and resolver file")
	deny := fs.String("deny-hosts", "", "protected hostnames and IPs")
	derp := fs.String("derp-map", "", "trusted HTTPS DERP map")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !filepath.IsAbs(*config) || *deny == "" {
		return bad
	}
	cfg, err := client.Load(*config)
	if err != nil || cfg.NodeID == "" || cfg.KeyFile == "" || cfg.CertFile == "" || cfg.Token != "" || cfg.CAFile == "" {
		return bad
	}
	for _, s := range []string{cfg.URL, *derp} {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return bad
		}
	}
	control, err := client.New(cfg)
	if err != nil {
		return bad
	}
	defer control.Close()
	origin, _ := url.Parse(cfg.URL)
	hosts := strings.Split(*deny, ",")
	for _, h := range hosts {
		if strings.TrimSpace(h) == "" {
			return bad
		}
	}
	d := egress.Daemon{Managed: true, Name: "locality", NodeID: cfg.NodeID, Control: control, DERPMapURL: *derp, Protected: append(hosts, origin.Hostname()), KeyPath: filepath.Join(filepath.Dir(*config), "locality-peer.json")}
	if d.ConfigureLocality(*mapping, *proof, *anchor) != nil {
		return bad
	}
	if err := d.Run(ctx); err != nil {
		return errors.New("managed locality relay unavailable")
	}
	return nil
}
