package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func readUpstream(path string) (*egress.Upstream, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := client.ReadPrivateFile(path, 4096)
	if err != nil {
		return nil, errors.New("cannot read private upstream file")
	}
	return egress.ParseUpstream(strings.TrimSpace(string(raw)))
}

// Resolve only after client.Load has checked the original configuration
// path. A bare filename must not pass "." to the Windows key directory check.
func (a *app) daemonKeyPath(node string) (string, error) {
	name := "egress-" + node + ".json"
	path := filepath.Join(filepath.Dir(a.readConfigPath()), name)
	// Login can move the default config before the node's bound peer key.
	// Never override an existing key or search outside an explicit config.
	if a.implicitConfig {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			for _, candidate := range a.configPaths() {
				legacy := filepath.Join(filepath.Dir(candidate), name)
				if st, err := os.Lstat(legacy); err == nil && st.Mode().IsRegular() && checkPath(legacy) == nil {
					path = legacy
					break
				}
			}
		}
	}
	if err := checkPath(path); err != nil {
		return "", err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("cannot resolve private configuration directory")
	}
	return absolute, nil
}

func runDaemon(a *app, ctx context.Context, args []string) error {
	fs := a.flags("daemon")
	// flag's parser echoes unrecognized arguments, which may contain a URL.
	fs.SetOutput(io.Discard)
	node := fs.String("node", "", "stable creator node ID")
	relay := fs.String("derp-map", "", "HTTPS DERP map URL")
	proxy := fs.String("upstream-file", "", "private file containing direct or one http://, https://, socks5:// or socks5h:// URL")
	fs.Usage = func() {
		fmt.Fprintln(a.out, "hbx daemon --node ID --derp-map URL [--upstream-file PATH]")
		fmt.Fprintln(a.out, "Creator egress only (compute_quota=0). Omit the file for direct access.")
		fmt.Fprintln(a.out, "The upstream must enforce public-only destination ACLs after DNS resolution.")
		fmt.Fprintln(a.out, daemonPrivateHint)
		fs.SetOutput(a.out)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError("invalid daemon options; see hbx daemon --help")
	}
	var explicitProxy bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "upstream-file" {
			explicitProxy = true
		}
	})
	if explicitProxy && *proxy == "" {
		return errors.New("private upstream path required")
	}
	u, err := url.Parse(*relay)
	if fs.NArg() != 0 || !protocol.ValidID(*node) || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return usageError("daemon requires --node ID and --derp-map HTTPS_URL")
	}
	upstream, err := readUpstream(*proxy)
	if err != nil {
		return err
	}
	c, cfg, err := a.open()
	if err != nil {
		return &cliError{3, errors.New("cannot open private client configuration")}
	}
	defer c.Close()
	if cfg.Token == "" || cfg.NodeID != "" || cfg.KeyFile != "" {
		return &cliError{3, errors.New("daemon requires an hbx user login")}
	}
	keyPath, err := a.daemonKeyPath(*node)
	if err != nil {
		return err
	}
	d := egress.Daemon{
		Control: c, NodeID: *node, DERPMapURL: *relay, Upstream: upstream,
		KeyPath: keyPath,
		Ready:   func(status egress.NodeStatus) { _ = a.print(status) },
	}
	return d.Run(ctx)
}
