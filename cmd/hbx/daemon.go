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
	"github.com/SingularityX-Evolution/hybridbox/internal/egress/clash"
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
	defer clear(raw)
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
	supervise := fs.Bool("supervise", false, "run the stable creator daemon supervisor")
	a.updateGlobals(fs)
	// flag's parser echoes unrecognized arguments, which may contain a URL.
	fs.SetOutput(io.Discard)
	sub := fs.String("clash-subscription-file", "", "private file containing one HTTPS subscription URL")
	binary := fs.String("mihomo", "", "absolute path to external mihomo")
	digest := fs.String("mihomo-sha256", "", "trusted binary SHA256")
	name := fs.String("name", "", "display name")
	managed := fs.Bool("managed", false, "dedicated project relay with node mTLS")
	endpoints := fs.String("relay-endpoints", "", "comma-separated validated IP:port list matching nft")
	protected := fs.String("deny-hosts", "", "protected console and infrastructure hosts")
	node := fs.String("node", "", "stable creator node ID")
	relay := fs.String("derp-map", "", "HTTPS DERP map URL")
	proxy := fs.String("upstream-file", "", "private file containing direct or one http://, https://, socks5:// or socks5h:// URL")
	fs.Usage = func() {
		fmt.Fprintln(a.out, "hbx daemon --node ID --derp-map URL [--upstream-file PATH]")
		fmt.Fprintln(a.out, "Creator egress only (compute_quota=0). Omit the file for direct access.")
		fmt.Fprintln(a.out, "For unattended use, sign in with hbx login --offline-access if your provider supports it.")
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
	if *supervise {
		if fs.NArg() != 0 {
			return usageError("unexpected supervised daemon arguments")
		}
		return a.updateV2(ctx, updateOptions{daemon: true, watchdog: true}, daemonOptions(fs))
	}
	var explicitProxy, explicitSubscription bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "clash-subscription-file" {
			explicitSubscription = true
		}
		if f.Name == "upstream-file" {
			explicitProxy = true
		}
	})
	if explicitSubscription && *sub == "" {
		return errors.New("private subscription path required")
	}
	if *sub != "" && (*managed || explicitProxy || *binary == "" || *digest == "" || len(commaList(*protected)) == 0) || *sub == "" && (*binary != "" || *digest != "") {
		return usageError("subscription needs --mihomo, --mihomo-sha256 and --deny-hosts and excludes other upstream flags")
	}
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
	defer upstream.Clear()
	c, cfg, err := a.open()
	if err != nil {
		return &cliError{3, errors.New("cannot open private client configuration")}
	}
	defer func() { c.Close() }()
	if *managed {
		if cfg.NodeID != *node || cfg.Token != "" || cfg.KeyFile == "" || explicitProxy || len(commaList(*endpoints)) == 0 || len(commaList(*protected)) == 0 {
			return errors.New("managed relay requires dedicated node config, --deny-hosts and --relay-endpoints")
		}
	} else if cfg.Token == "" || cfg.NodeID != "" || cfg.KeyFile != "" {
		return &cliError{3, errors.New("daemon requires an hbx user login")}
	}
	keyPath, err := a.daemonKeyPath(*node)
	if err != nil {
		return err
	}
	origin, _ := url.Parse(cfg.URL)
	deny := []string{origin.Hostname()}
	if *protected != "" {
		deny = append(deny, commaList(*protected)...)
	}
	d := egress.Daemon{Name: *name, Managed: *managed, Protected: deny, Endpoints: commaList(*endpoints),
		Control: c, NodeID: *node, DERPMapURL: *relay, Upstream: upstream,
		KeyPath: keyPath,
		Ready:   func(status egress.NodeStatus) { _ = a.print(status) },
	}
	if !*managed {
		warned := false
		d.RefreshLogin = func(ctx context.Context) {
			next, ok := creatorLogin(ctx, a.loadedPath, cfg)
			if !ok {
				if !warned {
					fmt.Fprintln(a.errout, "Creator daemon offline. Retrying authentication. Run hbx login with the same account to renew access.")
					warned = true
				}
				return
			}
			fresh, err := client.NewCLI(next, version)
			if err != nil {
				return
			}
			if a.observeRegistration != nil {
				a.observeRegistration(fresh, next)
			}
			c.Close()
			c, cfg, d.Control = fresh, next, fresh
			warned = false
		}
	}
	if nonce := os.Getenv(childNonce); nonce != "" {
		if *managed {
			return errors.New("supervision is limited to creator egress")
		}
		var stop context.CancelFunc
		ctx, stop = context.WithCancel(ctx)
		defer stop()
		if err = connectSupervisor(ctx, stop, &d, nonce, a.in, a.out); err != nil {
			return err
		}
	}
	if *sub != "" {
		raw, err := client.ReadPrivateFile(*sub, 4096)
		if err != nil {
			return errors.New("cannot read private subscription file")
		}
		defer clear(raw)
		return clash.Run(ctx, &d, string(raw), *binary, *digest)
	}
	// Keep the drain gate and supervisor across offline recovery.
	return d.Run(ctx)
}

func commaList(raw string) []string {
	var result []string
	for _, s := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(s); v != "" {
			result = append(result, v)
		}
	}
	return result
}

// The flag parser stops at -- and preserves option values that look like
// flags. Rebuild only explicitly supplied daemon options. supervise passes
// the resolved config separately and owns all human-facing output.
func daemonOptions(fs *flag.FlagSet) []string {
	var args []string
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "supervise", "config", "json", "o", "output", "q", "quiet":
			return
		}
		args = append(args, "--"+f.Name+"="+f.Value.String())
	})
	return args
}
