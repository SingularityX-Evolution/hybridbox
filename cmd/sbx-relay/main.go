// sbx-relay runs a loopback development relay or an authenticated TLS-edge backend.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/tailcfg"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sbx-relay:", err)
		os.Exit(1)
	}
}

// M1-D installs its reporter in a separate file. A configured reporter
// must not silently discard usage if the implementation is missing.
var configureRelayReporting = func(ctx context.Context, opts *transport.EdgeRelayOptions) error {
	if opts.RelayReportURL != "" || opts.RelayReportSecretFile != "" {
		return fmt.Errorf("relay reporting unavailable in this build")
	}
	return nil
}

var runLocality func(context.Context, []string) error

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "locality" {
		if runLocality == nil {
			return fmt.Errorf("locality relay unavailable on this system")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return runLocality(ctx, os.Args[2:])
	}
	httpAddress := flag.String("http", "127.0.0.1:0", "loopback DERP HTTP endpoint (served over ephemeral TLS)")
	stunAddress := flag.String("stun", "", "STUN UDP endpoint (local default 127.0.0.1:0, reserved in edge mode)")
	disableSTUN := flag.Bool("disable-stun", false, "disable edge STUN")
	publicSTUNHost := flag.String("public-stun-host", "", "public edge STUN hostname")
	publicSTUNPort := flag.Int("public-stun-port", 0, "public edge STUN port")
	stunMaxPPS := flag.Int("stun-max-pps", 0, "edge STUN packet limit per second")
	stunBurst := flag.Int("stun-burst", 0, "edge STUN burst limit")
	reportURL := flag.String("relay-report-url", "", "relay reporting endpoint")
	reportSecret := flag.String("relay-report-secret-file", "", "private relay reporting secret file")
	output := flag.String("region", "", "required output file for the public DERP region JSON")
	publicHost := flag.String("public-host", "", "public TLS edge hostname; enables authenticated edge mode")
	publicPort := flag.Int("public-port", 9443, "public TLS edge port")
	keyFile := flag.String("key-file", "", "private persistent relay key file for edge mode")
	controlURL := flag.String("control-url", "", "pinned HTTPS control origin for peer admission")
	controlCA := flag.String("control-ca", "", "control CA file for peer admission")
	flag.Parse()
	if *output == "" {
		return fmt.Errorf("--region is required")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var relay interface {
		Close() error
		Done() <-chan struct{}
		Err() error
	}
	var region *tailcfg.DERPRegion
	if *publicHost != "" {
		opts := transport.EdgeRelayOptions{
			STUNAddr: *stunAddress, DisableSTUN: *disableSTUN || *stunAddress == "", PublicSTUNHost: *publicSTUNHost,
			PublicSTUNPort: *publicSTUNPort, STUNMaxPPS: *stunMaxPPS, STUNBurst: *stunBurst,
			RelayReportURL: *reportURL, RelayReportSecretFile: *reportSecret,
		}
		if err := configureRelayReporting(ctx, &opts); err != nil {
			return err
		}
		edge, err := transport.NewEdgeRelayWithOptions(ctx, *httpAddress, *publicHost, *publicPort, *keyFile, client.Config{URL: *controlURL, CAFile: *controlCA}, opts)
		if err != nil {
			return err
		}
		relay = edge
		region = edge.Region
	} else {
		edgeOnly := false
		flag.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "disable-stun", "public-stun-host", "public-stun-port", "stun-max-pps", "stun-burst", "relay-report-url", "relay-report-secret-file":
				edgeOnly = true
			}
		})
		if edgeOnly || *keyFile != "" || *controlURL != "" || *controlCA != "" {
			return fmt.Errorf("edge configuration requires --public-host")
		}
		if *stunAddress == "" {
			*stunAddress = "127.0.0.1:0"
		}
		local, err := transport.NewLocalRelay(ctx, *httpAddress, *stunAddress)
		if err != nil {
			return err
		}
		relay = local
		region = local.Region
	}
	defer relay.Close()
	raw, err := json.MarshalIndent(region, "", "  ")
	if err != nil {
		return err
	}
	// Atomic replacement prevents the agent from reading a partially written
	// region during a relay restart; only public endpoint information is stored.
	file, err := os.CreateTemp(filepath.Dir(*output), ".sbx-relay-region-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if _, err = file.Write(append(raw, '\n')); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tempPath, *output); err != nil {
		return err
	}
	fmt.Printf("relay ready; region written to %s\n", *output)
	<-relay.Done()
	return relay.Err()
}
