package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

const (
	maxRelaySecretBytes       = 4096
	maxRelayReportRespBytes   = 64 << 10
	relayReportRequestTimeout = 10 * time.Second
)

func init() {
	configureRelayReporting = installRelayReporting
}

func installRelayReporting(_ context.Context, opts *transport.EdgeRelayOptions) error {
	if opts == nil {
		return errors.New("relay options are required")
	}
	if opts.RelayReportURL == "" && opts.RelayReportSecretFile == "" {
		return nil
	}
	if opts.RelayReportURL == "" || opts.RelayReportSecretFile == "" {
		return errors.New("both --relay-report-url and --relay-report-secret-file are required")
	}
	endpoint, err := normalizeRelayReportURL(opts.RelayReportURL)
	if err != nil {
		return err
	}
	secret, err := readRelayReportSecret(opts.RelayReportSecretFile)
	if err != nil {
		return err
	}
	caFile := ""
	if f := flag.CommandLine.Lookup("control-ca"); f != nil {
		caFile = strings.TrimSpace(f.Value.String())
	}
	hc, err := newRelayReportHTTPClient(caFile)
	if err != nil {
		return err
	}
	opts.RelayUsageSink = newRelayUsageSink(endpoint, secret, hc)
	return nil
}

func normalizeRelayReportURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid relay report URL")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return "", errors.New("relay report URL must use HTTPS (HTTP allowed only for loopback)")
	}
	switch u.Path {
	case "", "/":
		u.Path = "/v1/metering/relay-reports"
	case "/v1/metering/relay-reports":
	default:
		return "", errors.New("relay report URL must target origin or /v1/metering/relay-reports")
	}
	return u.String(), nil
}

func readRelayReportSecret(path string) (string, error) {
	raw, err := client.ReadPrivateFile(path, maxRelaySecretBytes)
	if errors.Is(err, client.ErrNotPrivateFile) || errors.Is(err, client.ErrPrivateFileTooLarge) {
		return "", errors.New("relay report secret must be a private regular file (mode 0600)")
	}
	if err != nil {
		return "", errors.New("unable to read relay report secret file")
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" || strings.ContainsAny(secret, "\r\n\x00") {
		return "", errors.New("valid non-empty relay report secret required")
	}
	return secret, nil
}

func newRelayReportHTTPClient(caFile string) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		raw, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read control CA for relay reporting: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid control CA for relay reporting")
		}
		tc.RootCAs = pool
	}
	return &http.Client{
		Timeout: relayReportRequestTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tc,
			Proxy:           nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func newRelayUsageSink(endpoint, secret string, hc *http.Client) func(context.Context, protocol.RelayUsageReport) error {
	return func(callCtx context.Context, report protocol.RelayUsageReport) error {
		// EdgeRelay supplies a bounded delivery context, including a separate
		// shutdown drain after the process signal context has been cancelled.
		if report.ReportID == "" || (report.SandboxID == "" && !transport.ValidPeerKey(report.PeerKey)) ||
			(report.SandboxID != "" && !protocol.ValidID(report.SandboxID)) ||
			report.BytesUp < 0 || report.BytesDown < 0 || (report.BytesUp == 0 && report.BytesDown == 0) {
			return errors.New("invalid relay usage report")
		}
		if callCtx == nil {
			callCtx = context.Background()
		}
		payload, err := json.Marshal(report)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return errors.New("failed to construct relay report request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secret)

		resp, err := hc.Do(req)
		if err != nil {
			return errors.New("relay report delivery failed")
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxRelayReportRespBytes+1))
		if err != nil {
			return errors.New("failed to read relay report response")
		}
		if len(body) > maxRelayReportRespBytes {
			return errors.New("relay report response exceeds size limit")
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("relay report rejected with HTTP status %d", resp.StatusCode)
		}
		var ack struct {
			Accepted bool `json:"accepted"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		if err := dec.Decode(&ack); err != nil || !ack.Accepted {
			return fmt.Errorf("relay report acknowledgement invalid (HTTP status %d)", resp.StatusCode)
		}
		if err := dec.Decode(new(any)); err != io.EOF {
			return fmt.Errorf("relay report acknowledgement invalid (HTTP status %d)", resp.StatusCode)
		}
		return nil
	}
}
