package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func init() {
	meteringCommand = runMeteringCommand
}

func runMeteringCommand(a *app, ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.meteringSummary(ctx, nil)
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, err := fmt.Fprintln(a.out, `sbx metering summary [--scope project|user|sandbox|org] [--scope-id ID] [--from RFC3339] [--to RFC3339]
sbx metering ledger [--subject SUB] [--sandbox ID] [--metric KIND] [--from RFC3339] [--to RFC3339] [--limit N] [--offset N]
sbx metering adjust --metric KIND --delta INT64 [--idempotency-key KEY] [--subject SUB] [--sandbox ID] [--node ID] [--reason TEXT]`)
		return err
	case "summary":
		return a.meteringSummary(ctx, args[1:])
	case "ledger":
		return a.meteringLedger(ctx, args[1:])
	case "adjust":
		return a.meteringAdjust(ctx, args[1:])
	default:
		if strings.HasPrefix(args[0], "-") {
			return a.meteringSummary(ctx, args)
		}
		return fmt.Errorf("unknown metering subcommand %q; expected summary, ledger or adjust", args[0])
	}
}

func (a *app) meteringSummary(ctx context.Context, args []string) error {
	fs := a.flags("metering summary")
	scope := fs.String("scope", "", "org, project, user or sandbox")
	scopeID := fs.String("scope-id", "", "target scope identifier")
	from := fs.String("from", "", "start timestamp (RFC3339)")
	to := fs.String("to", "", "end timestamp (RFC3339)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("metering summary takes no positional arguments")
	}
	params := url.Values{}
	if *scope != "" {
		switch *scope {
		case "org", "project", "user", "sandbox":
			params.Set("scope", *scope)
		default:
			return errors.New("--scope must be org, project, user or sandbox")
		}
	}
	if *scopeID != "" {
		params.Set("scope_id", *scopeID)
	}
	if *from != "" {
		if _, err := time.Parse(time.RFC3339Nano, *from); err != nil {
			return errors.New("--from must use RFC3339 format")
		}
		params.Set("from", *from)
	}
	if *to != "" {
		if _, err := time.Parse(time.RFC3339Nano, *to); err != nil {
			return errors.New("--to must use RFC3339 format")
		}
		params.Set("to", *to)
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	path := "/v1/metering/summary"
	if encoded := params.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var summary protocol.MeteringSummary
	if err := c.Do(ctx, http.MethodGet, path, nil, &summary, ""); err != nil {
		return err
	}
	if a.json {
		return a.print(summary)
	}
	return a.printMeteringSummary(summary)
}

func (a *app) meteringLedger(ctx context.Context, args []string) error {
	fs := a.flags("metering ledger")
	subject := fs.String("subject", "", "filter by member subject")
	sandbox := fs.String("sandbox", "", "filter by sandbox ID")
	metric := fs.String("metric", "", "vcpu_seconds, memory_mib_seconds, relay_bytes, storage_mib_seconds or gpu_seconds")
	from := fs.String("from", "", "start timestamp (RFC3339)")
	to := fs.String("to", "", "end timestamp (RFC3339)")
	limit := fs.Int("limit", 100, "maximum ledger entries (1-1000)")
	offset := fs.Int("offset", 0, "pagination offset")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("metering ledger takes no positional arguments")
	}
	if *limit < 1 || *limit > 1000 {
		return errors.New("--limit must be between 1 and 1000")
	}
	if *offset < 0 {
		return errors.New("--offset must be non-negative")
	}
	params := url.Values{}
	params.Set("limit", strconv.Itoa(*limit))
	if *offset > 0 {
		params.Set("offset", strconv.Itoa(*offset))
	}
	if *subject != "" {
		params.Set("subject", *subject)
	}
	if *sandbox != "" {
		params.Set("sandbox_id", *sandbox)
	}
	if *metric != "" {
		if !validCLIMetric(*metric) {
			return errors.New("--metric must be vcpu_seconds, memory_mib_seconds, relay_bytes, storage_mib_seconds or gpu_seconds")
		}
		params.Set("metric_kind", *metric)
	}
	if *from != "" {
		if _, err := time.Parse(time.RFC3339Nano, *from); err != nil {
			return errors.New("--from must use RFC3339 format")
		}
		params.Set("from", *from)
	}
	if *to != "" {
		if _, err := time.Parse(time.RFC3339Nano, *to); err != nil {
			return errors.New("--to must use RFC3339 format")
		}
		params.Set("to", *to)
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	var entries []protocol.MeteringLedgerEntry
	if err := c.Do(ctx, http.MethodGet, "/v1/metering/ledger?"+params.Encode(), nil, &entries, ""); err != nil {
		return err
	}
	if a.json {
		return a.print(entries)
	}
	return a.printMeteringLedger(entries)
}

func (a *app) meteringAdjust(ctx context.Context, args []string) error {
	fs := a.flags("metering adjust")
	metric := fs.String("metric", "", "vcpu_seconds, memory_mib_seconds, relay_bytes, storage_mib_seconds or gpu_seconds")
	delta := fs.Int64("delta", 0, "signed integer adjustment units (negative for reversal)")
	idem := fs.String("idempotency-key", "", "stable retry key (8-128 bytes)")
	subject := fs.String("subject", "", "member subject")
	sandbox := fs.String("sandbox", "", "sandbox ID")
	node := fs.String("node", "", "node ID")
	reason := fs.String("reason", "", "adjustment note")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("metering adjust takes no positional arguments")
	}
	if !validCLIMetric(*metric) {
		return errors.New("--metric must be vcpu_seconds, memory_mib_seconds, relay_bytes, storage_mib_seconds or gpu_seconds")
	}
	if *delta == 0 {
		return errors.New("non-zero integer --delta is required")
	}
	key := strings.TrimSpace(*idem)
	if key == "" {
		key = protocol.NewID("adj")
		fmt.Fprintf(a.errout, "Idempotency-Key: %s\n", key)
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	req := map[string]any{
		"idempotency_key": key,
		"metric_kind":     *metric,
		"delta":           *delta,
	}
	if *subject != "" {
		req["subject"] = *subject
	}
	if *sandbox != "" {
		req["sandbox_id"] = *sandbox
	}
	if *node != "" {
		req["node_id"] = *node
	}
	if *reason != "" {
		req["reason"] = *reason
	}
	var entry protocol.MeteringLedgerEntry
	if err := c.Do(ctx, http.MethodPost, "/v1/metering/adjustments", req, &entry, key); err != nil {
		return err
	}
	if a.json {
		return a.print(entry)
	}
	return a.printMeteringLedger([]protocol.MeteringLedgerEntry{entry})
}

func validCLIMetric(m string) bool {
	switch protocol.MetricKind(m) {
	case protocol.MetricVCPUSeconds, protocol.MetricMemoryMiBSeconds, protocol.MetricRelayBytes, protocol.MetricGPUSeconds, protocol.MetricStorageMiBSeconds:
		return true
	default:
		return false
	}
}

func (a *app) printMeteringSummary(s protocol.MeteringSummary) error {
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintf(w, "SCOPE\t%s\n", s.Scope)
	fmt.Fprintf(w, "SCOPE ID\t%s\n", s.ScopeID)
	if !s.From.IsZero() {
		fmt.Fprintf(w, "FROM\t%s\n", s.From.UTC().Format(time.RFC3339))
	}
	if !s.To.IsZero() {
		fmt.Fprintf(w, "TO\t%s\n", s.To.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "VCPU SECONDS\t%d\n", s.CPUSeconds)
	fmt.Fprintf(w, "CPU HOURS\t%s\n", s.CPUHoursDisplay)
	fmt.Fprintf(w, "MEMORY MIB SECONDS\t%d\n", s.MemoryMiBSeconds)
	fmt.Fprintf(w, "MEMORY GB HOURS\t%s\n", s.MemoryGBHoursDisplay)
	if s.StorageMiBSeconds != 0 {
		fmt.Fprintf(w, "STORAGE MIB SECONDS\t%d\n", s.StorageMiBSeconds)
	}
	fmt.Fprintf(w, "GPU SECONDS\t%d\n", s.GPUSeconds)
	fmt.Fprintf(w, "GPU HOURS\t%s\n", s.GPUHoursDisplay)
	fmt.Fprintf(w, "RELAY BYTES\t%d\n", s.RelayBytes)
	fmt.Fprintf(w, "NEGATIVE BALANCE\t%t\n", s.NegativeBalance)
	return w.Flush()
}

func (a *app) printMeteringLedger(entries []protocol.MeteringLedgerEntry) error {
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ENTRY ID\tMETRIC\tDELTA\tSANDBOX\tSUBJECT\tSOURCE\tRECORDED AT")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n",
			e.EntryID, e.MetricKind, e.Delta, e.SandboxID, e.Subject, e.Source, e.RecordedAt.UTC().Format(time.RFC3339))
	}
	return w.Flush()
}
