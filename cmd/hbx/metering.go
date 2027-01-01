package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func runMeteringCommand(a *app, ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.meteringSummary(ctx, nil)
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, err := fmt.Fprintln(a.out, `hbx usage [--scope project|user|sandbox|org] [--scope-id ID] [--from RFC3339] [--to RFC3339]
hbx metering summary [--scope project|user|sandbox|org] [--scope-id ID] [--from RFC3339] [--to RFC3339]
hbx metering ledger [--subject SUB] [--sandbox ID] [--metric KIND] [--from RFC3339] [--to RFC3339] [--limit N] [--offset N]`+adjustHelp)
		return err
	case "summary":
		return a.meteringSummary(ctx, args[1:])
	case "ledger":
		return a.meteringLedger(ctx, args[1:])
	default:
		if strings.HasPrefix(args[0], "-") {
			return a.meteringSummary(ctx, args)
		}
		return usagef("unknown metering subcommand %q; see hbx metering help", args[0])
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
		return usageError("metering summary takes no positional arguments")
	}
	params := url.Values{}
	if *scope != "" {
		switch *scope {
		case "org", "project", "user", "sandbox":
			params.Set("scope", *scope)
		default:
			return usageError("--scope must be org, project, user or sandbox")
		}
	}
	if *scopeID != "" {
		params.Set("scope_id", *scopeID)
	}
	if *from != "" {
		if _, err := time.Parse(time.RFC3339Nano, *from); err != nil {
			return usageError("--from must use RFC3339 format")
		}
		params.Set("from", *from)
	}
	if *to != "" {
		if _, err := time.Parse(time.RFC3339Nano, *to); err != nil {
			return usageError("--to must use RFC3339 format")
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
		return usageError("metering ledger takes no positional arguments")
	}
	if *limit < 1 || *limit > 1000 {
		return usageError("--limit must be between 1 and 1000")
	}
	if *offset < 0 {
		return usageError("--offset must be non-negative")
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
			return usageError("--metric must be vcpu_seconds, memory_mib_seconds, relay_bytes, storage_mib_seconds or gpu_seconds")
		}
		params.Set("metric_kind", *metric)
	}
	if *from != "" {
		if _, err := time.Parse(time.RFC3339Nano, *from); err != nil {
			return usageError("--from must use RFC3339 format")
		}
		params.Set("from", *from)
	}
	if *to != "" {
		if _, err := time.Parse(time.RFC3339Nano, *to); err != nil {
			return usageError("--to must use RFC3339 format")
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

func validCLIMetric(m string) bool {
	switch protocol.MetricKind(m) {
	case protocol.MetricVCPUSeconds, protocol.MetricMemoryMiBSeconds, protocol.MetricRelayBytes, protocol.MetricGPUSeconds, protocol.MetricStorageMiBSeconds:
		return true
	default:
		return false
	}
}

func (a *app) printMeteringSummary(s protocol.MeteringSummary) error {
	w := newTabWriter(a.out)
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintf(w, "SCOPE\t%s\n", cellOrDash(s.Scope))
	fmt.Fprintf(w, "SCOPE ID\t%s\n", cellOrDash(s.ScopeID))
	if !s.From.IsZero() {
		fmt.Fprintf(w, "FROM\t%s\n", s.From.UTC().Format(time.RFC3339))
	}
	if !s.To.IsZero() {
		fmt.Fprintf(w, "TO\t%s\n", s.To.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "VCPU SECONDS\t%d\n", s.CPUSeconds)
	fmt.Fprintf(w, "CPU HOURS\t%s\n", cellOrDash(s.CPUHoursDisplay))
	fmt.Fprintf(w, "MEMORY MIB SECONDS\t%d\n", s.MemoryMiBSeconds)
	fmt.Fprintf(w, "MEMORY GB HOURS\t%s\n", cellOrDash(s.MemoryGBHoursDisplay))
	if s.StorageMiBSeconds != 0 {
		fmt.Fprintf(w, "STORAGE MIB SECONDS\t%d\n", s.StorageMiBSeconds)
	}
	fmt.Fprintf(w, "GPU SECONDS\t%d\n", s.GPUSeconds)
	fmt.Fprintf(w, "GPU HOURS\t%s\n", cellOrDash(s.GPUHoursDisplay))
	fmt.Fprintf(w, "RELAY BYTES\t%d\n", s.RelayBytes)
	fmt.Fprintf(w, "NEGATIVE BALANCE\t%t\n", s.NegativeBalance)
	return w.Flush()
}

func (a *app) printMeteringLedger(entries []protocol.MeteringLedgerEntry) error {
	if len(entries) == 0 {
		_, err := fmt.Fprintln(a.out, "No metering ledger entries found for the selected filters. Run `hbx usage` for summary totals.")
		return err
	}
	w := newTabWriter(a.out)
	fmt.Fprintln(w, "ENTRY ID\tMETRIC\tDELTA\tSANDBOX\tSUBJECT\tSOURCE\tRECORDED AT")
	for _, e := range entries {
		recorded := "-"
		if !e.RecordedAt.IsZero() {
			recorded = e.RecordedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n",
			cellOrDash(e.EntryID), cellOrDash(string(e.MetricKind)), e.Delta, cellOrDash(e.SandboxID), cellOrDash(e.Subject), cellOrDash(e.Source), recorded)
	}
	return w.Flush()
}
