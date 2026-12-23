//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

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
