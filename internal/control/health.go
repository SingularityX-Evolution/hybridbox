package control

import (
	"context"
	"database/sql/driver"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

var errWriterUnavailable = errors.New("database writer connection is unavailable")

const healthTimeout = 5 * time.Second
const healthProbeTimeout = 2 * time.Second

// Health never sends a network operation on the pinned writer. Cancelling a
// PostgreSQL Ping can close its physical connection and release its writer lock.
// The cloud pool has a second slot; because the writer stays checked out, this
// probe necessarily uses a different physical connection. It cannot reconnect
// or replace the writer, and a healthy probe cannot conceal a lost writer.
// writerMu serializes only local checks with control transactions so temporary
// busy result buffers are not mistaken for invalid connections. Network probes
// never hold this mutex. A nil mutex is for isolated stores without transactions.
func (d *storeDB) Health(parent context.Context, writerMu *contextMutex) error {
	if !d.cloud() {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, healthTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	checkWriter := func() error {
		if writerMu != nil {
			if err := writerMu.LockContext(ctx); err != nil {
				return err
			}
			defer writerMu.Unlock()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return d.writerAvailable()
	}
	if err := checkWriter(); err != nil {
		return err
	}
	// Waiting for an in-flight control transaction consumes the total budget,
	// not the probe's separate network budget. Both remain bounded by the caller.
	probeCtx, stopProbe := context.WithTimeout(ctx, healthProbeTimeout)
	probe, probeErr := d.pool.Conn(probeCtx)
	if probeErr == nil {
		probeErr = probe.PingContext(probeCtx)
		probeErr = errors.Join(probeErr, probe.Close())
	}
	stopProbe()
	// A business connection may have failed while the independent probe was
	// running. In particular, pool connectivity says nothing about lock ownership.
	checkErr := checkWriter()
	return errors.Join(probeErr, checkErr, ctx.Err())
}

func (d *storeDB) writerAvailable() error {
	if d.conn == nil || d.pool == nil {
		return errWriterUnavailable
	}
	return d.conn.Raw(func(raw any) error {
		if validator, ok := raw.(driver.Validator); ok {
			if validator.IsValid() {
				return nil
			}
			return errWriterUnavailable
		}
		// pgx does not implement driver.Validator. IsClosed only reads the local
		// connection state; unlike Ping it cannot send or cancel database traffic.
		if pg, ok := raw.(*stdlib.Conn); ok && !pg.Conn().IsClosed() {
			return nil
		}
		return errWriterUnavailable
	})
}
