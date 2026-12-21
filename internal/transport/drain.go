package transport

import (
	"context"
	"reflect"
)

// DrainTCP waits until any closed userspace TCP connections on an active client
// have transmitted their FIN and received peer acknowledgement before Close
// tears down the in-process netstack, WireGuard engine, and DERP connection.
//
// Precondition: DrainTCP must be called before Close.
func (c *Client) DrainTCP(ctx context.Context) error {
	if c == nil || c.tail == nil {
		return nil
	}
	// tailcat@v0.7.0's (*Client).DrainTCP assumes the private backend pointer lb
	// is initialized and dereferences c.lb.ns directly. Check lb via reflect so
	// unused clients return safely without mutating tailcat state. This guard is
	// verified by TestTransportClientDrainTCPSafeOnNilAndUnusedClient and must be
	// re-checked whenever upgrading github.com/tailscale/tailcat.
	if lb := reflect.ValueOf(c.tail).Elem().FieldByName("lb"); lb.IsValid() && lb.Kind() == reflect.Pointer && lb.IsNil() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return c.tail.DrainTCP(ctx)
}
