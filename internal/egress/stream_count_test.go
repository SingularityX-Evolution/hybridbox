package egress

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestStreamCountScopedAndReleased(t *testing.T) {
	ctx, count := WithStreamCount(t.Context())
	_, other := WithStreamCount(t.Context())
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	rejected := errors.New("end fixture")
	err := servePreparedStream(ctx, Config{}, a, func(context.Context, *Config) error {
		if count() != 1 || other() != 0 {
			t.Error("stream count not scoped to daemon")
		}
		return rejected
	})
	if err != rejected || count() != 0 {
		t.Fatal("leaked counter")
	}
}
