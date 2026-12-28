package client

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
)

// NewCLI scopes the advisory headers to the client's validated HTTPS origin.
// Do accepts only control paths and the transport never follows redirects.
func NewCLI(cfg Config, version string) (*Client, error) {
	c, err := New(cfg)
	if err == nil {
		c.cliVersion = component.Version(version)
	}
	return c, err
}

func (c *Client) UpdatePolicy(ctx context.Context) (*component.Policy, error) {
	var d struct {
		Updates *component.Policy `json:"updates"`
	}
	if err := c.Do(ctx, "GET", "/v1/discovery?updates=1", nil, &d, ""); err != nil {
		return nil, err
	}
	if d.Updates == nil {
		return nil, nil
	}
	if err := d.Updates.Validate(); err != nil {
		return nil, errors.New("invalid discovery update policy")
	}
	return d.Updates, nil
}

// Reporter admits at most one background attempt. A busy or backed-off
// reporter discards triggers, with no queue shared with authorization traffic.
type Reporter struct {
	busy     atomic.Bool
	next     time.Time
	failures int
}

func (r *Reporter) Try(parent context.Context, cfg Config, send func(context.Context, *Client) error) {
	if !r.busy.CompareAndSwap(false, true) {
		return
	}
	if time.Now().Before(r.next) || parent.Err() != nil {
		r.busy.Store(false)
		return
	}
	go func() {
		defer r.busy.Store(false)
		// Independent TLS connection pool and deadline, including discovery.
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		c, err := New(cfg)
		if err == nil {
			defer c.Close()
			err = send(ctx, c)
		}
		delay := 45 * time.Second
		if err != nil {
			r.failures = min(r.failures+1, 4)
			delay = min(30*time.Second<<r.failures, 5*time.Minute)
		} else {
			r.failures = 0
		}
		r.next = time.Now().Add(delay)
	}()
}
