package main

import (
	"context"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
)

// Keep optional telemetry outside Daemon.Run and its heartbeat deadline.
func (a *app) runObservedDaemon(parent context.Context, args []string) error {
	setting := component.Mode(os.Getenv("HBX_UPDATE_MODE"))
	mode, err := component.LocalMode(setting, false, false)
	if err != nil {
		return usageError(err.Error())
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ctx, streams := egress.WithStreamCount(ctx)
	a.observeRegistration = func(c *client.Client, cfg client.Config) {
		if mode == component.Off {
			return
		}
		// A user login never implies project delegation.
		if setting == "" && cfg.NodeID != "" && truth(os.Getenv("HBX_DELEGATE_UPDATES")) {
			mode = component.Security
		}
		digest := component.PinExecutable()
		go digest()
		observeDaemon(ctx, c, cfg, mode, streams, component.RuntimeBuild(version, "proxy_public_web", "component_status_v1"), digest)
	}
	defer func() { a.observeRegistration = nil }()
	return runDaemon(a, ctx, args)
}

func observeDaemon(ctx context.Context, c *client.Client, cfg client.Config, mode component.Mode, streams func() int, build component.Build, digest func() string) {
	reporter := new(client.Reporter)
	c.OnRegistration = func(u *url.URL, body any, epoch string) {
		req, ok := body.(egress.Registration)
		if !ok || epoch == "" {
			return
		}
		reporter.Try(ctx, cfg, func(ctx context.Context, background *client.Client) error {
			p, err := background.UpdatePolicy(ctx)
			if err != nil || p == nil || !p.ComponentStatusV1 {
				return err
			}
			session, err := strconv.ParseInt(epoch, 10, 64)
			if err != nil || session <= 0 {
				return err
			}
			var lease int64
			if cfg.NodeID != "" {
				lease, err = strconv.ParseInt(u.Query().Get("lease_epoch"), 10, 64)
				if err != nil {
					return err
				}
			}
			v := component.Status{Build: build, NodeID: req.NodeID, Role: "daemon", OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: digest(),
				InstanceID: req.InstanceID, LeaseEpoch: session, NodeLeaseEpoch: lease, ObservedAt: time.Now().UTC(), EffectiveMode: mode, ActiveStreams: streams()}
			return background.Do(ctx, "POST", "/v1/component-status", v, nil, "")
		})
	}
}
