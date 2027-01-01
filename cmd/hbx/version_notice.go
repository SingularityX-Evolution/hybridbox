package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
)

func (a *app) allowVersionNotice(command string) bool {
	mode, err := component.LocalMode(component.Mode(os.Getenv("HBX_UPDATE_MODE")), false, false)
	if err != nil || mode == component.Off || !enableNotices || a.quiet || a.json || component.Version(version) == component.Unknown ||
		truth(os.Getenv("HBX_NO_UPDATE_CHECK")) || !isTerminal(a.errout) || !isTerminal(a.out) {
		return false
	}
	if in, ok := a.in.(*os.File); ok && !isTerminal(in) {
		return false
	}
	switch command {
	case "self-test", "update", "completion", "__complete", "mcp", "terminal", "port-forward", "ssh", "ssh-config", "ssh-proxy", "exec", "connect",
		"daemon", "version", "help", "control", "node", "agent", "dev-idp", "bds":
		return false
	}
	return true
}

// A trusted origin may recommend a different version than the public release.
// Keep the old release check for unconfigured and pre-negotiation controls.
func (a *app) versionNotice(parent context.Context, command string) func() {
	noop := func() {}
	if !a.allowVersionNotice(command) {
		return noop
	}
	reader := *a
	// Do not start unsolicited checks against a checkout-local fallback.
	reader.homeOnly = true
	cfg, err := reader.loadConfig()
	if err != nil {
		return a.updateNotice(parent, command)
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return noop
	}
	key := sha256.Sum256([]byte(cfg.URL + "\x00cli"))
	path := filepath.Join(home, ".hbx", fmt.Sprintf("discovery-%x.json", key[:12]))
	if checkPath(path) != nil {
		return noop
	}
	type probeCache struct {
		Checked time.Time `json:"checked"`
		Channel string    `json:"channel"`
	}
	var cached probeCache
	if raw, err := client.ReadPrivateFile(path, 4096); err == nil && json.Unmarshal(raw, &cached) == nil && time.Since(cached.Checked) >= 0 && time.Since(cached.Checked) < 24*time.Hour {
		if cached.Channel == "" {
			return a.updateNotice(parent, command)
		}
		return noop
	}
	// Discovery is public. Never send account or device credentials for notices.
	c, err := client.NewCLI(client.Config{URL: cfg.URL, CAFile: cfg.CAFile, SystemRoots: cfg.SystemRoots}, version)
	if err != nil {
		return noop
	}
	ctx, cancel := context.WithTimeout(parent, 260*time.Millisecond)
	done := make(chan *component.Policy, 1)
	go func() {
		defer c.Close()
		policy, err := c.UpdatePolicy(ctx)
		if err == nil {
			done <- policy
		}
		close(done)
	}()
	return func() {
		defer cancel()
		// A long command can finish after the probe deadline. Preserve a
		// response already delivered before the timeout in that case.
		var p *component.Policy
		var ok bool
		select {
		case p, ok = <-done:
		case <-ctx.Done():
			select {
			case p, ok = <-done:
			default:
				return
			}
		}
		if !ok {
			return
		}
		// Remember support separately from the per-channel notification.
		cached = probeCache{Checked: time.Now()}
		if p != nil {
			cached.Channel = p.Channel
		}
		b, _ := json.Marshal(cached)
		if client.EnsurePrivateDir(filepath.Dir(path)) == nil && checkPath(path) == nil {
			_ = client.WritePrivateFile(path, b)
		}
		if p == nil {
			if parent.Err() == nil {
				a.updateNotice(parent, command)()
			}
			return
		}
		a.showRecommendation(cfg.URL, p)
	}
}

func (a *app) showRecommendation(origin string, p *component.Policy) {
	if p.Validate() != nil {
		return
	}
	summary := p.Assess(component.Status{Role: "cli", OS: runtime.GOOS, Arch: runtime.GOARCH, Build: component.Build{Version: version, ProtocolMin: 1, ProtocolMax: 1}}, time.Now())
	if summary.State == "current" || summary.State == component.Unknown || summary.Recommended == "" {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return
	}
	key := sha256.Sum256([]byte(origin + "\x00" + p.Channel + "\x00cli"))
	path := filepath.Join(home, ".hbx", fmt.Sprintf("recommend-%x.json", key[:12]))
	if checkPath(path) != nil {
		return
	}
	var cached notice
	if b, err := client.ReadPrivateFile(path, 4096); err == nil && json.Unmarshal(b, &cached) == nil && cached.Latest == summary.Recommended {
		if d := time.Since(cached.Checked); d >= 0 && d < 24*time.Hour {
			return
		}
	}
	b, _ := json.Marshal(notice{Checked: time.Now(), Latest: summary.Recommended})
	if client.EnsurePrivateDir(filepath.Dir(path)) == nil && checkPath(path) == nil {
		_ = client.WritePrivateFile(path, b)
	}
	label := "Recommended update"
	switch summary.State {
	case "security":
		label = "Security update"
	case "compatibility":
		label = "Compatibility advisory"
	}
	deadline := ""
	if summary.DrainDeadline != "" {
		deadline = " (advisory deadline " + summary.DrainDeadline + ")"
	}
	fmt.Fprintf(a.errout, "%s: hbx %s → %s%s. Run hbx update --check.\n", label, version, summary.Recommended, deadline)
}
