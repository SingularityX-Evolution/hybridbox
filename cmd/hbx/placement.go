package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func runtimes(n protocol.Node, arch string, trusted bool) []string {
	return eligibleRuntimes(n, arch, trusted, false)
}
func eligibleRuntimes(n protocol.Node, arch string, trusted, volume bool) []string {
	var names []string
	for _, c := range n.Capabilities {
		if (!volume || c.BDS && protocol.VolumeRuntime(c.Runtime)) && c.Available && (c.NetworkIsolation || trusted) && (arch == "" || c.Arch == arch) && !slices.Contains(names, c.Runtime) {
			names = append(names, c.Runtime)
		}
	}
	return names
}

// Mirror the public portion of control's admission checks. Lease epoch and
// capacity are still authoritative on the server at submission time.
func placementReady(n protocol.Node, project string, now time.Time) bool {
	if n.Revoked || n.Role == protocol.NodeRoleEgressOnly || n.ComputeQuota != nil && *n.ComputeQuota == 0 {
		return false
	}
	if project != "" && n.Project != "" && project != n.Project {
		return false
	}
	const freshness = 30 * time.Second
	if now.Sub(n.LastSeen) > freshness || n.Status == nil || n.Status.Phase != "ready" {
		return false
	}
	if n.OwnerKind == "project" && (n.Limits == nil || n.AccessVerifiedAt.IsZero() || n.Status.CheckedAt.IsZero()) {
		return false
	}
	// Older personal nodes may not report a separate probe timestamp.
	checked := n.Status.CheckedAt
	return checked.IsZero() || (now.Sub(checked) <= freshness && !checked.After(now.Add(time.Second)))
}

func placementNode(ctx context.Context, c *client.Client, project, node, runtime, arch string, trusted, volume bool) (protocol.Node, error) {
	if node != "" {
		return resolveNode(ctx, c, node)
	}
	var catalog protocol.Catalog
	if err := c.Do(ctx, "GET", "/v1/catalog", nil, &catalog, ""); err != nil {
		return protocol.Node{}, err
	}
	var selected protocol.Node
	var choices []string
	now := time.Now()
	for _, n := range catalog.Nodes {
		if volume && n.OwnerKind != "project" {
			continue
		}
		if !placementReady(n, project, now) {
			continue
		}
		names := eligibleRuntimes(n, arch, trusted, volume)
		if len(names) == 0 || runtime != "" && !slices.Contains(names, runtime) {
			continue
		}
		selected = n
		choices = append(choices, fmt.Sprintf("%s (%s: %s)", n.Name, n.ID, strings.Join(names, ", ")))
	}
	if len(choices) == 0 {
		return selected, missing("no eligible online compute node; check hbx catalog or specify --node")
	}
	if len(choices) > 1 {
		return selected, usageError("choose --node from: " + strings.Join(choices, "; "))
	}
	return selected, nil
}

func advertised(n protocol.Node, id string) (protocol.Environment, error) {
	var choices []protocol.Environment
	var ids []string
	if n.Status != nil {
		for _, env := range n.Status.Environments {
			ids = append(ids, env.ID)
			if id == env.ID && id != "" {
				return env, nil
			}
			if id == "" || strings.TrimPrefix(env.ImageSHA256, "sha256:") == strings.TrimPrefix(id, "sha256:") {
				choices = append(choices, env)
			}
		}
	}
	if len(choices) == 0 {
		return protocol.Environment{}, missing("environment not found; check hbx catalog or pass --environment FILE")
	}
	if id == "" && len(choices) > 1 {
		var defaults []protocol.Environment
		for _, env := range choices {
			if env.ID == "debian-slim-"+env.Arch && (n.Status.Arch == "" || n.Status.Arch == env.Arch) {
				defaults = append(defaults, env)
			}
		}
		if len(defaults) == 1 {
			return defaults[0], nil
		}
	}
	if len(choices) > 1 {
		return protocol.Environment{}, usageError("choose --env-id from: " + strings.Join(ids, ", "))
	}
	return choices[0], nil
}

type waitOptions struct {
	wait, skip bool
	timeout    time.Duration
}

func bindWait(fs *flag.FlagSet, enabled bool) *waitOptions {
	w := new(waitOptions)
	fs.BoolVar(&w.wait, "wait", enabled, "wait for operation completion")
	fs.BoolVar(&w.skip, "no-wait", false, "return the submitted operation immediately")
	fs.DurationVar(&w.timeout, "ready-timeout", 5*time.Minute, "maximum wait for operation completion")
	return w
}
func (a *app) finishOperation(ctx context.Context, c *client.Client, op protocol.Operation, w *waitOptions) error {
	if w.wait && !w.skip {
		ctx, cancel := context.WithTimeout(ctx, w.timeout)
		defer cancel()
		result, err := pollOperation(ctx, c, op.ID)
		if result.ID != "" {
			op = result
		}
		if err != nil {
			_ = a.print(op)
			return fmt.Errorf("check hbx operations %s: %w", op.ID, err)
		}
	}
	return a.print(op)
}
func bindYes(fs *flag.FlagSet) *bool {
	yes := fs.Bool("yes", false, "confirm deletion without prompting")
	fs.BoolVar(yes, "y", false, "alias for --yes")
	return yes
}
func (a *app) canPrompt(yes bool) error {
	if !yes && !a.interactive() {
		return usageError("refusing to delete without --yes in non-interactive mode")
	}
	return nil
}
func (a *app) confirm(kind, name, id string) error {
	fmt.Fprintf(a.errout, "Delete %s %q (%s)? [y/N]: ", kind, name, id)
	line, err := bufio.NewReader(a.in).ReadString('\n')
	if err == nil {
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return nil
		}
	}
	return errors.New("deletion aborted")
}
