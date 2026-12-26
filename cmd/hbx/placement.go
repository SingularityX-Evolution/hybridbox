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
	var names []string
	for _, c := range n.Capabilities {
		if c.Available && (c.NetworkIsolation || trusted) && (arch == "" || c.Arch == arch) && !slices.Contains(names, c.Runtime) {
			names = append(names, c.Runtime)
		}
	}
	return names
}
func placementNode(ctx context.Context, c *client.Client, project, node, runtime string, trusted bool) (protocol.Node, error) {
	if node != "" {
		return resolveNode(ctx, c, node)
	}
	var catalog protocol.Catalog
	if err := c.Do(ctx, "GET", "/v1/catalog", nil, &catalog, ""); err != nil {
		return protocol.Node{}, err
	}
	var selected protocol.Node
	var choices []string
	for _, n := range catalog.Nodes {
		if n.Revoked || n.Role == protocol.NodeRoleEgressOnly || n.ComputeQuota != nil && *n.ComputeQuota == 0 || time.Since(n.LastSeen) > 30*time.Second || n.Status == nil || n.Status.Phase != "ready" || project != "" && n.Project != "" && project != n.Project {
			continue
		}
		names := runtimes(n, "", trusted)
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
