package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *app) get(ctx context.Context, args []string) error {
	fs := a.flags("get")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || fs.Arg(0) == "" {
		return usageError("get requires one sandbox name or ID")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	// Read the VM and its original create receipt in one authorized snapshot.
	var cat protocol.Catalog
	if err = c.Do(ctx, "GET", "/v1/catalog", nil, &cat, ""); err != nil {
		return err
	}
	b, err := findSandbox(cat.Sandboxes, fs.Arg(0))
	if err != nil {
		return err
	}
	var created *time.Time
	for _, op := range cat.Operations {
		if op.SandboxID == b.ID && op.Action == "create" && !op.CreatedAt.IsZero() {
			created = &op.CreatedAt
			break
		}
	}
	mode, state := "disabled", "closed"
	if p := b.NetworkPolicy; p != nil {
		if p.AllowPublicInternet || len(p.L4Allowlist) > 0 {
			mode, state = "host", "configured"
		}
		if p.EgressMode != "" {
			mode = string(p.EgressMode)
		}
		if p.EgressMode == protocol.EgressModeCreator {
			state = "unknown"
			var dir egress.Directory
			if c.Do(ctx, "GET", "/v1/egress/nodes", nil, &dir, "") == nil {
				for _, n := range dir.Nodes {
					if n.NodeID == p.EgressNodeID && n.Status.State != "" {
						state = n.Status.State
					}
				}
			}
		}
	}
	b.ListeningPorts = protocol.SanitizeListeningPorts(b.ListeningPorts, b.NetworkPolicy)
	if a.json {
		return a.print(struct {
			protocol.Sandbox
			Created *time.Time `json:"created_at"`
			Mode    string     `json:"egress_mode"`
			Status  string     `json:"egress_status"`
		}{b, created, mode, state})
	}
	ports := []string{}
	for _, p := range b.ListeningPorts {
		ports = append(ports, fmt.Sprintf("%s:%d %s", p.Address, p.Port, p.Process))
	}
	when := "unknown"
	if created != nil {
		when = created.Format(time.RFC3339)
	}
	_, err = fmt.Fprintf(a.out, "ID: %s\nName: %s\nState: %s (%s)\nNode: %s\nRuntime: %s\nCPU: %d vCPU\nMemory: %d MiB\nDisk: %d GiB\nListening ports: %s\nEgress: %s (%s)\nCreated: %s\nUpdated: %s\n", b.ID, b.Name, b.Observed, b.Readiness, b.NodeID, b.Runtime, b.Resources.VCPU, b.Resources.MemoryMiB, b.Resources.DiskGiB, strings.Join(ports, ", "), mode, state, when, b.UpdatedAt.Format(time.RFC3339))
	return err
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func execEnvironment(path string, flags []string) (map[string]string, error) {
	env := map[string]string{}
	add := func(entry string, file bool) error {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || !envName.MatchString(k) || strings.ContainsRune(v, 0) {
			return usageError("invalid environment entry; expected KEY=VALUE")
		}
		if file {
			v = strings.TrimSpace(v)
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
		}
		env[k] = v
		return nil
	}
	if path != "" {
		if err := checkPath(path); err != nil {
			return nil, &cliError{2, err}
		}
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
			return nil, usageError("expected a regular --env-file up to 1 MiB")
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, &cliError{2, err}
		}
		defer f.Close()
		if current, err := f.Stat(); err != nil || !os.SameFile(st, current) {
			return nil, usageError("env file changed during open")
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := add(line, true); err != nil {
				return nil, err
			}
		}
		if scanner.Err() != nil {
			return nil, &cliError{2, errors.New("cannot read env file")}
		}
	}
	for _, entry := range flags {
		if err := add(entry, false); err != nil {
			return nil, err
		}
	}
	return env, nil
}
