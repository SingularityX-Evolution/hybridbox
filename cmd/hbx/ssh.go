package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *app) sshCommand(ctx context.Context, cmd string, args []string) error {
	if cmd == "ssh-proxy" {
		return a.sshProxy(ctx, args)
	}
	if cmd == "ssh-config" {
		return a.sshConfig(ctx, args, false)
	}
	if len(args) > 0 {
		switch args[0] {
		case "config":
			return a.sshConfig(ctx, args[1:], false)
		case "key":
			return a.sshKeys(ctx, args[1:])
		}
	}
	return a.sshConfig(ctx, args, true)
}

func readSSHPublic(r io.Reader) (string, error) {
	raw, e := io.ReadAll(io.LimitReader(r, 8195))
	if e != nil {
		return "", e
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	k, _, e := protocol.CanonicalSSHKey(s)
	return k, e
}

func collectSSHPublic(path string, all bool) ([]string, error) {
	paths := []string{path}
	if path == "" {
		home, e := os.UserHomeDir()
		if e != nil {
			return nil, e
		}
		dir := filepath.Join(home, ".ssh")
		entries, e := os.ReadDir(dir)
		if e != nil {
			return nil, e
		}
		paths = nil
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".pub") && !strings.HasSuffix(entry.Name(), "-cert.pub") && entry.Type().IsRegular() {
				paths = append(paths, filepath.Join(dir, entry.Name()))
			}
		}
	}
	seen := map[string]bool{}
	var keys []string
	for _, p := range paths {
		st, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		if !st.Mode().IsRegular() || st.Size() > 8194 {
			return nil, errors.New("expected a regular public key file")
		}
		f, e := os.Open(p)
		if e != nil {
			return nil, e
		}
		k, e := readSSHPublic(f)
		f.Close()
		if e != nil {
			if path != "" {
				return nil, e
			}
			continue
		}
		if !seen[k] {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	if len(keys) == 0 || len(keys) > 8 || len(keys) > 1 && !all {
		return nil, errors.New("select an Ed25519 public key with --key PATH or up to eight with --all")
	}
	return keys, nil
}

func (a *app) confirmSSHAction(yes bool, what string) error {
	if yes {
		return nil
	}
	if a.json {
		return errors.New("explicit --yes required")
	}
	fmt.Fprintf(a.errout, "%s [y/N] ", what)
	line, _ := bufio.NewReader(io.LimitReader(a.in, 32)).ReadString('\n')
	if !strings.EqualFold(strings.TrimSpace(line), "y") {
		return errors.New("cancelled")
	}
	return nil
}

func (a *app) sshKeys(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("expected ssh key add, list or remove")
	}
	fs := a.flags("ssh key " + args[0])
	var all, stdin, yes, users bool
	var path, id, fp string
	var wait time.Duration
	switch args[0] {
	case "add":
		fs.StringVar(&path, "key", "", "public key file")
		fs.BoolVar(&all, "all", false, "all local Ed25519 public keys")
		fs.BoolVar(&stdin, "stdin", false, "one public key from stdin")
		fs.DurationVar(&wait, "wait", 15*time.Second, "projection timeout (zero returns immediately)")
		fs.BoolVar(&yes, "yes", false, "confirm --all")
	case "list":
		fs.BoolVar(&users, "all-users", false, "list all users' fingerprints as manager")
	case "remove":
		fs.StringVar(&id, "id", "", "key ID")
		fs.StringVar(&fp, "fingerprint", "", "own key fingerprint")
		fs.BoolVar(&yes, "yes", false, "confirm removal")
	default:
		return errors.New("unknown ssh key operation")
	}
	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 1 || wait < 0 || all && stdin || path != "" && (all || stdin) || args[0] == "remove" && ((id == "") == (fp == "")) {
		return errors.New("specify a sandbox and one key selector")
	}
	var keys []string
	if args[0] == "add" {
		if stdin {
			k, e := readSSHPublic(a.in)
			if e != nil {
				return e
			}
			keys = []string{k}
		} else {
			var e error
			keys, e = collectSSHPublic(path, all)
			if e != nil {
				return e
			}
		}
		if all {
			var fps []string
			for _, k := range keys {
				_, fingerprint, _ := protocol.CanonicalSSHKey(k)
				fps = append(fps, fingerprint)
			}
			if e := a.confirmSSHAction(yes, "Add "+strings.Join(fps, ", ")+" to "+fs.Arg(0)+"?"); e != nil {
				return e
			}
		}
	}
	c, _, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	sb, e := resolveSandbox(ctx, c, fs.Arg(0))
	if e != nil {
		return e
	}
	url := "/v1/sandboxes/" + sb.ID + "/ssh/keys"
	if users {
		url += "?scope=all"
	}
	var list protocol.SSHKeyList
	if e = c.Do(ctx, "GET", url, nil, &list, ""); e != nil {
		return e
	}
	switch args[0] {
	case "remove":
		if fp != "" {
			for _, k := range list.Keys {
				if k.Fingerprint == fp {
					id = k.ID
					break
				}
			}
		}
		if !protocol.ValidID(id) {
			return errors.New("matching key ID required")
		}
		if e = a.confirmSSHAction(yes, "Remove "+id+" from "+sb.ID+" and disconnect its subject?"); e != nil {
			return e
		}
		list = protocol.SSHKeyList{}
		if e = c.Do(ctx, "POST", url+"/remove", protocol.SSHRemove{KeyID: id}, &list, ""); e != nil {
			return e
		}
	case "add":
		add := protocol.SSHAdd{Keys: keys, ExpectedRevision: list.Revision}
		list = protocol.SSHKeyList{}
		if e = c.Do(ctx, "POST", url, add, &list, ""); e != nil {
			return e
		}
		if wait > 0 {
			sub, cancel := context.WithTimeout(ctx, wait)
			defer cancel()
			rev := list.Revision
			if list.AppliedRevision != rev {
				a.waitProgress("syncing to node (revision %d)", rev)
			}
			// Check the event-driven path early, then resume the usual cadence.
			delay := 100 * time.Millisecond
			for list.AppliedRevision != rev {
				select {
				case <-sub.Done():
					return fmt.Errorf("key revision %d saved, projection pending: %w", rev, sub.Err())
				case <-time.After(delay):
					delay = 350 * time.Millisecond
				}
				list = protocol.SSHKeyList{}
				if e = c.Do(sub, "GET", url, nil, &list, ""); e != nil {
					return fmt.Errorf("key saved, checking projection: %w", e)
				}
				if list.Revision != rev {
					return errors.New("key revision changed while waiting, check ssh key list")
				}
			}
			a.waitProgress("applied revision %d", rev)
		}
	}
	return a.print(list)
}
