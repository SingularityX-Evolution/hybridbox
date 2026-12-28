package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// MCP hosts may launch in an untrusted checkout. Only accept project-local
// credentials for stdio servers when the operator opts in explicitly.
func (a *app) configPaths() []string {
	paths := []string{a.config}
	if a.implicitConfig {
		if !a.homeOnly {
			paths = append(paths, defaultConfig, ".sbx/client.json")
		}
		if filepath.IsAbs(a.config) {
			paths = append(paths, filepath.Join(filepath.Dir(filepath.Dir(a.config)), ".sbx", "client.json"))
		}
	}
	return paths
}
func (a *app) readConfigPath() string {
	for _, path := range a.configPaths() {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return path
		}
	}
	return a.config
}

// Reject traversal and drive-relative paths before Abs can erase them.
// Bare filenames and explicit ./ prefixes resolve to the current directory.
func absoluteConfigPath(raw string) (string, error) {
	if raw == "" {
		return "", usageError("empty configuration path")
	}
	if len(raw) >= 2 && raw[1] == ':' && (len(raw) == 2 || raw[2] != '/' && raw[2] != '\\') {
		return "", usageError("drive-relative configuration path")
	}
	for _, part := range strings.FieldsFunc(raw, func(c rune) bool { return c == '/' || c == '\\' }) {
		if part == ".." {
			return "", usageError("parent traversal in configuration path")
		}
	}
	if runtime.GOOS == "windows" && strings.Contains(raw[len(filepath.VolumeName(raw)):], ":") {
		return "", usageError("invalid Windows configuration path")
	}
	return filepath.Abs(raw)
}

// Check parents before creating files. Allow macOS's system root aliases.
func checkPath(path string) error {
	if path == "" {
		return errors.New("an absolute user home directory or explicit config path is required")
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return errors.New("parent traversal in private path")
		}
	}
	for p := filepath.Clean(path); p != filepath.Dir(p); p = filepath.Dir(p) {
		if runtime.GOOS == "darwin" && (p == "/tmp" || p == "/var" || p == "/etc") {
			continue
		}
		st, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing symlink in private path")
		}
		if p == filepath.Clean(path) && !st.Mode().IsRegular() {
			return errors.New("expected regular file")
		}
	}
	return nil
}
func (a *app) loadConfig() (client.Config, error) {
	path := a.readConfigPath()
	if err := checkPath(path); err != nil {
		return client.Config{}, &cliError{3, err}
	}
	cfg, err := client.Load(path)
	if err != nil {
		return cfg, &cliError{3, err}
	}
	a.loadedPath = path
	return cfg, nil
}
func (a *app) whoami(ctx context.Context, args []string) error {
	fs := a.flags("whoami")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError("whoami takes no arguments")
	}
	c, cfg, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	var id protocol.IdentityInfo
	if err = c.Do(ctx, "GET", "/v1/identity", nil, &id, ""); err != nil {
		return err
	}
	if id.Subject == "" {
		return &cliError{3, errors.New("missing authenticated identity")}
	}
	result := map[string]string{"subject": id.Subject, "role": id.Role, "project_id": id.Project, "organization_id": id.OrgID, "control_url": cfg.URL, "config": a.loadedPath}
	for _, m := range id.Projects {
		if m.Subject == id.Subject && m.Email != "" {
			result["email"] = m.Email
			break
		}
	}
	if a.json {
		return a.print(result)
	}
	for _, key := range []string{"subject", "email", "role", "organization_id", "project_id", "control_url", "config"} {
		if v := result[key]; v != "" {
			fmt.Fprintf(a.out, "%-16s %s\n", key, v)
		}
	}
	return nil
}
func (a *app) logout(args []string) error {
	fs := a.flags("logout")
	all := fs.Bool("all", false, "remove all default user logins")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError("logout takes no arguments")
	}
	paths := []string{a.readConfigPath()}
	if *all {
		paths = a.configPaths()
	}
	for _, p := range paths {
		if err := checkPath(p); err != nil {
			return err
		}
		cfg, err := client.Load(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if cfg.NodeID != "" || cfg.KeyFile != "" || cfg.Token == "" {
			return errors.New("refusing to remove a non-user configuration")
		}
		if err = os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if a.json {
		return a.print(map[string]bool{"logged_out": true})
	}
	fmt.Fprintln(a.out, "Logged out locally.")
	return nil
}

func (a *app) project(ctx context.Context, args []string) error {
	fs := a.flags("project")
	if err := parse(fs, args); err != nil {
		return err
	}
	list := fs.Arg(0) == "list" || fs.Arg(0) == "ls"
	if !(list && fs.NArg() == 1 || fs.Arg(0) == "use" && fs.NArg() == 2 && fs.Arg(1) != "") {
		return usageError("hbx project list|ls or hbx project use ID_OR_NAME")
	}
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if cfg.Token == "" || cfg.KeyFile != "" {
		return &cliError{3, errors.New("project requires a user login")}
	}
	current := cfg.Project
	cfg.Project = ""
	c, err := client.NewCLI(cfg, version)
	if err != nil {
		return err
	}
	defer c.Close()
	var projects []protocol.Project
	if err = c.Do(ctx, "GET", "/v1/projects", nil, &projects, ""); err != nil {
		return err
	}
	type row struct {
		protocol.Project
		Current bool `json:"current"`
	}
	rows := []row{}
	var matches []protocol.Project
	for _, p := range projects {
		if p.Disabled {
			continue
		}
		rows = append(rows, row{p, p.ID == current})
		if p.ID == fs.Arg(1) {
			matches = []protocol.Project{p}
			break
		}
		if p.Name == fs.Arg(1) {
			matches = append(matches, p)
		}
	}
	if list {
		if a.json {
			return a.print(rows)
		}
		for _, p := range rows {
			mark := " "
			if p.Current {
				mark = "*"
			}
			fmt.Fprintf(a.out, "%s %s\t%s\t%s\n", mark, p.ID, p.Name, p.OrgID)
		}
		return nil
	}
	if len(matches) == 0 {
		return missing("project not found or not accessible")
	}
	if len(matches) > 1 {
		return usageError("ambiguous project name; use project ID")
	}
	cfg.Project = matches[0].ID
	return a.selectProject(ctx, cfg)
}

func (a *app) selectProject(ctx context.Context, cfg client.Config) error {
	c, err := client.NewCLI(cfg, version)
	if err != nil {
		return err
	}
	defer c.Close()
	var id protocol.IdentityInfo
	if err = c.Do(ctx, "GET", "/v1/identity", nil, &id, ""); err != nil {
		return err
	}
	if id.Project != cfg.Project || id.Subject == "" || id.OrgID == "" {
		return errors.New("control did not confirm project selection")
	}
	cfg.OrgID = id.OrgID
	if err = checkPath(a.loadedPath); err != nil {
		return err
	}
	if err = client.Save(a.loadedPath, cfg); err != nil {
		return err
	}
	if a.json {
		return a.print(id)
	}
	fmt.Fprintf(a.out, "Active project %s (organization %s)\n", id.Project, id.OrgID)
	return nil
}
