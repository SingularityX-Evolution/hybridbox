package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

var mcpPaths = map[string][2]string{
	"claude":      {".claude.json", ".mcp.json"},
	"cursor":      {".cursor/mcp.json", ".cursor/mcp.json"},
	"codex":       {".codex/config.toml", ".codex/config.toml"},
	"opencode":    {".config/opencode/opencode.json", "opencode.json"},
	"antigravity": {".gemini/antigravity/mcp_config.json", ""},
}

func (a *app) mcpInit(args []string) error {
	fs := a.flags("mcp init")
	project := fs.Bool("project", false, "use project-local client settings")
	path := fs.String("path", "", "override client settings path")
	dry := fs.Bool("dry-run", false, "show only the proposed server entry")
	bin := fs.String("hbx-bin", "", "override hbx executable")
	if err := parse(fs, args); err != nil {
		return err
	}
	target := fs.Arg(0)
	paths, ok := mcpPaths[target]
	if fs.NArg() != 1 || !ok {
		return usageError("hbx mcp init claude|cursor|codex|opencode|antigravity")
	}
	if *path == "" {
		if *project {
			if paths[1] == "" {
				return usageError("specify --path for project settings")
			}
			*path = paths[1]
		} else {
			home, err := os.UserHomeDir()
			if err != nil || !filepath.IsAbs(home) {
				return errors.New("absolute home directory required")
			}
			*path = filepath.Join(home, paths[0])
		}
	}
	targetPath, err := absoluteConfigPath(*path)
	if err != nil {
		return err
	}
	if err = checkPath(targetPath); err != nil {
		return err
	}
	if a.config != "" {
		configPath, err := absoluteConfigPath(a.readConfigPath())
		if err != nil {
			return err
		}
		if targetPath == configPath || runtime.GOOS == "windows" && strings.EqualFold(targetPath, configPath) {
			return usageError("MCP settings must be separate from login credentials")
		}
	}
	if *bin == "" {
		*bin = "hbx"
		if _, err := exec.LookPath("hbx"); err != nil {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			*bin = exe
		}
	}
	argv := []string{"mcp"}
	if a.explicitConfig {
		if err := checkPath(a.config); err != nil {
			return err
		}
		cfg, err := filepath.Abs(a.config)
		if err != nil {
			return err
		}
		argv = []string{"--config", cfg, "mcp"}
	}
	raw, err := client.ReadSettingsFile(targetPath)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entry := map[string]any{"command": *bin, "args": argv}
	key := "mcpServers"
	if target == "opencode" {
		key = "mcp"
		entry = map[string]any{"type": "local", "command": append([]string{*bin}, argv...), "enabled": true}
	}
	var data []byte
	if target == "codex" {
		key = "mcp_servers"
		data, err = mergeCodex(raw, *bin, argv)
	} else {
		root := map[string]json.RawMessage{}
		if exists && (json.Unmarshal(raw, &root) != nil || root == nil) {
			return errors.New("invalid MCP configuration JSON; file unchanged")
		}
		servers := map[string]json.RawMessage{}
		if b, ok := root[key]; ok && (json.Unmarshal(b, &servers) != nil || servers == nil) {
			return errors.New("expected MCP servers object; file unchanged")
		}
		current := map[string]json.RawMessage{}
		if b, ok := servers["hybridbox"]; ok && (json.Unmarshal(b, &current) != nil || current == nil) {
			return errors.New("invalid hybridbox entry; file unchanged")
		}
		for k, v := range entry {
			current[k], _ = json.Marshal(v)
		}
		servers["hybridbox"], _ = json.Marshal(current)
		root[key], _ = json.Marshal(servers)
		data, err = json.MarshalIndent(root, "", "  ")
		data = append(data, '\n')
	}
	if err != nil {
		return err
	}
	if !*dry {
		if err = checkPath(targetPath); err != nil {
			return err
		}
		latest, readErr := client.ReadSettingsFile(targetPath)
		if exists && (readErr != nil || !bytes.Equal(raw, latest)) || !exists && !errors.Is(readErr, os.ErrNotExist) {
			return errors.New("client settings changed during merge; retry")
		}
		if err = client.WriteSettingsFile(targetPath, data); err != nil {
			return err
		}
	}
	return a.print(map[string]any{"path": *path, "dry_run": *dry, "client": target, key + ".hybridbox": entry})
}

var codexHeader = regexp.MustCompile(`^\s*\[\s*mcp_servers\s*\.\s*hybridbox\s*\]\s*(#.*)?$`)
var codexValue = regexp.MustCompile(`^(\s*)(command|args)\s*=`)

// Edit only the two owned assignments. Decode both documents and verify
// the entire semantic result before accepting a textual edit. Refuse exotic
// layouts we cannot rewrite losslessly (e.g. an inline server table).
func mergeCodex(raw []byte, command string, args []string) ([]byte, error) {
	invalid := errors.New("invalid or unsupported Codex TOML layout; file unchanged")
	want := map[string]any{}
	if toml.Unmarshal(raw, &want) != nil {
		return nil, invalid
	}
	values := map[string]string{}
	for k, v := range map[string]any{"command": command, "args": args} {
		b, _ := json.Marshal(v)
		values[k] = string(b)
	}
	patch := "[mcp_servers.hybridbox]\ncommand = " + values["command"] + "\nargs = " + values["args"] + "\n"
	var expected map[string]any
	if toml.Unmarshal([]byte(patch), &expected) != nil {
		return nil, invalid
	}
	if _, ok := want["mcp_servers"]; !ok {
		want["mcp_servers"] = map[string]any{}
	}
	servers, ok := want["mcp_servers"].(map[string]any)
	if !ok {
		return nil, invalid
	}
	if _, ok := servers["hybridbox"]; !ok {
		servers["hybridbox"] = map[string]any{}
	}
	server, ok := servers["hybridbox"].(map[string]any)
	if !ok {
		return nil, invalid
	}
	for key, v := range expected["mcp_servers"].(map[string]any)["hybridbox"].(map[string]any) {
		server[key] = v
	}
	lines := strings.SplitAfter(string(raw), "\n")
	var out bytes.Buffer
	found, inside := false, false
	emitMissing := func() {
		for _, k := range []string{"command", "args"} {
			if v, ok := values[k]; ok {
				fmt.Fprintf(&out, "%s = %s\n", k, v)
			}
		}
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "[") {
			if inside {
				emitMissing()
				inside = false
			}
			if codexHeader.MatchString(trim) {
				if found {
					return nil, invalid
				}
				found = true
				inside = true
			}
		}
		if inside {
			if match := codexValue.FindStringSubmatch(line); match != nil {
				key := match[2]
				if _, ok := values[key]; !ok {
					return nil, invalid
				}
				fragment := line
				for {
					var tmp map[string]any
					if toml.Unmarshal([]byte(fragment), &tmp) == nil {
						break
					}
					i++
					if i >= len(lines) {
						return nil, invalid
					}
					fragment += lines[i]
				}
				fmt.Fprintf(&out, "%s%s = %s", match[1], key, values[key])
				for _, comment := range tomlComments(fragment) {
					fmt.Fprintf(&out, " %s\n", comment)
				}
				if !strings.HasSuffix(out.String(), "\n") {
					out.WriteByte('\n')
				}
				delete(values, key)
				continue
			}
		}
		out.WriteString(line)
	}
	if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
		out.WriteByte('\n')
	}
	if !found {
		out.WriteString(patch)
	} else if inside {
		emitMissing()
	}
	var got map[string]any
	if toml.Unmarshal(out.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
		return nil, invalid
	}
	return out.Bytes(), nil
}

func tomlComments(s string) []string {
	var comments []string
	for _, line := range strings.Split(s, "\n") {
		var quote byte
		for i := 0; i < len(line); i++ {
			c := line[i]
			if quote != 0 {
				if quote == '"' && c == '\\' {
					i++
				} else if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			} else if c == '#' {
				comments = append(comments, line[i:])
				break
			}
		}
	}
	return comments
}
