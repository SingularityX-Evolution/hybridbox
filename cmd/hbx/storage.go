package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func parseStorageMount(v string, writable bool) (protocol.Mount, error) {
	if id, target, ok := strings.Cut(v, "="); ok {
		return protocol.Mount{Dataset: id, Target: target, Required: true, ReadOnly: !writable}, nil
	}
	parts := strings.Split(v, ":")
	m := protocol.Mount{Dataset: parts[0], Target: "/data/" + parts[0], Required: true}
	parts = parts[1:]
	if len(parts) > 0 && strings.HasPrefix(parts[0], "/") {
		m.Target = parts[0]
		parts = parts[1:]
	}
	if len(parts) > 0 && (parts[0] == "ro" || parts[0] == "rw") {
		m.ReadOnly = parts[0] == "ro"
		parts = parts[1:]
	}
	if len(parts) > 0 && parts[0] == "optional" {
		m.Required = false
		parts = parts[1:]
	}
	if len(parts) != 0 || !protocol.ValidID(m.Dataset) || protocol.ValidateStorageMountTarget(m.Target) != nil {
		return m, usageError("use --mount ID[:/data/name][:ro|:rw][:optional]")
	}
	return m, nil
}

// Preserve the global login --config FILE on either side of the command.
// Only key=value after storage create belongs to the plugin.
func storageConfigOption(rest, args []string, i int, value string, inline bool) bool {
	if len(rest) < 2 || rest[0] != "storage" {
		return false
	}
	verb := rest[1]
	if verb == "profile" && len(rest) > 2 {
		verb = rest[2]
	}
	if verb != "create" && verb != "add" {
		return false
	}
	if !inline && i+1 < len(args) {
		value = args[i+1]
	}
	return strings.Contains(value, "=")
}

func storageUsage() error {
	return usageError("use hbx storage plugins, create, ls, get or rm. Supply credentials via --secret-file KEY=FILE, --credentials-file FILE or --from-json - only")
}

func storageParse(fs *flag.FlagSet, args []string) error {
	if err := parse(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return storageUsage()
	}
	return nil
}

func (a *app) storage(ctx context.Context, args []string) error {
	secrets := len(args) > 0 && args[0] == "secret"
	if secrets || len(args) > 0 && args[0] == "profile" {
		args = args[1:]
	}
	if len(args) == 0 {
		return storageUsage()
	}
	verb, args := args[0], args[1:]
	switch verb {
	case "plugins", "catalog":
		if !secrets {
			return a.storagePlugins(ctx, args)
		}
		return storageUsage()
	case "add", "create", "register", "rotate":
		return a.storageWrite(ctx, verb, args, secrets)
	case "list", "ls", "get", "delete", "rm":
	default:
		return storageUsage()
	}
	fs := a.flags("storage " + verb)
	driver := fs.String("driver", "", "filter by driver")
	yes := bindYes(fs)
	if err := storageParse(fs, args); err != nil {
		return err
	}
	list := verb == "ls" || verb == "list"
	if list && fs.NArg() != 0 || !list && (fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) || *driver != "") ||
		secrets && !list && verb != "get" {
		return storageUsage()
	}
	if verb == "rm" && !*yes {
		if err := a.canPrompt(*yes); err != nil {
			return err
		}
		if err := a.confirm("storage profile", fs.Arg(0), fs.Arg(0)); err != nil {
			return err
		}
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	path := "/v1/storage-profiles"
	if secrets {
		path = "/v1/storage-secrets"
	}
	if list {
		if secrets {
			var rows []protocol.StorageSecret
			if err := c.Do(ctx, "GET", path, nil, &rows, ""); err != nil {
				return err
			}
			out := []protocol.StorageSecret{}
			for _, v := range rows {
				if *driver == "" || *driver == v.Driver {
					out = append(out, v)
				}
			}
			return a.print(out)
		}
		var rows []protocol.StorageProfile
		if err := c.Do(ctx, "GET", path, nil, &rows, ""); err != nil {
			return err
		}
		out := []protocol.StorageProfile{}
		for _, v := range rows {
			if *driver == "" || *driver == v.Driver {
				out = append(out, v)
			}
		}
		return a.print(out)
	}
	method := "GET"
	var result any = &protocol.StorageProfile{}
	if secrets {
		result = &protocol.StorageSecret{}
	}
	if verb == "rm" || verb == "delete" {
		method = "DELETE"
		result = &struct {
			ID    string `json:"id"`
			State string `json:"state"`
		}{}
	}
	if err := c.Do(ctx, method, path+"/"+fs.Arg(0), nil, result, ""); err != nil {
		return err
	}
	return a.print(result)
}

func (a *app) storagePlugins(ctx context.Context, args []string) error {
	fs := a.flags("storage plugins")
	offline := fs.Bool("offline", false, "show the bundled catalog without contacting control")
	if err := storageParse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return storageUsage()
	}
	result := struct {
		protocol.StoragePluginCatalog
		Offline bool `json:"offline,omitempty"`
		Spec    any  `json:"spec,omitempty"`
	}{StoragePluginCatalog: protocol.StoragePlugins(false), Offline: *offline}
	if !*offline {
		c, _, err := a.open()
		if err != nil {
			return err
		}
		defer c.Close()
		var live protocol.StoragePluginCatalog
		if err := c.Do(ctx, "GET", "/v1/storage-plugins", nil, &live, ""); err != nil {
			return err
		}
		result.ManagedCredentialsSupported = live.ManagedCredentialsSupported
	}
	if fs.NArg() == 1 {
		p, ok := protocol.LookupStoragePlugin(fs.Arg(0))
		if !ok {
			return usageError("unknown storage plugin")
		}
		result.Plugins = []protocol.StoragePlugin{p}
		if p.Instantiable {
			cfg := map[string]string{}
			cred := map[string]string{}
			for _, f := range p.ConfigFields {
				if f.Required {
					cfg[f.Key] = f.Placeholder
				}
			}
			for _, f := range p.SecretFields {
				if f.Required || f.Key == "known_hosts" {
					cred[f.Key] = ""
				}
			}
			result.Spec = map[string]any{"driver": p.Driver, "name": "my-" + p.Driver, "config": cfg, "credentials": cred}
		}
	}
	return a.print(result)
}

func (a *app) storageInput(path string) ([]byte, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(a.in, protocol.MaxStorageRequest+1))
	} else {
		// Both JSON aliases can contain inline credentials. Check privacy
		// before reading any file, even when it turns out to be metadata.
		raw, err = client.ReadPrivateFile(path, protocol.MaxStorageRequest)
		if err != nil {
			return nil, usageError("use a private regular file (0600, no symlinks, at most 64 KiB) for --secret-file or JSON input, or use --from-json -")
		}
	}
	if err != nil || len(raw) == 0 || len(raw) > protocol.MaxStorageRequest || !utf8.Valid(raw) {
		clear(raw)
		return nil, usageError("storage input must be nonempty UTF-8 of at most 64 KiB")
	}
	return raw, nil
}

// Rotation has no driver argument. Shared field names use the same input
// kind across drivers. Preserve multiline files byte for byte.
func storageFileValue(key string, raw []byte) (string, error) {
	for _, plugin := range protocol.StoragePlugins(false).Plugins {
		for _, field := range plugin.SecretFields {
			if field.Key != key {
				continue
			}
			value := string(raw)
			if field.InputKind == "password" {
				value = strings.TrimRight(value, "\r\n")
			}
			if strings.TrimSpace(value) == "" {
				return "", usageError("--secret-file requires a nonempty value")
			}
			return value, nil
		}
	}
	return "", storageUsage()
}

func (a *app) storageJSON(path string, out any) error {
	raw, err := a.storageInput(path)
	if err != nil {
		return err
	}
	defer clear(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		return usageError("invalid storage JSON. Supply one object via --from-json - or a file")
	}
	return nil
}

// Write-only fields are confined to command inputs. Responses always decode
// into protocol inventory types, even when the server returns extra fields.
type profileInput struct {
	protocol.StorageProfile
	Config      map[string]json.RawMessage `json:"config,omitempty"`
	SecretRefs  map[string]string          `json:"secret_refs,omitempty"`
	Credentials map[string]string          `json:"credentials,omitempty"`
}
type secretInput struct {
	protocol.StorageSecret
	Credentials map[string]string `json:"credentials,omitempty"`
}

func storageConfig(driver string, fields []string) (map[string]json.RawMessage, error) {
	plugin, ok := protocol.LookupStoragePlugin(driver)
	if !ok || !plugin.Instantiable {
		return nil, usageError("choose an available driver with hbx storage plugins")
	}
	out := map[string]json.RawMessage{}
	for _, arg := range fields {
		k, v, found := strings.Cut(arg, "=")
		if !found || v == "" || out[k] != nil {
			return nil, storageUsage()
		}
		for _, f := range plugin.ConfigFields {
			if f.Key != k {
				continue
			}
			var value any = v
			switch f.InputKind {
			case "url":
				u, err := url.Parse(v)
				if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
					return nil, storageUsage()
				}
			case "integer":
				n, err := strconv.Atoi(v)
				if err != nil {
					return nil, storageUsage()
				}
				value = n
			case "boolean":
				if v != "true" && v != "false" {
					return nil, storageUsage()
				}
				value = v == "true"
			}
			out[k], _ = json.Marshal(value)
		}
		if out[k] == nil {
			return nil, storageUsage()
		}
	}
	return out, nil
}

func (a *app) storageWrite(ctx context.Context, verb string, args []string, secret bool) error {
	fs := a.flags("storage " + verb)
	var from string
	fs.StringVar(&from, "from-json", "", "JSON specification file or - for stdin")
	fs.StringVar(&from, "file", "", "JSON specification file")
	driver := fs.String("driver", "", "plugin ID")
	name := fs.String("name", "", "instance or secret name")
	id := fs.String("id", "", "resource ID (defaults to name)")
	readOnly := fs.Bool("read-only", false, "require read-only mounts")
	document := fs.String("credentials-file", "", "JSON credential object file or - for stdin")
	var config, files, refs stringList
	fs.Var(&config, "config", "repeatable public KEY=VALUE")
	fs.Var(&files, "secret-file", "repeatable credential KEY=FILE")
	fs.Var(&refs, "secret-ref", "repeatable node-local KEY=SECRET_ID")
	if err := storageParse(fs, args); err != nil {
		return err
	}
	rotate := secret && verb == "rotate"
	if verb == "rotate" && !secret || !rotate && fs.NArg() != 0 || rotate && (fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) || *id != "" || *driver != "" || *name != "") ||
		secret && (*readOnly || len(config)+len(refs) > 0) || from != "" && fs.NFlag() != 1 ||
		len(files) > 0 && *document != "" || len(refs) > 0 && (len(files) > 0 || *document != "") {
		return storageUsage()
	}
	if secret && *id == "" {
		*id = *name
	}
	var profile profileInput
	var metadata secretInput
	var values map[string]string
	defer func() { clear(values); clear(profile.Credentials); clear(metadata.Credentials) }()
	method, path := "POST", "/v1/storage-profiles"
	var body, result any = &profile, &protocol.StorageProfile{}
	if secret {
		path = "/v1/storage-secrets"
		body, result = &metadata, &protocol.StorageSecret{}
	}
	if rotate {
		method, path = "PUT", path+"/"+fs.Arg(0)
		body = &struct {
			Credentials *map[string]string `json:"credentials"`
		}{&values}
	}
	if from != "" {
		if err := a.storageJSON(from, body); err != nil {
			return err
		}
	} else {
		if *document != "" {
			if err := a.storageJSON(*document, &values); err != nil {
				return err
			}
			if len(values) == 0 {
				return storageUsage()
			}
		}
		if len(files) > 0 {
			values = map[string]string{}
		}
		total := 0
		for _, arg := range files {
			key, file, ok := strings.Cut(arg, "=")
			if !ok || file == "" || file == "-" || values[key] != "" {
				return storageUsage()
			}
			raw, err := a.storageInput(file)
			if err != nil {
				return err
			}
			total += len(raw)
			if total > protocol.MaxStorageRequest {
				clear(raw)
				return storageUsage()
			}
			values[key], err = storageFileValue(key, raw)
			clear(raw)
			if err != nil {
				return err
			}
		}
		if secret {
			metadata.StorageSecret = protocol.StorageSecret{ID: *id, Name: *name, Driver: *driver}
			metadata.Credentials = values
		} else {
			cfg, err := storageConfig(*driver, config)
			if err != nil {
				return err
			}
			profile.StorageProfile = protocol.StorageProfile{ID: *id, Name: *name, Driver: *driver, ReadOnly: *readOnly}
			profile.Config, profile.Credentials = cfg, values
			profile.SecretRefs = map[string]string{}
			for _, arg := range refs {
				k, v, ok := strings.Cut(arg, "=")
				if !ok || !protocol.ValidID(v) || profile.SecretRefs[k] != "" {
					return storageUsage()
				}
				profile.SecretRefs[k] = v
			}
		}
	}
	if metadata.Credentials != nil && len(metadata.Credentials) == 0 || profile.Credentials != nil && len(profile.Credentials) == 0 {
		return storageUsage()
	}
	// An omitted profile ID lets control disambiguate names across projects.
	if rotate && len(values) == 0 || !rotate && secret && (!protocol.ValidID(metadata.ID) || !protocol.ValidID(metadata.Name)) ||
		!secret && (profile.ID != "" && !protocol.ValidID(profile.ID) || !protocol.ValidID(profile.Name)) {
		return storageUsage()
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Do(ctx, method, path, body, result, ""); err != nil {
		return err
	}
	return a.print(result)
}
