package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	StorageDriverNervaFS = "nervafs"
	StorageManaged       = "managed"
	StorageNodeLocal     = "node_local"
	MaxStorageRequest    = 64 << 10
)

// StorageCredentialInfo is server-authored, safe inventory metadata.
type StorageCredentialInfo struct {
	KEKID          string    `json:"kek_id,omitempty"`
	HasCredentials bool      `json:"has_credentials"`
	FieldKeys      []string  `json:"field_keys,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitzero"`
	UpdatedAt      time.Time `json:"updated_at,omitzero"`
}

type StoragePluginCatalog struct {
	ManagedCredentialsSupported bool            `json:"managed_credentials_supported"`
	Plugins                     []StoragePlugin `json:"plugins"`
}

type StoragePlugin struct {
	ID                       string         `json:"id"`
	Driver                   string         `json:"driver"`
	DisplayName              string         `json:"display_name"`
	Summary                  string         `json:"summary"`
	Status                   string         `json:"status"`
	Featured                 bool           `json:"featured"`
	Instantiable             bool           `json:"instantiable"`
	DefaultMountPrefix       string         `json:"default_mount_prefix"`
	SupportedCredentialModes []string       `json:"supported_credential_modes"`
	ConfigFields             []StorageField `json:"config_fields"`
	SecretFields             []StorageField `json:"secret_fields"`
}

type StorageField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
	InputKind   string `json:"input_kind"`
	Placeholder string `json:"placeholder"`
}

// StoragePlugins returns a fresh definition shared by the API and offline CLI.
// Credential keys map to the corresponding <key>_secret_ref in Protocol v1.
func StoragePlugins(managed bool) StoragePluginCatalog {
	endpoint := StorageField{"endpoint", "Endpoint", "HTTP(S) origin without user information, query or fragment.", false, "url", "https://objects.example.org"}
	bucket := StorageField{"bucket", "Bucket", "Object storage bucket name.", false, "text", "team-data"}
	access := StorageField{"access_key", "Access key", "Supply together with secret_key.", false, "password", "Access key"}
	secret := StorageField{"secret_key", "Secret key", "Supply together with access_key.", false, "password", "Secret key"}
	plugins := []StoragePlugin{
		{Driver: StorageDriverLayerFS, DisplayName: "LayerFS", Summary: "Mount a branch of a versioned filesystem store.", Featured: true,
			ConfigFields: []StorageField{
				{"store_name", "Store name", "Name of the LayerFS store.", true, "text", "workspace"},
				{"branch", "Branch", "Branch to mount.", false, "text", "main"}, endpoint, bucket},
			SecretFields: []StorageField{{"store_dsn", "Store DSN", "Connection string for the metadata store.", true, "password", "Store connection string"}, access, secret}},
		{Driver: StorageDriverNervaFS, DisplayName: "NervaFS", Summary: "Shared filesystem integration in development.", ConfigFields: []StorageField{}, SecretFields: []StorageField{}},
		{Driver: StorageDriverJuiceFS, DisplayName: "JuiceFS", Summary: "Mount a JuiceFS volume backed by object storage.",
			ConfigFields: []StorageField{
				{"volume_name", "Volume name", "Name of the JuiceFS volume.", true, "text", "workspace"},
				{"storage_type", "Storage type", "Object storage backend.", false, "text", "s3"}, endpoint, bucket},
			SecretFields: []StorageField{{"meta_url", "Metadata URL", "Connection URL for the metadata service.", true, "password", "Metadata connection URL"}, access, secret}},
		{Driver: StorageDriverOSSFS, DisplayName: "OSSFS", Summary: "Mount an object storage bucket or prefix.",
			ConfigFields: []StorageField{endpoint, bucket,
				{"region", "Region", "Region for signature version 4.", false, "text", "us-west-2"},
				{"prefix", "Prefix", "Relative path below the bucket root.", false, "text", "team/data"},
				{"use_path_style", "Use path style", "Use path-style bucket addressing.", false, "boolean", "false"}},
			SecretFields: []StorageField{
				{"access_key_id", "Access key ID", "Access key ID without spaces or colons.", true, "password", "Access key ID"},
				{"secret_access_key", "Secret access key", "Access key secret without spaces or colons.", true, "password", "Secret access key"}}},
		{Driver: StorageDriverSSHFS, DisplayName: "SSHFS", Summary: "Mount a remote directory over SSH with host key verification.",
			ConfigFields: []StorageField{
				{"host", "Host", "Server hostname or IP address.", true, "text", "files.example.org"},
				{"port", "Port", "SSH port from 1 to 65535. Defaults to 22.", false, "integer", "22"},
				{"user", "User", "Remote account name.", true, "text", "reader"},
				{"remote_path", "Remote path", "Directory on the SSH server.", true, "text", "/srv/data"},
				{"host_key_fingerprint", "Host key fingerprint", "Use a SHA256 or hex digest instead of known_hosts.", false, "text", "SHA256:..."},
				{"strict_host_key_checking", "Strict host key checking", "Only yes is permitted.", false, "text", "yes"}},
			SecretFields: []StorageField{
				{"private_key", "Private key", "SSH identity file contents.", true, "textarea", "SSH private key"},
				{"known_hosts", "Known hosts", "Required unless host_key_fingerprint is set. Provide exactly one.", false, "textarea", "Verified known_hosts entry"}}},
	}
	for i := range plugins {
		p := &plugins[i]
		p.ID = p.Driver
		p.Status = "available"
		p.Instantiable = true
		p.DefaultMountPrefix = "/data"
		p.SupportedCredentialModes = []string{StorageManaged, StorageNodeLocal}
		if p.Driver == StorageDriverNervaFS {
			p.Status = "coming_soon"
			p.Instantiable = false
		}
		if p.Driver == StorageDriverOSSFS {
			p.ConfigFields[0].Required = true
			p.ConfigFields[1].Required = true
		}
	}
	return StoragePluginCatalog{managed, plugins}
}

func LookupStoragePlugin(driver string) (StoragePlugin, bool) {
	for _, p := range StoragePlugins(false).Plugins {
		if p.Driver == driver {
			return p, true
		}
	}
	return StoragePlugin{}, false
}

// CheckStorageCredentials validates the complete write-only document. The
// SSH host pin alternative is checked when a profile supplies public config.
func CheckStorageCredentials(driver string, values map[string]string) ([]string, error) {
	invalid := errors.New("invalid or incomplete storage credentials")
	plugin, ok := LookupStoragePlugin(driver)
	if !ok || !plugin.Instantiable {
		return nil, invalid
	}
	var keys []string
	for _, f := range plugin.SecretFields {
		value, present := values[f.Key]
		if !present && !f.Required {
			continue
		}
		if strings.TrimSpace(value) == "" || len(value) > MaxStorageSecretValue || strings.ContainsRune(value, 0) ||
			f.InputKind == "password" && hasControl(value) ||
			driver == StorageDriverOSSFS && strings.ContainsAny(value, ": ") {
			return nil, invalid
		}
		keys = append(keys, f.Key)
	}
	if len(keys) != len(values) || (values["access_key"] == "") != (values["secret_key"] == "") {
		return nil, invalid
	}
	return keys, nil
}

// ManagedStorageRef identifies a slot in the guest's per-mount VALUE map.
// A managed slot must never be resolved through the node secret directory.
func ManagedStorageRef(id, key string) string {
	digest := sha256.Sum256([]byte(id + "\x00" + key))
	return "slot-" + hex.EncodeToString(digest[:16])
}

func (p StorageProfile) validCredentialBinding() bool {
	switch p.CredentialMode {
	case "", StorageNodeLocal:
		return p.SecretID == ""
	case StorageManaged:
		if p.StorageCredentialInfo == nil || !ValidID(p.SecretID) || !p.HasCredentials || p.Driver == "" || len(p.FieldKeys) == 0 {
			return false
		}
		refs := p.SecretRefs()
		if len(refs) != len(p.FieldKeys) {
			return false
		}
		for _, key := range p.FieldKeys {
			if !slices.Contains(refs, ManagedStorageRef(p.SecretID, key)) {
				return false
			}
		}
		return true
	}
	return false
}

// ConfigureStorage converts flat marketplace fields into the existing typed
// union. A caller may supply a typed config or a flat config, never both.
func (p *StorageProfile) ConfigureStorage(config map[string]json.RawMessage, refs map[string]string) error {
	invalid := errors.New("invalid storage configuration or secret references")
	plugin, ok := LookupStoragePlugin(p.Driver)
	if !ok || !plugin.Instantiable {
		return invalid
	}
	var typed any
	switch p.Driver {
	case StorageDriverLayerFS:
		typed = &p.LayerFS
	case StorageDriverJuiceFS:
		typed = &p.JuiceFS
	case StorageDriverOSSFS:
		typed = &p.OSSFS
	case StorageDriverSSHFS:
		typed = &p.SSHFS
	}
	data, err := json.Marshal(typed)
	if err != nil {
		return invalid
	}
	fields := map[string]json.RawMessage{}
	if string(data) != "null" {
		if config != nil || json.Unmarshal(data, &fields) != nil {
			return invalid
		}
	}
	for key, v := range config {
		if !slices.ContainsFunc(plugin.ConfigFields, func(f StorageField) bool { return f.Key == key }) || string(v) == "null" {
			return invalid
		}
		fields[key] = v
	}
	for key, id := range refs {
		if !ValidID(id) || !slices.ContainsFunc(plugin.SecretFields, func(f StorageField) bool { return f.Key == key }) {
			return invalid
		}
		name := key + "_secret_ref"
		if old, ok := fields[name]; ok && string(old) != `""` {
			return invalid
		}
		fields[name], _ = json.Marshal(id)
	}
	data, err = json.Marshal(fields)
	if err != nil || json.Unmarshal(data, typed) != nil {
		return invalid
	}
	return nil
}

// StorageCredentialRequest contains only the scope of a node fetch.
type StorageCredentialRequest struct {
	NodeID     string `json:"node_id"`
	Project    string `json:"project"`
	SandboxID  string `json:"sandbox_id"`
	Generation int64  `json:"generation"`
	ProfileID  string `json:"profile_id"`
	SecretID   string `json:"secret_id"`
}
