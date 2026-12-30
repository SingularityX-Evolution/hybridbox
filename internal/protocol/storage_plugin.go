package protocol

import (
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	StorageDriverLayerFS = "layerfs"
	StorageDriverJuiceFS = "juicefs"
	StorageDriverSSHFS   = "sshfs"
	StorageDriverOSSFS   = "ossfs"

	StoragePluginNotInstalled = "storage_plugin_not_installed"
	FuseUnavailable           = "fuse_unavailable"
	InvalidMountTarget        = "invalid_mount_target"
	InvalidStorageDriver      = "invalid_storage_driver"
	InvalidStorageProfile     = "invalid_storage_profile"
	StorageMountFailed        = "storage_mount_failed"
	StorageMountUnavailable   = "storage_mount_unavailable"
	StorageUnmountFailed      = "storage_unmount_failed"
	StorageNetworkUnapproved  = "storage_network_unapproved"
	StorageNetworkUnreachable = "storage_network_unreachable"
	StorageInstallFailed      = "storage_install_failed"

	HostStorageScheme     = "host-readonly://"
	MaxStorageSecretValue = 64 << 10
)

// StorageSecret describes a project credential without its value or envelope.
type StorageSecret struct {
	*StorageCredentialInfo
	CredentialMode string `json:"credential_mode,omitempty"`
	Driver         string `json:"driver,omitempty"`
	ID             string `json:"id"`
	Project        string `json:"project"`
	Name           string `json:"name"`
}

// LayerFSConfig contains only public settings and secret references. Secret
// documents reach the guest as JSON objects with a single VALUE field.
type LayerFSConfig struct {
	StoreName          string `json:"store_name"`
	Branch             string `json:"branch,omitempty"`
	StoreDSNSecretRef  string `json:"store_dsn_secret_ref"`
	Endpoint           string `json:"endpoint,omitempty"`
	Bucket             string `json:"bucket,omitempty"`
	AccessKeySecretRef string `json:"access_key_secret_ref,omitempty"`
	SecretKeySecretRef string `json:"secret_key_secret_ref,omitempty"`
}

type JuiceFSConfig struct {
	VolumeName         string `json:"volume_name"`
	MetaURLSecretRef   string `json:"meta_url_secret_ref"`
	StorageType        string `json:"storage_type,omitempty"`
	Bucket             string `json:"bucket,omitempty"`
	Endpoint           string `json:"endpoint,omitempty"`
	AccessKeySecretRef string `json:"access_key_secret_ref,omitempty"`
	SecretKeySecretRef string `json:"secret_key_secret_ref,omitempty"`
}

type SSHFSConfig struct {
	Host                  string `json:"host"`
	Port                  int    `json:"port,omitempty"`
	User                  string `json:"user"`
	RemotePath            string `json:"remote_path"`
	KnownHostsSecretRef   string `json:"known_hosts_secret_ref,omitempty"`
	HostKeyFingerprint    string `json:"host_key_fingerprint,omitempty"`
	PrivateKeySecretRef   string `json:"private_key_secret_ref"`
	StrictHostKeyChecking string `json:"strict_host_key_checking,omitempty"`
}

type OSSFSConfig struct {
	Endpoint                 string `json:"endpoint"`
	Bucket                   string `json:"bucket"`
	Region                   string `json:"region,omitempty"`
	Prefix                   string `json:"prefix,omitempty"`
	UsePathStyle             bool   `json:"use_path_style,omitempty"`
	AccessKeyIDSecretRef     string `json:"access_key_id_secret_ref"`
	SecretAccessKeySecretRef string `json:"secret_access_key_secret_ref"`
}

// StorageDiagnostic is safe to return through status and logs. Details from
// plugin processes are deliberately excluded because they can contain secrets.
type StorageDiagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *StorageDiagnostic) Error() string { return e.Code + ": " + e.Message }

func storageDiagnostic(code, message string) error {
	return &StorageDiagnostic{Code: code, Message: message}
}

// StorageErrorCode only publishes stable, known storage diagnostics.
func StorageErrorCode(err error, fallback string) string {
	var d *StorageDiagnostic
	if errors.As(err, &d) && ValidStorageErrorCode(d.Code) {
		return d.Code
	}
	return fallback
}

func ValidStorageErrorCode(code string) bool {
	switch code {
	case StoragePluginNotInstalled, FuseUnavailable, InvalidMountTarget, InvalidStorageDriver, InvalidStorageProfile,
		StorageMountFailed, StorageMountUnavailable, StorageUnmountFailed, StorageNetworkUnapproved,
		StorageNetworkUnreachable, StorageInstallFailed:
		return true
	}
	return false
}

func (p StorageProfile) IsHostStorage() bool {
	return strings.HasPrefix(p.MetaURL, HostStorageScheme) || strings.HasPrefix(p.MetaURL, "host://")
}

// NormalizeStorageProfile rejects ambiguous backend selection before dispatch.
// The inferred legacy driver is for selection only, never for persistence.
func NormalizeStorageProfile(p StorageProfile) (StorageProfile, error) {
	configs := 0
	for _, present := range []bool{p.LayerFS != nil, p.JuiceFS != nil, p.SSHFS != nil, p.OSSFS != nil} {
		if present {
			configs++
		}
	}
	if p.Driver == "" {
		if configs != 0 {
			return p, errors.New("typed storage config requires an explicit driver")
		}
		if p.IsHostStorage() {
			if !ValidID(p.ID) || (p.MetaURL != HostStorageScheme+p.ID && p.MetaURL != "host://"+p.ID) || !p.ReadOnly || p.SecretRef != "" {
				return p, errors.New("host-readonly profile requires an exact opaque ID, read-only policy and no secret")
			}
			return p, nil
		}
		if err := ValidateLegacyMetaURL(p.MetaURL); err != nil {
			return p, err
		}
		p.Driver = StorageDriverJuiceFS
		return p, nil
	}
	if p.MetaURL != "" || p.SecretRef != "" || configs != 1 {
		return p, errors.New("typed storage requires exactly one driver config and no legacy fields")
	}
	switch {
	case p.Driver == StorageDriverLayerFS && p.LayerFS != nil,
		p.Driver == StorageDriverJuiceFS && p.JuiceFS != nil,
		p.Driver == StorageDriverSSHFS && p.SSHFS != nil,
		p.Driver == StorageDriverOSSFS && p.OSSFS != nil:
	default:
		return p, errors.New("unsupported or mismatched storage driver")
	}
	if p.SSHFS != nil {
		cfg := *p.SSHFS
		p.SSHFS = &cfg
		if p.SSHFS.Port == 0 {
			p.SSHFS.Port = 22
		}
		if p.SSHFS.StrictHostKeyChecking == "" {
			p.SSHFS.StrictHostKeyChecking = "yes"
		}
	}
	return p, nil
}

// SecretRefs returns every reference, including the legacy top-level field.
func (p StorageProfile) SecretRefs() []string {
	refs := []string{}
	seen := map[string]bool{}
	add := func(ref string) {
		if ref != "" && !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	add(p.SecretRef)
	if p.LayerFS != nil {
		add(p.LayerFS.StoreDSNSecretRef)
		add(p.LayerFS.AccessKeySecretRef)
		add(p.LayerFS.SecretKeySecretRef)
	}
	if p.JuiceFS != nil {
		add(p.JuiceFS.MetaURLSecretRef)
		add(p.JuiceFS.AccessKeySecretRef)
		add(p.JuiceFS.SecretKeySecretRef)
	}
	if p.SSHFS != nil {
		add(p.SSHFS.KnownHostsSecretRef)
		add(p.SSHFS.PrivateKeySecretRef)
	}
	if p.OSSFS != nil {
		add(p.OSSFS.AccessKeyIDSecretRef)
		add(p.OSSFS.SecretAccessKeySecretRef)
	}
	return refs
}

// ValidateStorageProfile enforces the typed public contract. The legacy form
// remains valid only when driver and all typed config fields were omitted.
func ValidateStorageProfile(p StorageProfile) error {
	if !ValidID(p.ID) || !ValidID(p.Name) || p.Project == "" {
		return errors.New("invalid storage profile identity")
	}
	if !p.validCredentialBinding() {
		return errors.New("invalid storage credential binding")
	}
	n, err := NormalizeStorageProfile(p)
	if err != nil {
		return err
	}
	for _, ref := range p.SecretRefs() {
		if !ValidID(ref) {
			return errors.New("invalid storage secret reference")
		}
	}
	if p.Driver == "" {
		return nil
	}
	switch n.Driver {
	case StorageDriverLayerFS:
		return validateLayerFS(*n.LayerFS)
	case StorageDriverJuiceFS:
		return validateJuiceFS(*n.JuiceFS)
	case StorageDriverSSHFS:
		return validateSSHFS(*n.SSHFS)
	case StorageDriverOSSFS:
		return validateOSSFS(*n.OSSFS)
	default:
		return errors.New("unsupported storage driver")
	}
}

func ValidateLegacyMetaURL(raw string) error {
	if raw == "" || len(raw) > 4096 || hasControl(raw) {
		return errors.New("invalid legacy metadata URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("legacy metadata URL must not contain credentials, query or fragment")
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			return errors.New("legacy metadata password must use a secret reference")
		}
	}
	switch u.Scheme {
	case "redis", "rediss", "postgres", "postgresql":
		if u.Hostname() == "" {
			return errors.New("metadata endpoint host missing")
		}
		return nil
	case "sqlite3":
		if u.Hostname() == "" && u.Path == "" {
			return errors.New("metadata path missing")
		}
		return nil
	default:
		return errors.New("unsupported legacy metadata scheme")
	}
}

func validateLayerFS(c LayerFSConfig) error {
	if !validStorageName(c.StoreName) || c.StoreDSNSecretRef == "" {
		return errors.New("layerfs store_name and store_dsn_secret_ref are required")
	}
	if c.Branch != "" && !validArgument(c.Branch, 128) {
		return errors.New("invalid layerfs branch")
	}
	if err := validateObjectOptions(c.Endpoint, c.Bucket, c.AccessKeySecretRef, c.SecretKeySecretRef); err != nil {
		return err
	}
	return nil
}

func validateJuiceFS(c JuiceFSConfig) error {
	if !validStorageName(c.VolumeName) || c.MetaURLSecretRef == "" {
		return errors.New("juicefs volume_name and meta_url_secret_ref are required")
	}
	if c.StorageType != "" && (len(c.StorageType) > 64 || !validStorageName(c.StorageType)) {
		return errors.New("invalid juicefs storage type")
	}
	return validateObjectOptions(c.Endpoint, c.Bucket, c.AccessKeySecretRef, c.SecretKeySecretRef)
}

func validateObjectOptions(endpoint, bucket, accessRef, secretRef string) error {
	if endpoint != "" {
		if err := validateEndpoint(endpoint); err != nil {
			return err
		}
	}
	if bucket != "" && !validBucket(bucket) {
		return errors.New("invalid object storage bucket")
	}
	if (accessRef == "") != (secretRef == "") {
		return errors.New("object storage access and secret key references must be provided together")
	}
	return nil
}

func validateSSHFS(c SSHFSConfig) error {
	if !validHost(c.Host) || c.Port < 1 || c.Port > 65535 || !validStorageName(c.User) || c.PrivateKeySecretRef == "" {
		return errors.New("invalid sshfs host, port, user or private key reference")
	}
	if c.RemotePath == "" || len(c.RemotePath) > 4096 || hasControl(c.RemotePath) || strings.HasPrefix(c.RemotePath, "-") || strings.Contains(c.RemotePath, "\\x00") {
		return errors.New("invalid sshfs remote path")
	}
	if c.StrictHostKeyChecking != "yes" {
		return errors.New("sshfs StrictHostKeyChecking=yes is required")
	}
	if (c.KnownHostsSecretRef == "") == (c.HostKeyFingerprint == "") {
		return errors.New("sshfs requires exactly one known_hosts reference or host key fingerprint")
	}
	if c.HostKeyFingerprint != "" && !validFingerprint(c.HostKeyFingerprint) {
		return errors.New("invalid sshfs host key fingerprint")
	}
	return nil
}

func validateOSSFS(c OSSFSConfig) error {
	if err := validateEndpoint(c.Endpoint); err != nil {
		return err
	}
	if !validBucket(c.Bucket) || c.AccessKeyIDSecretRef == "" || c.SecretAccessKeySecretRef == "" {
		return errors.New("ossfs endpoint, bucket and credential references are required")
	}
	if c.Region != "" && (len(c.Region) > 64 || !validStorageName(c.Region)) {
		return errors.New("invalid ossfs region")
	}
	if c.Prefix != "" {
		if len(c.Prefix) > 1024 || hasControl(c.Prefix) || strings.HasPrefix(c.Prefix, "/") || strings.HasPrefix(c.Prefix, "-") || path.Clean(c.Prefix) != c.Prefix || c.Prefix == "." || c.Prefix == ".." || strings.HasPrefix(c.Prefix, "../") || strings.Contains(c.Prefix, "/../") {
			return errors.New("invalid ossfs prefix")
		}
	}
	return nil
}

func validateEndpoint(raw string) error {
	if raw == "" || len(raw) > 2048 || hasControl(raw) || strings.HasPrefix(raw, "-") {
		return errors.New("invalid storage endpoint")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || strings.ContainsAny(raw, "?#,\\") || strings.HasSuffix(u.Host, ":") || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || !validHost(u.Hostname()) {
		return errors.New("storage endpoint must be an HTTP(S) origin without credentials, query or fragment")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return errors.New("invalid storage endpoint port")
		}
	}
	return nil
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

func validArgument(s string, max int) bool {
	return s != "" && len(s) <= max && !hasControl(s) && !strings.HasPrefix(s, "-") && strings.TrimSpace(s) == s
}

func validStorageName(s string) bool {
	if !validArgument(s, 128) || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "-") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, "-") {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,62}$`)

func validBucket(s string) bool {
	return bucketName.MatchString(s) && !strings.Contains(s, "..") && net.ParseIP(s) == nil
}

func validHost(s string) bool {
	if !validArgument(s, 253) || strings.Contains(s, "..") {
		return false
	}
	if net.ParseIP(s) != nil || (strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && net.ParseIP(s[1:len(s)-1]) != nil) {
		return true
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				return false
			}
		}
	}
	return true
}

func validFingerprint(s string) bool {
	if !validArgument(s, 95) || strings.ContainsAny(s, " \t") {
		return false
	}
	if strings.HasPrefix(s, "SHA256:") {
		decoded, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
		return err == nil && len(decoded) == 32
	}
	if len(strings.ReplaceAll(s, ":", "")) != 64 {
		return false
	}
	for _, r := range s {
		if !(r == ':' || r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// ValidateStorageMountTarget permits exactly one safe name below /data.
func ValidateStorageMountTarget(target string) error {
	if len(target) <= len("/data/") || !strings.HasPrefix(target, "/data/") || strings.Count(target, "/") != 2 || hasControl(target) || !ValidID(strings.TrimPrefix(target, "/data/")) {
		return errors.New("mount target must be exactly /data/<mount_name>")
	}
	return nil
}

// ValidateDatasetTarget preserves existing legacy subdirectories on restart.
// New sandbox creation still uses ValidateStorageMountTarget for every mount.
func ValidateDatasetTarget(p StorageProfile, target string) error {
	if p.Driver != "" || p.IsHostStorage() {
		return ValidateStorageMountTarget(target)
	}
	if !strings.HasPrefix(target, "/data/") || path.Clean(target) != target || hasControl(target) {
		return errors.New("mount target must be a clean child of /data")
	}
	return nil
}
