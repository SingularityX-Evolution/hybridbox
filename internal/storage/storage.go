// Package storage transfers protected storage credentials into a Linux guest.
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type Caller interface {
	Call(context.Context, guest.Request) (guest.Reply, error)
}

type Manager struct {
	SecretDir string
	// ManagedCredentials returns one ephemeral VALUE document per guest slot.
	ManagedCredentials func(context.Context, protocol.Sandbox, protocol.StorageProfile) (map[string]map[string]string, error)
	// Unavailable holds preflight and installation failures by mount target.
	Unavailable map[string]error
	// PrepareNetwork returns mappings from administrator-approved endpoint
	// forwards. The node owns their lifetime and rebuilds them after guest boot.
	PrepareNetwork func(context.Context, protocol.Sandbox, protocol.StorageProfile) ([]guest.EndpointMapping, error)
}
type MountResult struct {
	Dataset  string `json:"dataset"`
	Target   string `json:"target"`
	Required bool   `json:"required"`
	Mounted  bool   `json:"mounted"`
	Error    string `json:"error,omitempty"`
	Code     string `json:"code,omitempty"`
}

func ValidateProfile(p protocol.StorageProfile) error {
	return protocol.ValidateStorageProfile(p)
}

// LoadSecret only reads a direct, mode-0600-or-stricter child of SecretDir.
// It rejects symlinks and never includes secret contents in returned errors.
func (m Manager) LoadSecret(ref string) (map[string]string, error) {
	secret, err := m.loadSecretJSON(ref)
	if err != nil || secret == nil {
		return secret, err
	}
	if err := guest.ValidateMount(guest.MountRequest{ID: ref, Target: "/data/validation", Secrets: secret}); err != nil {
		return nil, errors.New("invalid storage credential fields")
	}
	return secret, nil
}

const maxSecretDocument = 128 << 10

func (m Manager) loadSecretJSON(ref string) (map[string]string, error) {
	if ref == "" {
		return nil, nil
	}
	if !protocol.ValidID(ref) || m.SecretDir == "" {
		return nil, errors.New("invalid storage secret reference")
	}
	root, err := filepath.Abs(m.SecretDir)
	if err != nil {
		return nil, errors.New("invalid secret directory")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("secret directory must be private and not a symlink")
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, errors.New("invalid secret directory")
	}
	path := filepath.Join(root, ref+".json")
	info, err = os.Lstat(path)
	if err != nil {
		return nil, errors.New("storage secret unavailable")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxSecretDocument {
		return nil, errors.New("storage secret must be a private regular file of at most 128 KiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("storage secret unavailable")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) || after.Mode().Perm()&0077 != 0 || after.Size() > maxSecretDocument {
		return nil, errors.New("storage secret changed during open")
	}
	var secret map[string]string
	raw, err := io.ReadAll(io.LimitReader(f, maxSecretDocument+1))
	if err != nil || len(raw) > maxSecretDocument || json.Unmarshal(raw, &secret) != nil {
		return nil, errors.New("invalid storage secret JSON")
	}
	return secret, nil
}

// LoadPluginSecret reads the typed-plugin VALUE document. Newlines are allowed
// for private keys and known_hosts, but NUL and oversized values are not.
func (m Manager) LoadPluginSecret(ref string) (map[string]string, error) {
	secret, err := m.loadSecretJSON(ref)
	if err != nil {
		return nil, err
	}
	value, ok := secret["VALUE"]
	if !ok || value == "" || len(secret) != 1 || strings.Contains(value, "\x00") || len(value) > protocol.MaxStorageSecretValue {
		return nil, errors.New("typed storage secret must contain only VALUE")
	}
	return secret, nil
}

// Strict Protocol v1 helpers only need the resolved slots, never the
// control plane's credential binding. Keep the host profile intact.
func guestProfile(p protocol.StorageProfile) *protocol.StorageProfile {
	p.StorageCredentialInfo, p.CredentialMode, p.SecretID = nil, "", ""
	return &p
}

// MountAll reports every mount. Its error is non-nil if any required dataset is
// unavailable. Optional failures remain visible and are never counted as ready.
func (m Manager) MountAll(ctx context.Context, caller Caller, sb protocol.Sandbox, profiles []protocol.StorageProfile) ([]MountResult, error) {
	byID := make(map[string]protocol.StorageProfile)
	for _, p := range profiles {
		byID[p.ID] = p
	}
	results := make([]MountResult, 0, len(sb.Mounts))
	var required []string
	var firstCode string
	for _, mount := range sb.Mounts {
		result := MountResult{Dataset: mount.Dataset, Target: mount.Target, Required: mount.Required}
		p, ok := byID[mount.Dataset]
		err := m.Unavailable[mount.Target]
		if err == nil {
			if !ok || p.Project != sb.Project || p.IsHostStorage() {
				err = errors.New("dataset profile unavailable for project")
			} else if err = protocol.ValidateDatasetTarget(p, mount.Target); err == nil {
				err = ValidateProfile(p)
			}
		}
		if err == nil && p.Driver != "" {
			secrets := map[string]map[string]string{}
			if p.CredentialMode == protocol.StorageManaged {
				if m.ManagedCredentials == nil {
					err = errors.New("managed storage unavailable")
				} else {
					secrets, err = m.ManagedCredentials(ctx, sb, p)
					if err == nil && len(secrets) != len(p.SecretRefs()) {
						err = errors.New("incomplete managed storage credentials")
					}
				}
			} else {
				for _, ref := range p.SecretRefs() {
					secrets[ref], err = m.LoadPluginSecret(ref)
					if err != nil {
						break
					}
				}
			}
			if err == nil {
				effective := mount
				effective.ReadOnly = effective.ReadOnly || p.ReadOnly
				request := guest.MountRequest{ID: p.ID, Target: mount.Target, ReadOnly: effective.ReadOnly, Profile: guestProfile(p), PluginSecrets: secrets}
				if m.PrepareNetwork != nil {
					request.Network, err = m.PrepareNetwork(ctx, sb, p)
					if err != nil {
						err = &protocol.StorageDiagnostic{Code: protocol.StorageNetworkUnreachable, Message: "approved storage forward unavailable"}
					}
				}
				if err == nil && (len(request.Network) > 0 || (sb.NetworkPolicy != nil && sb.NetworkPolicy.EgressMode == protocol.EgressModeDisabled)) {
					err = requireTypedEndpoints(p, secrets, request.Network)
				}
				if err == nil {
					err = guest.ValidateMount(request)
				}
				if err == nil {
					var reply guest.Reply
					reply, err = caller.Call(ctx, guest.Request{Action: "mount", Mount: &request})
					if err == nil && reply.Error != "" {
						err = reply.Err()
					}
					if err == nil && (!reply.Mounted || reply.ReadOnly != request.ReadOnly) {
						err = errors.New("dataset mount not healthy")
					}
					result.Mounted = err == nil
				}
			}
			for _, secret := range secrets {
				for k := range secret {
					delete(secret, k)
				}
			}
		} else if err == nil {
			var secret map[string]string
			secret, err = m.LoadSecret(p.SecretRef)
			if err == nil {
				request := guest.MountRequest{ID: p.ID, MetaURL: p.MetaURL, Target: mount.Target, ReadOnly: p.ReadOnly || mount.ReadOnly, Secrets: secret}
				if m.PrepareNetwork != nil {
					request.Network, err = m.PrepareNetwork(ctx, sb, p)
				}
				if err == nil && !sb.TrustedLab {
					err = RequireMetadataEndpoint(p.MetaURL, request.Network)
				}
				if err == nil {
					err = guest.ValidateMount(request)
				}
				if err == nil {
					var reply guest.Reply
					reply, err = caller.Call(ctx, guest.Request{Action: "mount", Mount: &request})
					if err == nil {
						err = reply.Err()
					}
					if err == nil && (!reply.Mounted || reply.ReadOnly != request.ReadOnly) {
						err = errors.New("dataset mount not healthy")
					}
					if err == nil {
						result.Mounted = true
					}
				}
				for k := range secret {
					delete(secret, k)
				}
			}
		}
		if err != nil {
			result.Error = "dataset mount failed"
			result.Code = protocol.StorageErrorCode(err, protocol.StorageMountFailed)
			if mount.Required {
				if firstCode == "" {
					firstCode = result.Code
				}
				required = append(required, mount.Dataset)
			}
		}
		results = append(results, result)
	}
	if len(required) > 0 {
		return results, &protocol.StorageDiagnostic{Code: firstCode, Message: "required datasets unavailable: " + strings.Join(required, ", ")}
	}
	return results, nil
}
func (m Manager) Health(ctx context.Context, caller Caller, sb protocol.Sandbox) ([]MountResult, error) {
	return m.HealthProfiles(ctx, caller, sb, nil)
}

func (m Manager) HealthProfiles(ctx context.Context, caller Caller, sb protocol.Sandbox, profiles []protocol.StorageProfile) ([]MountResult, error) {
	byID := map[string]protocol.StorageProfile{}
	for _, p := range profiles {
		byID[p.ID] = p
	}
	var results []MountResult
	var first error
	for _, mount := range sb.Mounts {
		result := MountResult{Dataset: mount.Dataset, Target: mount.Target, Required: mount.Required}
		p := byID[mount.Dataset]
		request := guest.MountRequest{ID: mount.Dataset, Target: mount.Target, ReadOnly: mount.ReadOnly || p.ReadOnly}
		err := m.Unavailable[mount.Target]
		if p.Driver != "" {
			request.Profile = guestProfile(p)
			if err == nil && m.PrepareNetwork != nil {
				request.Network, err = m.PrepareNetwork(ctx, sb, p)
				if err != nil {
					err = &protocol.StorageDiagnostic{Code: protocol.StorageNetworkUnreachable, Message: "approved storage forward unavailable"}
				}
			}
		}
		if err == nil {
			var r guest.Reply
			r, err = caller.Call(ctx, guest.Request{Action: "mount-health", Mount: &request})
			if err == nil {
				err = r.Err()
			}
			result.Mounted = err == nil && r.Mounted && (r.ReadOnly == request.ReadOnly || (p.Driver == "" && !request.ReadOnly))
		}
		if !result.Mounted {
			result.Error = "mount unavailable"
			result.Code = protocol.StorageErrorCode(err, protocol.StorageMountUnavailable)
			if mount.Required && first == nil {
				first = &protocol.StorageDiagnostic{Code: result.Code, Message: "required dataset mount unavailable"}
			}
		}
		results = append(results, result)
	}
	return results, first
}

// UnmountAll stops only the recorded dataset units and removes their transient
// credentials after successful unmount. Nested mounts are removed child first.
func (m Manager) UnmountAll(ctx context.Context, caller Caller, sb protocol.Sandbox) error {
	return m.UnmountProfiles(ctx, caller, sb, nil)
}

func (m Manager) UnmountProfiles(ctx context.Context, caller Caller, sb protocol.Sandbox, profiles []protocol.StorageProfile) error {
	byID := map[string]protocol.StorageProfile{}
	for _, p := range profiles {
		byID[p.ID] = p
	}
	mounts := append([]protocol.Mount(nil), sb.Mounts...)
	sort.Slice(mounts, func(i, j int) bool { return len(mounts[i].Target) > len(mounts[j].Target) })
	var failed []string
	for _, mount := range mounts {
		var err error
		if p := byID[mount.Dataset]; p.Driver != "" {
			var reply guest.Reply
			reply, err = caller.Call(ctx, guest.Request{Action: "unmount", Mount: &guest.MountRequest{ID: mount.Dataset, Target: mount.Target, ReadOnly: mount.ReadOnly || p.ReadOnly, Profile: guestProfile(p)}})
			if err == nil && reply.Error != "" {
				err = errors.New("guest unmount failed")
			}
		} else {
			var reply guest.Reply
			reply, err = caller.Call(ctx, guest.Request{Action: "unmount", Mount: &guest.MountRequest{ID: mount.Dataset, Target: mount.Target}})
			if err == nil && reply.Error != "" {
				err = errors.New("guest unmount failed")
			}
		}
		if err != nil {
			failed = append(failed, mount.Dataset)
		}
	}
	if len(failed) > 0 {
		return &protocol.StorageDiagnostic{Code: protocol.StorageUnmountFailed, Message: "dataset unmount failed: " + strings.Join(failed, ", ")}
	}
	return nil
}
