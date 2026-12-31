package macvz

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SingularityX-Evolution/hybridbox/images"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

//go:embed locality.py
var guestLocality string

// CheckLocality also covers an already running instance, where reconciliation
// can skip both Create and Start. Never replace the pinned policy in place.
func (a *Adapter) CheckLocality(s protocol.Sandbox) error {
	r, err := a.read(s.ID)
	if err != nil {
		return err
	}
	if s.HasLocality() || r.Sandbox.HasLocality() || r.LocalityInitialized {
		if !r.LocalityInitialized || !runtimeutil.SameMachine(r.Sandbox, s) ||
			r.Sandbox.VolumeWriterEpoch != s.VolumeWriterEpoch || r.checkLocality() != nil {
			return errors.New("Mac VZ locality no longer matches the admitted machine")
		}
	}
	return nil
}

// The controller can validate an unbound create request. A runtime must
// already have the binding before admitting a locality volume.
func (r record) checkLocality() error {
	s := r.Sandbox
	if !s.HasLocality() {
		if r.LocalityInitialized {
			return errors.New("missing Mac VZ locality policy")
		}
		return nil
	}
	if s.Runtime != "mac-vz" || s.Validate() != nil || s.Project == "" ||
		s.VolumeID != "" && (s.Capsule == nil || s.VolumeWriterEpoch == 0) ||
		r.Blank || r.Builder || r.Origin != "" || r.SourceLabel != "" || r.ClonePending {
		return errors.New("invalid Mac VZ locality binding or boot source")
	}
	return nil
}

// Both installation and the independent readiness probe derive expectations
// from the host record. Never source the expected identity from the guest.
func (r record) localityCommand(boot bool) (string, error) {
	if err := r.checkLocality(); err != nil || !r.Sandbox.HasLocality() {
		return "", err
	}
	s := r.Sandbox
	p := s.NetworkPolicy.Locality
	files := p.LocaleFiles()
	if s.Capsule != nil {
		var err error
		files, err = s.Capsule.Files()
		if err != nil {
			return "", err
		}
		files["/etc/cloud/cloud.cfg.d/99-hybridbox-identity.cfg"] = "preserve_hostname: true\nmanage_etc_hosts: false\n"
	}
	files["/etc/sysctl.d/99-hybridbox-locality.conf"] = "net.ipv6.conf.default.disable_ipv6=1\nnet.ipv6.conf.all.disable_ipv6=1\n"
	binding, err := json.Marshal([]any{p, s.Capsule})
	if err != nil {
		return "", err
	}
	files["/etc/hybridbox/locality.json"] = string(binding) + "\n"
	plan, err := json.Marshal(map[string]any{
		"files": files, "zone": p.LocaltimeTarget(), "boot": boot,
		"initialize": boot && !r.LocalityInitialized,
	})
	if err != nil {
		return "", err
	}
	// Only base64 crosses the shell boundary. Suppress the image builder's
	// standalone entry point so the inspection path stays read-only.
	code := "__name__ = 'guest'\n" + images.PrepareLocale + "\n" + guestLocality +
		"\nlocality(Path('/'), json.loads(base64.b64decode('" + base64.StdEncoding.EncodeToString(plan) + "')))\n"
	return fmt.Sprintf(`/usr/bin/python3 -I -c 'import base64,sys; exec(base64.b64decode(sys.argv[1], validate=True))' '%s'`, base64.StdEncoding.EncodeToString([]byte(code))), nil
}
