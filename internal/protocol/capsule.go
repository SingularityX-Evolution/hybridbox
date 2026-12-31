package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
)

type CapsuleBinding struct {
	Project   string          `json:"project"`
	VolumeID  string          `json:"volume_id"`
	MachineID string          `json:"machine_id"`
	Hostname  string          `json:"hostname"`
	Profile   LocalityProfile `json:"profile"`
}

func NewCapsuleBinding(v Volume, p LocalityProfile) (CapsuleBinding, error) {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&15 | 64
	id[8] = id[8]&63 | 128
	b := CapsuleBinding{Project: v.Project, VolumeID: v.ID, MachineID: hex.EncodeToString(id[:]), Hostname: NewID("hb"), Profile: p}
	return b, b.Validate()
}
func (b CapsuleBinding) Validate() error {
	id, e := hex.DecodeString(b.MachineID)
	if e != nil || len(id) != 16 || b.MachineID == strings.Repeat("0", 32) || hex.EncodeToString(id) != b.MachineID || !ValidID(b.Hostname) || strings.HasSuffix(b.Hostname, "-") || !ValidVolumeID(b.VolumeID) || b.Project != b.Profile.Project {
		return errors.New("invalid capsule identity")
	}
	return b.Profile.Validate()
}
func (b CapsuleBinding) Files() (map[string]string, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	// PAM reads /etc/default/locale separately from the mutable proxy environment.
	return map[string]string{
		"/etc/machine-id":     b.MachineID + "\n",
		"/etc/hostname":       b.Hostname + "\n",
		"/etc/hosts":          "127.0.0.1 localhost\n127.0.1.1 " + b.Hostname + "\n",
		"/etc/timezone":       b.Profile.Timezone + "\n",
		"/etc/default/locale": "TZ=" + b.Profile.Timezone + "\nLANG=" + b.Profile.Locale + "\nLC_ALL=" + b.Profile.Locale + "\n",
	}, nil
}

// LocaltimeTarget is used only after binding validation.
func (b CapsuleBinding) LocaltimeTarget() string { return "/usr/share/zoneinfo/" + b.Profile.Timezone }
