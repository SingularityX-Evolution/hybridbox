package control

import (
	"database/sql"
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const capsuleKind = "capsule-binding"

// Bind before granting the first writer epoch. An existing binding cannot be
// downgraded to ordinary relay, reassigned or regenerated on a retry.
func bindCapsule(q querier, v protocol.Volume, b *protocol.Sandbox) error {
	if v.ID != b.VolumeID || v.Project != b.Project || v.Owner != b.Owner {
		return volumeConflict()
	}
	c, err := get[protocol.CapsuleBinding](q, capsuleKind, v.ID)
	absent := errors.Is(err, sql.ErrNoRows)
	if err != nil && !absent {
		return databaseUnavailable()
	}
	n := b.NetworkPolicy
	if n == nil || n.Locality == nil {
		if !absent || b.Capsule != nil {
			return volumeConflict()
		}
		return nil
	}
	if err := verifyLocality(q, *b); err != nil {
		return err
	}
	if absent {
		if v.WriterEpoch != 0 || v.State != protocol.VolumeAvailable || b.Capsule != nil {
			return volumeConflict()
		}
		c, err = protocol.NewCapsuleBinding(v, *n.Locality)
		if err != nil {
			return volumeConflict()
		}

	}
	if c.Validate() != nil || c.Project != b.Project || c.VolumeID != v.ID || c.Profile != *n.Locality || b.Capsule != nil && *b.Capsule != c {
		return volumeConflict()
	}
	b.Capsule = &c
	return nil
}
func persistCapsule(q querier, b *protocol.Sandbox) error {
	if b.Capsule == nil {
		return nil
	}
	return immutable(q, capsuleKind, b.VolumeID, *b.Capsule)
}
