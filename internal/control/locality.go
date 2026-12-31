package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"net/http"
)

const localityKind = "locality-profile"

func localityKey(p protocol.LocalityProfile) string {
	return fmt.Sprintf("%s/%s/%d", p.Project, p.ID, p.Version)
}
func immutable(q querier, kind, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err = q.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3) ON CONFLICT(kind,id) DO NOTHING", kind, key, raw); err != nil {
		return databaseUnavailable()
	}
	var prev []byte
	if err = q.QueryRow("SELECT data FROM objects WHERE kind=$1 AND id=$2", kind, key).Scan(&prev); err != nil {
		return databaseUnavailable()
	}
	if !bytes.Equal(prev, raw) {
		return fail(409, "immutable", "object version already bound")
	}
	return nil
}
func (s *Server) createLocality(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.node != nil || a.role != "owner" || r.Method != "POST" {
		return egressDenied()
	}
	var p protocol.LocalityProfile
	if err := read(r, &p); err != nil {
		return err
	}
	if p.Validate() != nil || p.Project != a.project {
		return egressDenied()
	}
	err := s.tx(func(tx *storeTx) error {
		n, e := get[protocol.Node](tx, "node", p.EgressNodeID)
		if e != nil || n.Revoked || n.Project != a.project || n.Role != protocol.NodeRoleEgressOnly || !(creatorPolicy{s}).managed(n) {
			return egressDenied()
		}
		ep, e := get[sealedProfile](tx, "egress-profile", p.EgressProfileID)
		if e != nil || ep.Owner != a.subject || ep.Project != p.Project {
			return egressDenied()
		}
		if e = immutable(tx, localityKind, localityKey(p), p); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "locality.create", p.ID)
	})
	if err == nil {
		write(w, 201, p)
	}
	return err
}
func verifyLocality(q querier, b protocol.Sandbox) error {
	n := b.NetworkPolicy
	if n == nil || n.Locality == nil {
		return nil
	}
	p := *n.Locality
	if b.TrustedLab || b.Project != p.Project || !protocol.VolumeRuntime(b.Runtime) || p.Check(n) != nil {
		return egressDenied()
	}
	stored, err := get[protocol.LocalityProfile](q, localityKind, localityKey(p))
	if err != nil || stored != p {
		return egressDenied()
	}
	return nil
}
