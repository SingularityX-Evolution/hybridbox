package control

import (
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	defaultWorkloadTrustDomain = "hybridbox"
	defaultWorkloadCACN        = "Hybridbox workload CA"
	defaultWorkloadURNPrefix   = "urn:hybridbox:workload:"
	defaultWorkloadKeyPrefix   = "hybridbox/workload/v1/"
)

var (
	trustDomainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	workloadURN      = regexp.MustCompile(`^urn:[a-z0-9][a-z0-9-]{0,30}[a-z0-9]:([a-zA-Z0-9._-]+:)*$`)
	workloadKeyPath  = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._-]*/)+$`)
)

// Preserve the original CA, encrypted envelopes and gateway bindings when
// upgrading an existing state directory without new flags.
func (cfg *Config) configureWorkloadPKI() error {
	cfg.WorkloadTrustDomain = cmp.Or(cfg.WorkloadTrustDomain, defaultWorkloadTrustDomain)
	cfg.WorkloadCACN = cmp.Or(cfg.WorkloadCACN, defaultWorkloadCACN)
	cfg.WorkloadURNPrefix = cmp.Or(cfg.WorkloadURNPrefix, defaultWorkloadURNPrefix)
	cfg.WorkloadKeyPrefix = cmp.Or(cfg.WorkloadKeyPrefix, defaultWorkloadKeyPrefix)
	if len(cfg.WorkloadTrustDomain) > 253 {
		return errors.New("workload trust domain too long")
	}
	for label := range strings.SplitSeq(cfg.WorkloadTrustDomain, ".") {
		if !trustDomainLabel.MatchString(label) {
			return errors.New("invalid workload trust domain")
		}
	}
	cn := cfg.WorkloadCACN
	if len(cn) > 64 || !utf8.ValidString(cn) || strings.TrimSpace(cn) != cn ||
		strings.IndexFunc(cn, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return errors.New("invalid workload CA common name")
	}
	if len(cfg.WorkloadURNPrefix) > 128 || !workloadURN.MatchString(cfg.WorkloadURNPrefix) {
		return errors.New("invalid workload URN prefix")
	}
	if len(cfg.WorkloadKeyPrefix) > 128 || !workloadKeyPath.MatchString(cfg.WorkloadKeyPrefix) {
		return errors.New("invalid workload key prefix")
	}
	return nil
}

type workloadPKI struct {
	key       ed25519.PrivateKey
	cert      *x509.Certificate
	pem       []byte
	sealer    cipher.AEAD
	digestKey []byte
}

type storedCredential struct {
	protocol.WorkloadCredential
	SandboxID  string     `json:"sandbox_id"`
	Generation int64      `json:"generation"`
	Envelope   []byte     `json:"envelope,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func (s *Server) deriveWorkloadKey(domain string) []byte {
	mac := hmac.New(sha256.New, s.caKey.Seed())
	_, _ = mac.Write([]byte(s.cfg.WorkloadKeyPrefix + domain))
	return mac.Sum(nil)
}

func (s *Server) loadWorkloadPKI() error {
	// Domain-separated derivation keeps the independent workload CA stable
	// across backups and failover using the existing pinned identity bundle.
	key := ed25519.NewKeyFromSeed(s.deriveWorkloadKey("certificate-authority"))
	number := new(big.Int).SetBytes(s.deriveWorkloadKey("ca-serial")[:16])
	ca := &x509.Certificate{
		SerialNumber: number, Subject: pkix.Name{CommonName: s.cfg.WorkloadCACN},
		NotBefore: s.ca.NotBefore, NotAfter: s.ca.NotAfter, IsCA: true,
		BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.deriveWorkloadKey("management-envelope"))
	if err != nil {
		return err
	}
	sealer, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	s.workload = workloadPKI{key: key, cert: cert, pem: encodePEM("CERTIFICATE", raw), sealer: sealer,
		digestKey: s.deriveWorkloadKey("idempotency")}
	return nil
}

// The CA public key identifies the derivation prefix and the control key
// without storing either. Both process and credential envelopes depend on it.
type workloadPKIIdentity struct {
	CAPublicKeySHA256 string `json:"ca_public_key_sha256"`
	TrustDomain       string `json:"trust_domain"`
	CACN              string `json:"ca_cn"`
	URNPrefix         string `json:"urn_prefix"`
}

func (s *Server) bindWorkloadPKI() error {
	cfg := s.cfg
	digest := sha256.Sum256(s.workload.cert.RawSubjectPublicKeyInfo)
	raw, err := json.Marshal(workloadPKIIdentity{
		CAPublicKeySHA256: hex.EncodeToString(digest[:]),
		TrustDomain:       cfg.WorkloadTrustDomain,
		CACN:              cfg.WorkloadCACN,
		URNPrefix:         cfg.WorkloadURNPrefix,
	})
	if err != nil {
		return err
	}
	tx, err := s.store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var existing string
	err = tx.QueryRow("SELECT value FROM settings WHERE key='workload_pki_identity'").Scan(&existing)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return err
	}
	if !missing && existing == string(raw) {
		return tx.Commit()
	}

	// Only legacy defaults can be inferred from an unbound populated store.
	legacy := cfg.WorkloadTrustDomain == defaultWorkloadTrustDomain && cfg.WorkloadCACN == defaultWorkloadCACN &&
		cfg.WorkloadURNPrefix == defaultWorkloadURNPrefix && cfg.WorkloadKeyPrefix == defaultWorkloadKeyPrefix
	if !missing || !legacy {
		var found int
		err = tx.QueryRow("SELECT 1 FROM objects WHERE kind IN ('workload-credential','managed-process') LIMIT 1").Scan(&found)
		if err == nil {
			return errors.New("workload PKI identity changed or unverified with existing credentials or processes; restore the original configuration and keys")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if missing {
		_, err = tx.Exec("INSERT INTO settings(key,value) VALUES('workload_pki_identity',$1)", string(raw))
	} else {
		_, err = tx.Exec("UPDATE settings SET value=$1 WHERE key='workload_pki_identity'", string(raw))
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func encodePEM(typ string, value []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: value})
}

func (p workloadPKI) seal(kind, id string, value any) ([]byte, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return p.sealer.Seal(nil, nil, b, []byte(kind+"/"+id)), nil
}

func (p workloadPKI) open(kind, id string, envelope []byte, dst any) error {
	b, err := p.sealer.Open(nil, nil, envelope, []byte(kind+"/"+id))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func (s *Server) issueWorkload(q querier, b protocol.Sandbox, ttl int) (storedCredential, error) {
	if b.WorkloadIdentity == nil {
		return storedCredential{}, fail(400, "invalid_request", "missing workload identity")
	}
	id := *b.WorkloadIdentity
	if id.Instance == "" {
		id.Instance = b.ID
	}
	// Recheck persisted identities, including the actual default instance,
	// before generating keys or accepting a TTL override during rotation.
	if err := id.Validate(); err != nil {
		return storedCredential{}, fail(400, "invalid_request", err.Error())
	}
	if ttl == 0 {
		ttl = id.TTLSeconds
	}
	if ttl == 0 {
		ttl = s.cfg.WorkloadTTLSeconds
	}
	if ttl == 0 {
		ttl = 900
	}
	if ttl < 1 || ttl > protocol.MaxWorkloadTTLSeconds {
		return storedCredential{}, fail(400, "invalid_request", "invalid workload certificate TTL")
	}
	now := s.now().UTC()
	expires := minTime(now.Add(time.Duration(ttl)*time.Second), s.workload.cert.NotAfter).Truncate(time.Second)
	if !expires.After(now) {
		return storedCredential{}, errors.New("workload CA expires before requested credential")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return storedCredential{}, err
	}
	number, err := serial()
	if err != nil {
		return storedCredential{}, err
	}
	binding, err := id.BindingJSON()
	if err != nil {
		return storedCredential{}, err
	}
	cert := &x509.Certificate{
		SerialNumber: number, NotBefore: now.Add(-time.Minute), NotAfter: expires,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{
			{Scheme: "spiffe", Host: s.cfg.WorkloadTrustDomain, Path: "/" + b.Project + "/sandbox/" + b.ID},
			{Scheme: "urn", Opaque: strings.TrimPrefix(s.cfg.WorkloadURNPrefix, "urn:") + base64.RawURLEncoding.EncodeToString(binding)},
		},
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, s.workload.cert, key.Public(), s.workload.key)
	if err != nil {
		return storedCredential{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return storedCredential{}, err
	}
	fingerprint := sha256.Sum256(raw)
	meta := protocol.WorkloadCredential{Serial: number.Text(16), Fingerprint: hex.EncodeToString(fingerprint[:]), ExpiresAt: expires}
	files := []protocol.SecretFile{}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"client.crt", encodePEM("CERTIFICATE", raw)}, {"client.key", encodePEM("PRIVATE KEY", keyDER)}, {"ca.crt", s.workload.pem},
	} {
		files = append(files, protocol.SecretFile{TargetPath: protocol.SecretRoot + "/mtls/" + f.name, ContentBase64: base64.StdEncoding.EncodeToString(f.data)})
	}
	envelope, err := s.workload.seal("credential", meta.Serial, files)
	if err != nil {
		return storedCredential{}, err
	}
	value := storedCredential{WorkloadCredential: meta, SandboxID: b.ID, Generation: b.Generation, Envelope: envelope}
	return value, put(q, "workload-credential", meta.Serial, value)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *Server) revokeWorkload(q querier, sandboxID, exceptSerial string) error {
	values, err := list[storedCredential](q, "workload-credential")
	if err != nil {
		return err
	}
	now := s.now().UTC()
	for _, value := range values {
		if value.SandboxID != sandboxID || value.Serial == exceptSerial || value.RevokedAt != nil {
			continue
		}
		value.Envelope = nil
		if now.Before(value.ExpiresAt) {
			value.RevokedAt = &now
		}
		if err := put(q, "workload-credential", value.Serial, value); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) rotateWorkload(w http.ResponseWriter, r *http.Request, a actor, id string) error {
	b, err := s.workloadSandbox(a, id)
	if err != nil {
		return err
	}
	if !canWrite(a, b.Owner) {
		return fail(403, "forbidden", "write role required")
	}
	key, err := idempotencyKey(r)
	if err != nil {
		return err
	}
	var req struct {
		TTLSeconds int `json:"ttl_seconds,omitempty"`
	}
	if err = readJSON(r, &req, true); err != nil {
		return err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	scope, digest := "credentials/"+id, hash(string(payload))
	var credential protocol.WorkloadCredential
	err = s.tx(func(tx *storeTx) error {
		serial, e := idempotencyResult(tx, a, scope, key, digest)
		if e != nil {
			return e
		}
		if serial != "" {
			value, e := get[storedCredential](tx, "workload-credential", serial)
			credential = value.WorkloadCredential
			return e
		}
		if b.WorkloadIdentity == nil {
			return fail(409, "workload_identity_required", "sandbox has no workload identity")
		}
		if !workloadReady(b) {
			return fail(409, "sandbox_not_ready", "sandbox must be running and ready")
		}
		value, e := s.issueWorkload(tx, b, req.TTLSeconds)
		if e != nil {
			return e
		}
		credential = value.WorkloadCredential
		// Keep the installed credential valid until the guest confirms rotation.
		// Pending superseded deliveries have never been acknowledged.
		values, e := list[storedCredential](tx, "workload-credential")
		if e != nil {
			return e
		}
		now := s.now().UTC()
		for _, old := range values {
			if old.SandboxID == b.ID && old.Serial != value.Serial && old.RevokedAt == nil && len(old.Envelope) > 0 {
				old.Envelope, old.RevokedAt = nil, &now
				if e = put(tx, "workload-credential", old.Serial, old); e != nil {
					return e
				}
			}
		}
		if e := saveIdempotency(tx, a, scope, key, digest, value.Serial); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "workload.rotate", id)
	})
	if err != nil {
		return err
	}
	write(w, http.StatusAccepted, credential)
	return nil
}

func (s *Server) pki(w http.ResponseWriter, r *http.Request) error {
	if r.URL.Path == "/v1/pki/workload-ca" {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, err := w.Write(s.workload.pem)
		return err
	}
	format := r.URL.Query().Get("format")
	if format == "" && strings.Contains(r.Header.Get("Accept"), "application/pkix-crl") {
		format = "crl"
	}
	if format != "" && format != "json" && format != "crl" {
		return fail(400, "invalid_request", "format must be json or crl")
	}
	values, err := list[storedCredential](s.store.db, "workload-credential")
	if err != nil {
		return err
	}
	type entry struct {
		protocol.WorkloadCredential
		RevokedAt time.Time `json:"revoked_at"`
	}
	entries := []entry{}
	var crl []x509.RevocationListEntry
	now := s.now().UTC().Truncate(time.Second)
	for _, value := range values {
		if value.RevokedAt == nil || !now.Before(value.ExpiresAt) {
			continue
		}
		entries = append(entries, entry{value.WorkloadCredential, *value.RevokedAt})
		n, ok := new(big.Int).SetString(value.Serial, 16)
		if !ok {
			return errors.New("invalid stored workload serial")
		}
		crl = append(crl, x509.RevocationListEntry{SerialNumber: n, RevocationTime: value.RevokedAt.Truncate(time.Second)})
	}
	if format != "crl" {
		write(w, 200, map[string]any{"revocations": entries})
		return nil
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(s.now().UnixNano()), ThisUpdate: now,
		NextUpdate: minTime(now.Add(time.Minute), s.workload.cert.NotAfter), RevokedCertificateEntries: crl}, s.workload.cert, s.workload.key)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	_, err = w.Write(der)
	return err
}
