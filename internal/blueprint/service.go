package blueprint

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/pqc"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Statuses of a blueprint version.
const (
	StatusDraft     = "draft"
	StatusPublished = "published"
	StatusRetired   = "retired"
)

// Sealer encrypts key material (the secrets service implements it).
type Sealer interface {
	Seal(plaintext []byte, aad string) ([]byte, []byte, error)
	Open(nonce, ciphertext []byte, aad string) ([]byte, error)
}

// Service is the private blueprint registry (CAP-ENV-004).
type Service struct {
	DB       *db.DB
	Registry Describer
	Keys     Sealer
}

// Blueprint is a stored blueprint version.
type Blueprint struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Version       string          `json:"version"`
	Title         string          `json:"title"`
	Description   string          `json:"description"`
	Spec          json.RawMessage `json:"spec,omitempty"`
	Digest        string          `json:"digest"`
	Status        string          `json:"status"`
	Signature     *string         `json:"signature,omitempty"`
	KeyID         *string         `json:"key_id,omitempty"`
	CreatedBy     *string         `json:"created_by,omitempty"`
	PublishedBy   *string         `json:"published_by,omitempty"`
	PublishedAt   *time.Time      `json:"published_at,omitempty"`
	RetiredReason *string         `json:"retired_reason,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
	Resources     int             `json:"resources"`
	Order         []string        `json:"order,omitempty"`
}

// ErrState signals an operation not allowed in the blueprint's current status.
var ErrState = errors.New("blueprint state does not allow this operation")

// SigningKey is an organization's public verification key.
type SigningKey struct {
	KeyID     string     `json:"key_id"`
	Algorithm string     `json:"algorithm"`
	PublicKey string     `json:"public_key"` // base64 (raw 32-byte Ed25519 key, or 1952-byte ML-DSA-65 key)
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// SignedMessage is the exact byte string that is signed: a domain-separated statement that binds
// the package identity to the digest of its canonical spec.
func SignedMessage(name, version, digest string) []byte {
	return []byte("aetherion-blueprint-v1\n" + name + "\n" + version + "\n" + digest)
}

// Prepare parses (YAML/JSON source or JSON object), validates and digests a spec.
func (s *Service) Prepare(source string, obj json.RawMessage) (*Spec, string, []byte, error) {
	var spec *Spec
	var err error
	switch {
	case source != "":
		spec, err = Parse([]byte(source))
	case len(obj) > 0 && string(obj) != "null":
		spec, err = FromJSON(obj)
	default:
		err = errors.New("provide spec (JSON object) or source (YAML/JSON text)")
	}
	if err != nil {
		return nil, "", nil, &ValidationError{Problems: []Problem{{Path: "spec", Message: err.Error()}}}
	}
	if err := Validate(spec, s.Registry); err != nil {
		return spec, "", nil, err
	}
	digest, canon, err := Digest(spec)
	return spec, digest, canon, err
}

// Create stores a new draft version.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, spec *Spec, digest string, canon []byte, requestID string) (*Blueprint, error) {
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO blueprints(id,tenant_id,cell_id,name,version,title,description,spec,digest,status,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'draft',$10)`, id, tenantID, cellID, spec.Metadata.Name, spec.Metadata.Version,
		spec.Metadata.Title, spec.Metadata.Description, canon, digest, userID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "blueprint.create",
		Target: "blueprint:" + id, Outcome: "success", RequestID: requestID,
		Payload: map[string]any{"name": spec.Metadata.Name, "version": spec.Metadata.Version, "digest": digest}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Update replaces a draft's spec. Name and version may change while still a draft.
func (s *Service) Update(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, actor string, spec *Spec, digest string, canon []byte, requestID string) (*Blueprint, error) {
	tag, err := tx.Exec(ctx, `UPDATE blueprints SET name=$2,version=$3,title=$4,description=$5,spec=$6,digest=$7,updated_at=now()
		WHERE id=$1 AND status='draft'`, id, spec.Metadata.Name, spec.Metadata.Version, spec.Metadata.Title, spec.Metadata.Description, canon, digest)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, gerr := s.Get(ctx, tx, id); gerr != nil {
			return nil, gerr
		}
		return nil, fmt.Errorf("%w: only drafts can be edited; publish a new version instead", ErrState)
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "blueprint.update",
		Target: "blueprint:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"digest": digest}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Publish re-validates, signs and freezes a draft (CAP-ENV-002, CAP-ENV-005).
func (s *Service) Publish(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, userID, actor, requestID string) (*Blueprint, error) {
	var name, version, digest, status string
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT name,version,digest,status,spec FROM blueprints WHERE id=$1 FOR UPDATE`, id).Scan(&name, &version, &digest, &status, &raw); err != nil {
		return nil, db.NotFound(err)
	}
	if status != StatusDraft {
		return nil, fmt.Errorf("%w: blueprint is %s", ErrState, status)
	}
	spec, err := FromJSON(raw)
	if err != nil {
		return nil, err
	}
	// Providers may have changed since the draft was saved: validate again before signing.
	if err := Validate(spec, s.Registry); err != nil {
		return nil, err
	}
	d, _, err := Digest(spec)
	if err != nil {
		return nil, err
	}
	if d != digest {
		return nil, errors.New("stored digest does not match spec; refusing to sign")
	}
	keyID, priv, err := s.signingKey(ctx, tx, tenantID, cellID)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, SignedMessage(name, version, digest))
	if _, err := tx.Exec(ctx, `UPDATE blueprints SET status='published',signature=$2,key_id=$3,published_by=$4,published_at=now(),updated_at=now() WHERE id=$1`,
		id, sig, keyID, userID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "blueprint.publish",
		Target: "blueprint:" + id, Outcome: "success", RequestID: requestID,
		Payload: map[string]any{"name": name, "version": version, "digest": digest, "key_id": keyID, "algorithm": "ed25519"}}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "blueprint.published", requestID, "", map[string]any{"blueprint_id": id, "name": name, "version": version}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Retire stops new installs of a version. Versions are never deleted.
func (s *Service) Retire(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, actor, reason, requestID string) (*Blueprint, error) {
	tag, err := tx.Exec(ctx, `UPDATE blueprints SET status='retired',retired_reason=$2,updated_at=now() WHERE id=$1 AND status='published'`, id, reason)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, gerr := s.Get(ctx, tx, id); gerr != nil {
			return nil, gerr
		}
		return nil, fmt.Errorf("%w: only published versions can be retired", ErrState)
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "blueprint.retire",
		Target: "blueprint:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Verification is the result of checking a blueprint's provenance.
type Verification struct {
	Valid     bool     `json:"valid"`
	Digest    string   `json:"digest"`
	Computed  string   `json:"computed_digest"`
	KeyID     string   `json:"key_id,omitempty"`
	Algorithm string   `json:"algorithm,omitempty"`
	Problems  []string `json:"problems,omitempty"`
}

// Verify recomputes the digest from the stored spec and checks the Ed25519 signature against the
// organization's public key. Installation refuses anything that does not verify.
func (s *Service) Verify(ctx context.Context, tx pgx.Tx, id string) (*Verification, error) {
	var tenantID, name, version, digest string
	var raw, sig []byte
	var keyID *string
	if err := tx.QueryRow(ctx, `SELECT tenant_id,name,version,digest,spec,signature,key_id FROM blueprints WHERE id=$1`, id).Scan(&tenantID, &name, &version, &digest, &raw, &sig, &keyID); err != nil {
		return nil, db.NotFound(err)
	}
	v := &Verification{Digest: digest}
	spec, err := FromJSON(raw)
	if err != nil {
		v.Problems = append(v.Problems, "stored spec does not parse: "+err.Error())
		return v, nil
	}
	v.Computed, _, _ = Digest(spec)
	if v.Computed != digest {
		v.Problems = append(v.Problems, "digest mismatch: spec was modified after it was recorded")
	}
	if keyID == nil || len(sig) == 0 {
		v.Problems = append(v.Problems, "not signed (drafts are unsigned)")
		return v, nil
	}
	v.KeyID, v.Algorithm = *keyID, "ed25519"
	var pub []byte
	var revoked *time.Time
	if err := tx.QueryRow(ctx, `SELECT public_key,revoked_at FROM signing_keys WHERE tenant_id=$1 AND key_id=$2`, tenantID, *keyID).Scan(&pub, &revoked); err != nil {
		v.Problems = append(v.Problems, "signing key "+*keyID+" not found")
		return v, nil
	}
	if revoked != nil {
		v.Problems = append(v.Problems, "signing key "+*keyID+" was revoked")
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, SignedMessage(name, version, v.Computed), sig) {
		v.Problems = append(v.Problems, "signature does not verify")
	}
	v.Valid = len(v.Problems) == 0
	return v, nil
}

// signingKey returns the organization's active key, creating one on first use.
func (s *Service) signingKey(ctx context.Context, tx pgx.Tx, tenantID, cellID string) (string, ed25519.PrivateKey, error) {
	var keyID string
	var nonce, ct []byte
	err := tx.QueryRow(ctx, `SELECT key_id,nonce,private_key_ct FROM signing_keys WHERE tenant_id=$1 AND algorithm='ed25519' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`, tenantID).Scan(&keyID, &nonce, &ct)
	if err == nil {
		seed, err := s.Keys.Open(nonce, ct, keyAAD(tenantID, keyID))
		if err != nil {
			return "", nil, err
		}
		return keyID, ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(pub)
	keyID = "ed25519:" + hex.EncodeToString(sum[:8])
	nonce, ct, err = s.Keys.Seal(priv.Seed(), keyAAD(tenantID, keyID))
	if err != nil {
		return "", nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO signing_keys(id,tenant_id,cell_id,key_id,public_key,nonce,private_key_ct) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		ids.New(), tenantID, cellID, keyID, []byte(pub), nonce, ct); err != nil {
		return "", nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "signing_key.create",
		Target: "signing_key:" + keyID, Outcome: "success", Payload: map[string]any{"algorithm": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub)}}); err != nil {
		return "", nil, err
	}
	return keyID, priv, nil
}

func keyAAD(tenantID, keyID string) string { return "signing_key|" + tenantID + "|" + keyID }

// KeysList lists the organization's public keys.
func (s *Service) KeysList(ctx context.Context, tx pgx.Tx) ([]SigningKey, error) {
	rows, err := tx.Query(ctx, `SELECT key_id,algorithm,public_key,created_at,revoked_at FROM signing_keys ORDER BY algorithm='ed25519' DESC, created_at DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SigningKey, error) {
		var k SigningKey
		var pub []byte
		err := r.Scan(&k.KeyID, &k.Algorithm, &pub, &k.CreatedAt, &k.RevokedAt)
		k.PublicKey = base64.StdEncoding.EncodeToString(pub)
		return k, err
	})
}

const cols = `id,name,version,title,description,spec,digest,status,signature,key_id,created_by,published_by,published_at,retired_reason,created_at,updated_at`

func scan(r pgx.Row) (*Blueprint, error) {
	b := &Blueprint{}
	var sig []byte
	if err := r.Scan(&b.ID, &b.Name, &b.Version, &b.Title, &b.Description, &b.Spec, &b.Digest, &b.Status, &sig, &b.KeyID,
		&b.CreatedBy, &b.PublishedBy, &b.PublishedAt, &b.RetiredReason, &b.CreatedAt, &b.UpdatedAt); err != nil {
		return nil, err
	}
	if len(sig) > 0 {
		s := base64.StdEncoding.EncodeToString(sig)
		b.Signature = &s
	}
	if spec, err := FromJSON(b.Spec); err == nil {
		b.Resources = len(spec.Resources)
		b.Order, _ = Order(spec)
	}
	return b, nil
}

// Get loads one version.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Blueprint, error) {
	b, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM blueprints WHERE id=$1`, id))
	return b, db.NotFound(err)
}

// Resolve finds a version by name and version; an empty version means the newest published one.
func (s *Service) Resolve(ctx context.Context, tx pgx.Tx, name, version string) (*Blueprint, error) {
	var b *Blueprint
	var err error
	if version == "" {
		b, err = scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM blueprints WHERE name=$1 AND status='published' ORDER BY published_at DESC LIMIT 1`, name))
	} else {
		b, err = scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM blueprints WHERE name=$1 AND version=$2`, name, version))
	}
	return b, db.NotFound(err)
}

// List returns every version (newest first per name). Specs are omitted.
func (s *Service) List(ctx context.Context, tx pgx.Tx, status string) ([]Blueprint, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM blueprints WHERE ($1='' OR status=$1) ORDER BY name, created_at DESC LIMIT 500`, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Blueprint{}
	for rows.Next() {
		b, err := scan(rows)
		if err != nil {
			return nil, err
		}
		b.Spec = nil
		out = append(out, *b)
	}
	return out, rows.Err()
}

// SignWithOrgKey signs msg with the organization's active ed25519 key (created on first use).
// Other modules use it for signed statements such as audit anchors and exports.
func (s *Service) SignWithOrgKey(ctx context.Context, tx pgx.Tx, tenantID, cellID string, msg []byte) (string, []byte, error) {
	keyID, priv, err := s.signingKey(ctx, tx, tenantID, cellID)
	if err != nil {
		return "", nil, err
	}
	return keyID, ed25519.Sign(priv, msg), nil
}

// pqSigningKey returns the organization's active ML-DSA-65 key (CAP-SEC-031), creating it on
// first use. Like the Ed25519 key, the seed is sealed with the platform master key.
func (s *Service) pqSigningKey(ctx context.Context, tx pgx.Tx, tenantID, cellID string) (string, []byte, error) {
	var keyID string
	var nonce, ct []byte
	err := tx.QueryRow(ctx, `SELECT key_id,nonce,private_key_ct FROM signing_keys WHERE tenant_id=$1 AND algorithm=$2 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`, tenantID, pqc.AlgMLDSA65).Scan(&keyID, &nonce, &ct)
	if err == nil {
		seed, err := s.Keys.Open(nonce, ct, keyAAD(tenantID, keyID))
		return keyID, seed, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, err
	}
	seed, pub, err := pqc.NewMLDSAKey()
	if err != nil {
		return "", nil, err
	}
	keyID = pqc.MLDSAKeyID(pub)
	if nonce, ct, err = s.Keys.Seal(seed, keyAAD(tenantID, keyID)); err != nil {
		return "", nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO signing_keys(id,tenant_id,cell_id,key_id,algorithm,public_key,nonce,private_key_ct) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		ids.New(), tenantID, cellID, keyID, pqc.AlgMLDSA65, pub, nonce, ct); err != nil {
		return "", nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "signing_key.create",
		Target: "signing_key:" + keyID, Outcome: "success", Payload: map[string]any{"algorithm": pqc.AlgMLDSA65, "public_key": base64.StdEncoding.EncodeToString(pub)}}); err != nil {
		return "", nil, err
	}
	return keyID, seed, nil
}

// SignWithOrgPQKey signs with the organization's ML-DSA-65 key (CAP-SEC-031).
func (s *Service) SignWithOrgPQKey(ctx context.Context, tx pgx.Tx, tenantID, cellID string, msg []byte) (string, []byte, error) {
	keyID, seed, err := s.pqSigningKey(ctx, tx, tenantID, cellID)
	if err != nil {
		return "", nil, err
	}
	sig, err := pqc.SignMLDSA(seed, msg)
	return keyID, sig, err
}

// VerifyOrgSignature checks a signature made by one of the organization's keys, Ed25519 or
// ML-DSA-65, and reports whether that key has since been revoked.
func (s *Service) VerifyOrgSignature(ctx context.Context, tx pgx.Tx, tenantID, keyID string, msg, sig []byte) (ok, revoked bool, err error) {
	var alg string
	var pub []byte
	var rev *time.Time
	if err := tx.QueryRow(ctx, `SELECT algorithm,public_key,revoked_at FROM signing_keys WHERE tenant_id=$1 AND key_id=$2`, tenantID, keyID).Scan(&alg, &pub, &rev); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, false, nil
		}
		return false, false, err
	}
	switch alg {
	case pqc.AlgMLDSA65:
		return pqc.VerifyMLDSA(pub, msg, sig), rev != nil, nil
	case pqc.AlgEd25519:
		return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig), rev != nil, nil
	}
	return false, rev != nil, nil
}
