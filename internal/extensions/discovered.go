package extensions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Discovered is a package that a discovery source (CAP-EXT-014) offers. It is never installed
// from here: an extension must be published through the signed publish path first, and the
// assessment says what that would find.
type Discovered struct {
	EntityID     string         `json:"entity_id"`
	ConnectionID string         `json:"connection_id"`
	Kind         string         `json:"kind"` // extension | helm_chart | container_image | release
	Name         string         `json:"name"`
	Source       string         `json:"source"`
	Location     string         `json:"location"`
	Attrs        map[string]any `json:"attrs"`
	LastSeen     time.Time      `json:"last_seen"`
	Assessment   *Assessment    `json:"assessment,omitempty"`
}

// Assessment is the registry's view of a discovered extension bundle.
type Assessment struct {
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	Digest      string   `json:"digest"`
	Signature   string   `json:"signature"`             // valid | invalid | unknown_key | revoked_key | key_not_in_namespace
	Namespace   string   `json:"namespace"`             // mine | other_owner | unclaimed
	Published   string   `json:"published"`             // no | same_digest | different_digest
	Fingerprint string   `json:"fingerprint,omitempty"` // of the signing key, when known
	LookAlikeOf []string `json:"look_alike_of,omitempty"`
	Publishable bool     `json:"publishable"` // the namespace is mine, the signature valid and the version new
	Notes       []string `json:"notes"`
}

// DiscoveredPackages lists what the tenant's discovery sources found, optionally of one kind.
func (s *Service) DiscoveredPackages(ctx context.Context, tx pgx.Tx, tenantID, kind string) ([]Discovered, error) {
	q := `SELECT id::text, coalesce(connection_id::text,''), type, name, attrs, last_seen FROM entities
		WHERE provider='pkgsource' AND type LIKE 'package.%' AND type<>'package.source' AND lifecycle_state<>'missing'`
	args := []any{}
	if kind != "" {
		q += ` AND type=$1`
		args = append(args, "package."+kind)
	}
	rows, err := tx.Query(ctx, q+` ORDER BY type, name LIMIT 2000`, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Discovered, error) {
		var d Discovered
		var raw []byte
		err := r.Scan(&d.EntityID, &d.ConnectionID, &d.Kind, &d.Name, &raw, &d.LastSeen)
		d.Kind = strings.TrimPrefix(d.Kind, "package.")
		_ = json.Unmarshal(raw, &d.Attrs)
		d.Source, _ = d.Attrs["source"].(string)
		d.Location, _ = d.Attrs["location"].(string)
		return d, err
	})
	if err != nil {
		return nil, err
	}
	var names []string
	if rows, err := tx.Query(ctx, `SELECT p.full_name FROM ext_packages p WHERE `+visible, tenantID); err == nil {
		names, _ = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	for i := range out {
		if out[i].Kind != "extension" {
			continue
		}
		a, err := s.assess(ctx, tx, tenantID, out[i].Attrs, names)
		if err != nil {
			return nil, err
		}
		out[i].Assessment = a
		delete(out[i].Attrs, "signature")
	}
	return out, nil
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func (s *Service) assess(ctx context.Context, tx pgx.Tx, tenantID string, at map[string]any, names []string) (*Assessment, error) {
	a := &Assessment{Package: str(at, "package"), Version: str(at, "version"), Notes: []string{}}
	manifest := str(at, "manifest")
	if m, err := ParseManifest([]byte(manifest)); err != nil {
		a.Notes = append(a.Notes, "manifest does not validate: "+err.Error())
	} else {
		a.Package, a.Version = m.Name, m.Version
	}
	// The digest publishers sign, recomputed here from the manifest text and the part hashes the
	// source reported; it matches what Publish computes from the full bundle.
	h := sha256.Sum256([]byte(manifest))
	d := sha256.Sum256([]byte("aetherion-extension-v1\n" + hex.EncodeToString(h[:]) + "\n" + str(at, "module_sha256") + "\n" + str(at, "sbom_sha256") + "\n"))
	a.Digest = "sha256:" + hex.EncodeToString(d[:])
	if reported := str(at, "digest"); reported != "" && reported != a.Digest {
		a.Notes = append(a.Notes, "the digest the source reported differs from the recomputed one")
	}
	ns, _, _ := strings.Cut(a.Package, "/")
	var owner string
	err := tx.QueryRow(ctx, `SELECT owner_tenant::text FROM ext_namespaces WHERE name=$1`, ns).Scan(&owner)
	switch {
	case err == pgx.ErrNoRows:
		a.Namespace = "unclaimed"
	case err != nil:
		return nil, err
	case owner == tenantID:
		a.Namespace = "mine"
	default:
		a.Namespace = "other_owner"
	}
	a.Signature = "unknown_key"
	if keyID := str(at, "key_id"); ids.Valid(keyID) {
		var pubB64, keyNS, fp string
		var revoked *time.Time
		err := tx.QueryRow(ctx, `SELECT public_key, namespace, fingerprint, revoked_at FROM ext_publisher_keys WHERE id=$1`, keyID).Scan(&pubB64, &keyNS, &fp, &revoked)
		switch {
		case err == pgx.ErrNoRows:
		case err != nil:
			return nil, err
		case keyNS != ns:
			a.Signature, a.Fingerprint = "key_not_in_namespace", fp
		case revoked != nil:
			a.Signature, a.Fingerprint = "revoked_key", fp
		default:
			a.Fingerprint = fp
			pub, _ := ParsePublicKey(pubB64)
			if pub != nil && VerifySignature(pub, a.Digest, str(at, "signature")) == nil {
				a.Signature = "valid"
			} else {
				a.Signature = "invalid"
			}
		}
	}
	var digest string
	err = tx.QueryRow(ctx, `SELECT v.digest FROM ext_versions v JOIN ext_packages p ON p.id=v.package_id WHERE `+visible+` AND p.full_name=$2 AND v.version=$3`, tenantID, a.Package, a.Version).Scan(&digest)
	switch {
	case err == pgx.ErrNoRows:
		a.Published = "no"
	case err != nil:
		return nil, err
	case digest == a.Digest:
		a.Published = "same_digest"
	default:
		a.Published = "different_digest"
		a.Notes = append(a.Notes, "the registry holds this version with different content; do not use this copy")
	}
	_, short, _ := strings.Cut(a.Package, "/")
	for _, n := range names {
		_, nshort, _ := strings.Cut(n, "/")
		if n != a.Package && (LooksLike(a.Package, n) || (nshort != short && LooksLike(short, nshort))) {
			a.LookAlikeOf = append(a.LookAlikeOf, n)
		}
	}
	if len(a.LookAlikeOf) > 0 {
		a.Notes = append(a.Notes, "the name looks like a package already in the registry")
	}
	switch a.Signature {
	case "unknown_key":
		a.Notes = append(a.Notes, "the signing key is not registered in this registry")
	case "invalid":
		a.Notes = append(a.Notes, "the signature does not match the package content")
	}
	a.Publishable = a.Namespace == "mine" && a.Signature == "valid" && a.Published == "no" && len(a.LookAlikeOf) == 0
	return a, nil
}
