// Package extensions is the extension system: a manifest format, a registry of signed immutable
// packages with namespaces and publisher keys, a semver resolver with lockfiles, per-organization
// installs with admission checks, canary upgrades, rollback, quarantine and revocation, event and
// webhook triggers, trust scores from evidence, and invocations that run in the worker inside a
// WebAssembly sandbox with no file system or network access.
package extensions

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/supplychain"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Service wires extensions.
type Service struct {
	DB          *db.DB
	Engine      *workflow.Engine
	SupplyChain *supplychain.Service
	Secrets     interface {
		Resolve(ctx context.Context, tenantID, ref string) (string, error)
	}
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	case actor == "worker":
		return "worker"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- Namespaces and publisher keys (CAP-EXT-003, CAP-EXT-015) ----

// Namespace is a publisher namespace owned by one organization.
type Namespace struct {
	Name      string    `json:"name"`
	Verified  bool      `json:"verified"`
	Mine      bool      `json:"mine"`
	CreatedAt time.Time `json:"created_at"`
	Keys      []Key     `json:"keys,omitempty"`
}

// Key is a publisher signing key.
type Key struct {
	ID           string     `json:"id"`
	PublicKey    string     `json:"public_key"`
	Fingerprint  string     `json:"fingerprint"`
	AddedBy      string     `json:"added_by"`
	CreatedAt    time.Time  `json:"created_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason *string    `json:"revoke_reason,omitempty"`
}

// ClaimNamespace claims a namespace for the organization. Reserved names and look-alikes of
// existing namespaces are refused.
func (s *Service) ClaimNamespace(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, name string) (*Namespace, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !segRe.MatchString(name) {
		return nil, bad("namespace must be lowercase letters, digits and dashes (2-40)")
	}
	for _, r := range reserved {
		if Skeleton(name) == Skeleton(r) {
			return nil, forbidden("namespace %q is reserved", name)
		}
	}
	rows, err := tx.Query(ctx, `SELECT name FROM ext_namespaces`)
	if err != nil {
		return nil, err
	}
	existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, e := range existing {
		if e == name {
			return nil, conflict("namespace %s is taken", name)
		}
		if LooksLike(name, e) {
			return nil, conflict("namespace %s is too similar to existing namespace %s", name, e)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ext_namespaces (name, skeleton, owner_tenant, created_by) VALUES ($1,$2,$3,$4)`, name, Skeleton(name), tenantID, actor); err != nil {
		if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
			return nil, conflict("namespace %s is taken or too similar to an existing one", name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.namespace.claimed", "ext_namespace:"+name, nil); err != nil {
		return nil, err
	}
	return s.Namespace(ctx, tx, tenantID, name)
}

// Namespace loads a namespace; keys are listed for the owner.
func (s *Service) Namespace(ctx context.Context, tx pgx.Tx, tenantID, name string) (*Namespace, error) {
	var n Namespace
	var owner string
	if err := tx.QueryRow(ctx, `SELECT name, verified, owner_tenant::text, created_at FROM ext_namespaces WHERE name=$1`, name).Scan(&n.Name, &n.Verified, &owner, &n.CreatedAt); err != nil {
		return nil, notFound("namespace")
	}
	n.Mine = owner == tenantID
	if n.Mine {
		rows, err := tx.Query(ctx, `SELECT id::text, public_key, fingerprint, added_by, created_at, revoked_at, revoke_reason FROM ext_publisher_keys WHERE namespace=$1 ORDER BY created_at`, name)
		if err != nil {
			return nil, err
		}
		n.Keys, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Key, error) {
			var k Key
			return k, r.Scan(&k.ID, &k.PublicKey, &k.Fingerprint, &k.AddedBy, &k.CreatedAt, &k.RevokedAt, &k.RevokeReason)
		})
		if err != nil {
			return nil, err
		}
	}
	return &n, nil
}

// Namespaces lists the organization's namespaces.
func (s *Service) Namespaces(ctx context.Context, tx pgx.Tx, tenantID string) ([]Namespace, error) {
	rows, err := tx.Query(ctx, `SELECT name FROM ext_namespaces WHERE owner_tenant=$1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Namespace{}
	for _, n := range names {
		ns, err := s.Namespace(ctx, tx, tenantID, n)
		if err != nil {
			return nil, err
		}
		out = append(out, *ns)
	}
	return out, nil
}

func (s *Service) ownNamespace(ctx context.Context, tx pgx.Tx, tenantID, name string) error {
	var owner string
	if err := tx.QueryRow(ctx, `SELECT owner_tenant::text FROM ext_namespaces WHERE name=$1`, name).Scan(&owner); err != nil {
		return notFound("namespace")
	}
	if owner != tenantID {
		return forbidden("namespace %s belongs to another organization", name)
	}
	return nil
}

// AddKey registers a publisher public key on a namespace.
func (s *Service) AddKey(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, namespace, publicKey string) (*Key, error) {
	if err := s.ownNamespace(ctx, tx, tenantID, namespace); err != nil {
		return nil, err
	}
	pub, err := ParsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	k := &Key{ID: ids.New(), PublicKey: base64.StdEncoding.EncodeToString(pub), Fingerprint: Fingerprint(pub), AddedBy: actor}
	if err := tx.QueryRow(ctx, `INSERT INTO ext_publisher_keys (id, namespace, public_key, fingerprint, added_by) VALUES ($1,$2,$3,$4,$5) RETURNING created_at`,
		k.ID, namespace, k.PublicKey, k.Fingerprint, actor).Scan(&k.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "fingerprint") {
			return nil, conflict("this key is already registered")
		}
		return nil, err
	}
	return k, s.audit(ctx, tx, tenantID, cellID, actor, "extension.key.added", "ext_namespace:"+namespace, map[string]any{"fingerprint": k.Fingerprint})
}

// ---- Publishing (CAP-EXT-003, CAP-EXT-010, CAP-EXT-012) ----

// PublishInput is a package version to publish.
type PublishInput struct {
	Manifest   string `json:"manifest"`
	Module     string `json:"module"` // base64 WebAssembly module
	SBOM       string `json:"sbom,omitempty"`
	Signature  string `json:"signature"`
	KeyID      string `json:"key_id"`
	Visibility string `json:"visibility"` // public | private (first publish only)
}

// PackageVersion is a published version.
type PackageVersion struct {
	ID           string          `json:"id"`
	Package      string          `json:"package"`
	Version      string          `json:"version"`
	Manifest     json.RawMessage `json:"manifest"`
	ModuleSHA256 string          `json:"module_sha256"`
	ModuleSize   int             `json:"module_size"`
	HasSBOM      bool            `json:"has_sbom"`
	License      string          `json:"license"`
	Digest       string          `json:"digest"`
	KeyID        string          `json:"key_id"`
	Fingerprint  string          `json:"key_fingerprint"`
	Status       string          `json:"status"`
	StatusReason *string         `json:"status_reason,omitempty"`
	PublishedBy  string          `json:"published_by"`
	PublishedAt  time.Time       `json:"published_at"`
}

// MaxModule is the largest module accepted.
const MaxModule = 16 << 20

// Publish verifies and stores a new immutable version. The manifest must parse, the publisher
// must own the namespace, the signature must verify with an unrevoked namespace key, the module
// must be WebAssembly, an attached SBOM must parse, and a new package name must not imitate an
// existing one in another namespace.
func (s *Service) Publish(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in PublishInput) (*PackageVersion, error) {
	m, err := ParseManifest([]byte(in.Manifest))
	if err != nil {
		return nil, err
	}
	module, err := base64.StdEncoding.DecodeString(in.Module)
	if err != nil || len(module) < 8 {
		return nil, bad("module must be a base64 WebAssembly module")
	}
	if len(module) > MaxModule {
		return nil, bad("modules are limited to 16 MiB")
	}
	if string(module[:4]) != "\x00asm" {
		return nil, bad("module is not WebAssembly (missing \\0asm header)")
	}
	var sbom []byte
	if in.SBOM != "" {
		sbom = []byte(in.SBOM)
		if _, err := supplychain.ParseSBOM(sbom); err != nil {
			return nil, bad("sbom: %v", err)
		}
	}
	ns, name, _ := strings.Cut(m.Name, "/")
	if err := s.ownNamespace(ctx, tx, tenantID, ns); err != nil {
		return nil, err
	}
	if !ids.Valid(in.KeyID) {
		return nil, bad("key_id is required")
	}
	var pubB64, keyNS string
	var revoked *time.Time
	if err := tx.QueryRow(ctx, `SELECT public_key, namespace, revoked_at FROM ext_publisher_keys WHERE id=$1`, in.KeyID).Scan(&pubB64, &keyNS, &revoked); err != nil {
		return nil, notFound("publisher key")
	}
	if keyNS != ns {
		return nil, forbidden("key belongs to namespace %s", keyNS)
	}
	if revoked != nil {
		return nil, forbidden("key is revoked")
	}
	pub, _ := ParsePublicKey(pubB64)
	digest := Digest([]byte(in.Manifest), module, sbom)
	if err := VerifySignature(pub, digest, in.Signature); err != nil {
		return nil, err
	}
	var pkgID, vis string
	err = tx.QueryRow(ctx, `SELECT id::text, visibility FROM ext_packages WHERE full_name=$1`, m.Name).Scan(&pkgID, &vis)
	if err == pgx.ErrNoRows {
		vis = in.Visibility
		if vis == "" {
			vis = "private"
		}
		if vis != "public" && vis != "private" {
			return nil, bad("visibility must be public or private")
		}
		rows, err := tx.Query(ctx, `SELECT full_name, name, namespace FROM ext_packages WHERE namespace<>$1 AND (visibility='public' OR owner_tenant=$2)`, ns, tenantID)
		if err != nil {
			return nil, err
		}
		type pk struct{ full, name, ns string }
		others, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pk, error) {
			var p pk
			return p, r.Scan(&p.full, &p.name, &p.ns)
		})
		if err != nil {
			return nil, err
		}
		for _, o := range others {
			if o.name == name || LooksLike(name, o.name) {
				return nil, conflict("package %s imitates %s; choose a distinct name", m.Name, o.full)
			}
		}
		pkgID = ids.New()
		if _, err := tx.Exec(ctx, `INSERT INTO ext_packages (id, namespace, name, full_name, skeleton, owner_tenant, visibility, description) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			pkgID, ns, name, m.Name, Skeleton(m.Name), tenantID, vis, m.Description); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if _, err := tx.Exec(ctx, `UPDATE ext_packages SET description=$2 WHERE id=$1`, pkgID, m.Description); err != nil {
		return nil, err
	}
	manifestJSON, _ := json.Marshal(m)
	sum := sha256.Sum256(module)
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ext_versions (id, package_id, version, manifest, manifest_raw, module, module_sha256, module_size, sbom, license, digest, signature, key_id, published_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, id, pkgID, m.Version, manifestJSON, in.Manifest, module, hex.EncodeToString(sum[:]), len(module),
		sbom, m.License, digest, in.Signature, in.KeyID, actor); err != nil {
		if strings.Contains(err.Error(), "ext_versions_package_id_version_key") {
			return nil, conflict("%s %s is already published; versions are immutable", m.Name, m.Version)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.published", "extension:"+m.Name+"@"+m.Version, map[string]any{"digest": digest, "visibility": vis,
		"module_sha256": hex.EncodeToString(sum[:]), "sbom": sbom != nil}); err != nil {
		return nil, err
	}
	return s.Version(ctx, tx, tenantID, m.Name, m.Version)
}

const versionSelect = `SELECT v.id::text, p.full_name, v.version, v.manifest, v.module_sha256, v.module_size, v.sbom IS NOT NULL, v.license, v.digest,
	v.key_id::text, k.fingerprint, v.status, v.status_reason, v.published_by, v.published_at
	FROM ext_versions v JOIN ext_packages p ON p.id=v.package_id JOIN ext_publisher_keys k ON k.id=v.key_id`

func scanVersion(r pgx.Row) (*PackageVersion, error) {
	var v PackageVersion
	return &v, r.Scan(&v.ID, &v.Package, &v.Version, &v.Manifest, &v.ModuleSHA256, &v.ModuleSize, &v.HasSBOM, &v.License, &v.Digest, &v.KeyID, &v.Fingerprint,
		&v.Status, &v.StatusReason, &v.PublishedBy, &v.PublishedAt)
}

// visible is the registry visibility rule: public packages, and private ones of the caller.
const visible = `(p.visibility='public' OR p.owner_tenant=$1::uuid)`

// Version loads a version visible to the tenant.
func (s *Service) Version(ctx context.Context, tx pgx.Tx, tenantID, pkg, version string) (*PackageVersion, error) {
	v, err := scanVersion(tx.QueryRow(ctx, versionSelect+` WHERE `+visible+` AND p.full_name=$2 AND v.version=$3`, tenantID, pkg, version))
	if err == pgx.ErrNoRows {
		return nil, notFound("extension version")
	}
	return v, err
}

// Package is a registry entry.
type Package struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Namespace   string           `json:"namespace"`
	Verified    bool             `json:"publisher_verified"`
	Visibility  string           `json:"visibility"`
	Description string           `json:"description"`
	Installs    int64            `json:"installs"`
	Latest      *string          `json:"latest,omitempty"`
	Mine        bool             `json:"mine"`
	CreatedAt   time.Time        `json:"created_at"`
	Versions    []PackageVersion `json:"versions,omitempty"`
}

// Search lists packages visible to the tenant: the public marketplace plus private packages
// (CAP-EXT-012, CAP-EXT-013).
func (s *Service) Search(ctx context.Context, tx pgx.Tx, tenantID, q, scope string) ([]Package, error) {
	rows, err := tx.Query(ctx, `SELECT p.id::text, p.full_name, p.namespace, n.verified, p.visibility, p.description, p.installs,
		(SELECT v.version FROM ext_versions v WHERE v.package_id=p.id AND v.status='active' ORDER BY v.published_at DESC LIMIT 1), p.owner_tenant=$1::uuid, p.created_at
		FROM ext_packages p JOIN ext_namespaces n ON n.name=p.namespace
		WHERE `+visible+` AND ($2='' OR to_tsvector('simple', p.full_name||' '||p.description) @@ plainto_tsquery('simple',$2) OR p.full_name ILIKE '%'||$2||'%')
		AND ($3='' OR ($3='private' AND p.visibility='private') OR ($3='public' AND p.visibility='public') OR ($3='mine' AND p.owner_tenant=$1::uuid))
		ORDER BY n.verified DESC, p.installs DESC, p.full_name LIMIT 200`, tenantID, q, scope)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Package, error) {
		var p Package
		return p, r.Scan(&p.ID, &p.Name, &p.Namespace, &p.Verified, &p.Visibility, &p.Description, &p.Installs, &p.Latest, &p.Mine, &p.CreatedAt)
	})
}

// GetPackage loads a package with its versions.
func (s *Service) GetPackage(ctx context.Context, tx pgx.Tx, tenantID, name string) (*Package, error) {
	list, err := s.Search(ctx, tx, tenantID, "", "")
	if err != nil {
		return nil, err
	}
	for _, p := range list {
		if p.Name == name {
			rows, err := tx.Query(ctx, versionSelect+` WHERE `+visible+` AND p.full_name=$2 ORDER BY v.published_at DESC`, tenantID, name)
			if err != nil {
				return nil, err
			}
			p.Versions, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (PackageVersion, error) {
				v, err := scanVersion(r)
				return *v, err
			})
			return &p, err
		}
	}
	return nil, notFound("extension")
}

// ---- Revocation (CAP-EXT-016) ----

// Revoke revokes a version (or every version signed by a key) and propagates it at once to every
// organization that installed it: their installs become revoked and refuse to run.
func (s *Service) Revoke(ctx context.Context, tenantID, actor, pkg, version, keyID, reason string) (int, int, error) {
	if strings.TrimSpace(reason) == "" {
		return 0, 0, bad("a reason is required")
	}
	var versions, installs int
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		var vids []string
		switch {
		case keyID != "":
			var ns string
			if err := tx.QueryRow(ctx, `SELECT namespace FROM ext_publisher_keys WHERE id=$1`, keyID).Scan(&ns); err != nil {
				return notFound("publisher key")
			}
			if err := s.ownNamespace(ctx, tx, tenantID, ns); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE ext_publisher_keys SET revoked_at=now(), revoke_reason=$2 WHERE id=$1 AND revoked_at IS NULL`, keyID, reason); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT id::text FROM ext_versions WHERE key_id=$1 AND status<>'revoked'`, keyID)
			if err != nil {
				return err
			}
			if vids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
				return err
			}
		default:
			ns, _, _ := strings.Cut(pkg, "/")
			if err := s.ownNamespace(ctx, tx, tenantID, ns); err != nil {
				return err
			}
			var vid string
			if err := tx.QueryRow(ctx, `SELECT v.id::text FROM ext_versions v JOIN ext_packages p ON p.id=v.package_id WHERE p.full_name=$1 AND v.version=$2`, pkg, version).Scan(&vid); err != nil {
				return notFound("extension version")
			}
			vids = []string{vid}
		}
		if len(vids) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE ext_versions SET status='revoked', status_reason=$2 WHERE id = ANY($1::uuid[]) AND status<>'revoked'`, vids, reason)
		if err != nil {
			return err
		}
		versions = int(tag.RowsAffected())
		rows, err := tx.Query(ctx, `UPDATE ext_installs SET status='revoked', status_reason=$2, updated_at=now()
			WHERE (version_id = ANY($1::uuid[]) OR candidate_version_id = ANY($1::uuid[])) AND status<>'revoked'
			RETURNING tenant_id::text, cell_id, id::text`, vids, "publisher revoked: "+reason)
		if err != nil {
			return err
		}
		type hit struct{ tenant, cell, id string }
		hits, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (hit, error) {
			var h hit
			return h, r.Scan(&h.tenant, &h.cell, &h.id)
		})
		if err != nil {
			return err
		}
		installs = len(hits)
		for _, h := range hits {
			if err := s.audit(ctx, tx, h.tenant, h.cell, "system:extension-revocation", "extension.install.revoked", "extension_install:"+h.id,
				map[string]any{"reason": reason, "revoked_by_publisher": tenantID}); err != nil {
				return err
			}
		}
		var cell string
		_ = tx.QueryRow(ctx, `SELECT cell_id FROM organizations WHERE id=$1`, tenantID).Scan(&cell)
		return s.audit(ctx, tx, tenantID, cell, actor, "extension.revoked", "extension:"+pkg+"@"+version, map[string]any{"key_id": keyID, "versions": versions,
			"installs_revoked": installs, "reason": reason})
	})
	return versions, installs, err
}

// Yank hides a version from new installs without disabling existing ones.
func (s *Service) Yank(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, pkg, version, reason string) error {
	ns, _, _ := strings.Cut(pkg, "/")
	if err := s.ownNamespace(ctx, tx, tenantID, ns); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ext_versions v SET status='yanked', status_reason=$3 FROM ext_packages p WHERE p.id=v.package_id AND p.full_name=$1 AND v.version=$2 AND v.status='active'`,
		pkg, version, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return conflict("no active version %s of %s", version, pkg)
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "extension.yanked", "extension:"+pkg+"@"+version, map[string]any{"reason": reason})
}

// VerifyNamespace marks a namespace's publisher as verified (platform administrators only).
func (s *Service) VerifyNamespace(ctx context.Context, actor, name string, verified bool) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE ext_namespaces SET verified=$2 WHERE name=$1`, name, verified)
		if err == nil && tag.RowsAffected() == 0 {
			return notFound("namespace")
		}
		return err
	})
}
