// Package supplychain tracks software artifacts and their supply-chain facts: SBOM ingest and
// tracking (CAP-SEC-022), vulnerability matching against imported OSV advisories with
// time-boxed exceptions (CAP-SEC-021), artifact signing and verification with the
// organization's ed25519 key (CAP-SEC-023), in-toto/DSSE attestations including SLSA
// provenance (CAP-SEC-024), and license policy enforcement (CAP-SEC-025). Verify combines
// them into one admission decision.
//
// AETHERION does not generate SBOMs or fetch advisories itself: SBOMs come from a generator
// such as Syft, and advisories are imported in OSV format, so air-gapped installs work the
// same way. Only signatures and attestations made with the organization's own keys count as
// verified.
package supplychain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/attest"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

// Service wires the supply-chain module.
type Service struct {
	DB         *db.DB
	Evidence   *evidence.Service
	Blueprints *blueprint.Service
	Log        *slog.Logger
	Now        func() time.Time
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
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- artifacts ----

// Artifact is a tracked build output identified by digest.
type Artifact struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Digest    string    `json:"digest"`
	Kind      string    `json:"kind"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	SBOM      *SBOM     `json:"sbom,omitempty"`
	Signed    *bool     `json:"signed,omitempty"`
}

// ArtifactInput registers an artifact.
type ArtifactInput struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Kind   string `json:"kind"`
}

const artifactCols = `id::text, name, digest, kind, created_by, created_at`

func scanArtifact(r pgx.Row) (*Artifact, error) {
	var a Artifact
	err := r.Scan(&a.ID, &a.Name, &a.Digest, &a.Kind, &a.CreatedBy, &a.CreatedAt)
	return &a, err
}

// CreateArtifact registers an artifact; registering the same digest again returns it.
func (s *Service) CreateArtifact(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ArtifactInput) (*Artifact, bool, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 300 {
		return nil, false, bad("name is required (at most 300 characters)")
	}
	alg, h, err := attest.SplitDigest(in.Digest)
	if err != nil {
		return nil, false, bad("%s", err.Error())
	}
	digest := alg + ":" + h
	if in.Kind == "" {
		in.Kind = "container_image"
	}
	if !slices.Contains([]string{"container_image", "archive", "binary", "package", "other"}, in.Kind) {
		return nil, false, bad("kind must be container_image, archive, binary, package or other")
	}
	if a, err := scanArtifact(tx.QueryRow(ctx, `SELECT `+artifactCols+` FROM sc_artifacts WHERE digest=$1`, digest)); err == nil {
		return a, false, nil
	} else if err != pgx.ErrNoRows {
		return nil, false, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO sc_artifacts (id, tenant_id, cell_id, name, digest, kind, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, in.Name, digest, in.Kind, actor); err != nil {
		return nil, false, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "artifact.registered", "artifact:"+id, map[string]any{"name": in.Name, "digest": digest, "kind": in.Kind}); err != nil {
		return nil, false, err
	}
	a, err := s.GetArtifact(ctx, tx, id)
	return a, true, err
}

// GetArtifact returns an artifact with its latest SBOM summary.
func (s *Service) GetArtifact(ctx context.Context, tx pgx.Tx, id string) (*Artifact, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	a, err := scanArtifact(tx.QueryRow(ctx, `SELECT `+artifactCols+` FROM sc_artifacts WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if a.SBOM, err = s.latestSBOM(ctx, tx, id); err != nil && err != db.ErrNotFound {
		return nil, err
	}
	return a, nil
}

// Artifacts lists artifacts, newest first, optionally filtered by name substring.
func (s *Service) Artifacts(ctx context.Context, tx pgx.Tx, q string, before string, limit int) ([]Artifact, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+artifactCols+` FROM sc_artifacts WHERE ($1='' OR name ILIKE '%'||$1||'%') AND ($3='' OR (created_at,id) < (SELECT created_at,id FROM sc_artifacts WHERE id=nullif($3,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $2`, q, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Artifact, error) { a, err := scanArtifact(r); return *a, err })
	if out == nil {
		out = []Artifact{}
	}
	return out, err
}

// ---- SBOMs (CAP-SEC-022) ----

// SBOM is a stored SBOM's summary.
type SBOM struct {
	ID             string    `json:"id"`
	Format         string    `json:"format"`
	SpecVersion    string    `json:"spec_version"`
	DocumentSHA256 string    `json:"document_sha256"`
	Components     int       `json:"components"`
	EvidenceID     *string   `json:"evidence_id,omitempty"`
	UploadedBy     string    `json:"uploaded_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// MaxSBOMBytes caps an SBOM upload.
const MaxSBOMBytes = 20 << 20

func (s *Service) latestSBOM(ctx context.Context, tx pgx.Tx, artifactID string) (*SBOM, error) {
	var b SBOM
	err := tx.QueryRow(ctx, `SELECT id::text, format, spec_version, document_sha256, components, evidence_id::text, uploaded_by, created_at FROM sc_sboms WHERE artifact_id=$1 ORDER BY created_at DESC LIMIT 1`, artifactID).
		Scan(&b.ID, &b.Format, &b.SpecVersion, &b.DocumentSHA256, &b.Components, &b.EvidenceID, &b.UploadedBy, &b.CreatedAt)
	if err != nil {
		return nil, db.NotFound(err)
	}
	return &b, nil
}

// SBOMDiff is what changed between the previous SBOM and the new one.
type SBOMDiff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Changed []string `json:"changed"`
}

// UploadSBOM parses and stores an SBOM for an artifact. The document itself is kept as an
// evidence bundle; components are indexed for vulnerability and license checks.
func (s *Service) UploadSBOM(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, artifactID string, raw []byte) (*SBOM, *SBOMDiff, error) {
	a, err := s.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > MaxSBOMBytes {
		return nil, nil, bad("SBOM is larger than %d bytes", MaxSBOMBytes)
	}
	p, err := ParseSBOM(raw)
	if err != nil {
		return nil, nil, bad("%s", err.Error())
	}
	if len(p.Components) > 50000 {
		return nil, nil, bad("SBOM has more than 50000 components")
	}
	sum := sha256.Sum256(raw)
	docSHA := hex.EncodeToString(sum[:])
	if a.SBOM != nil && a.SBOM.DocumentSHA256 == docSHA {
		return a.SBOM, &SBOMDiff{Added: []string{}, Removed: []string{}, Changed: []string{}}, nil
	}
	var prev []Component
	if a.SBOM != nil {
		if prev, err = s.components(ctx, tx, a.SBOM.ID); err != nil {
			return nil, nil, err
		}
	}
	item, err := evidence.NewItem("sbom_document", json.RawMessage(raw))
	if err != nil {
		return nil, nil, bad("SBOM is not valid JSON")
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "artifact:" + a.ID, Kind: "sbom", CreatedAt: s.now(), Items: []evidence.BundleItem{item},
		Summary: map[string]any{"artifact": a.Name, "digest": a.Digest, "format": p.Format, "spec_version": p.SpecVersion, "components": len(p.Components), "document_sha256": docSHA}})
	if err != nil {
		return nil, nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO sc_sboms (id, tenant_id, cell_id, artifact_id, format, spec_version, document_sha256, components, evidence_id, uploaded_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, tenantID, cellID, a.ID, p.Format, p.SpecVersion, docSHA, len(p.Components), rec.ID, actor); err != nil {
		return nil, nil, err
	}
	// COPY is not allowed under row-level security; insert in batches through unnest instead.
	for start := 0; start < len(p.Components); start += 2000 {
		end := min(start+2000, len(p.Components))
		var cid, name, ver, purl, eco, pkg []string
		var lic []string
		for _, c := range p.Components[start:end] {
			l, _ := json.Marshal(c.Licenses)
			cid, name, ver, purl, eco, pkg, lic = append(cid, ids.New()), append(name, c.Name), append(ver, c.Version), append(purl, c.PURL), append(eco, c.Ecosystem), append(pkg, c.Package), append(lic, string(l))
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sc_components (id, tenant_id, cell_id, sbom_id, name, version, purl, ecosystem, package, licenses)
			SELECT u.id::uuid, $1, $2, $3, u.name, u.ver, u.purl, u.eco, u.pkg, ARRAY(SELECT jsonb_array_elements_text(u.lic::jsonb))
			FROM unnest($4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[]) AS u(id, name, ver, purl, eco, pkg, lic)`,
			tenantID, cellID, id, cid, name, ver, purl, eco, pkg, lic); err != nil {
			return nil, nil, err
		}
	}
	diff := diffComponents(prev, p.Components)
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "artifact.sbom_uploaded", "artifact:"+a.ID,
		map[string]any{"format": p.Format, "components": len(p.Components), "added": len(diff.Added), "removed": len(diff.Removed), "changed": len(diff.Changed), "evidence_id": rec.ID}); err != nil {
		return nil, nil, err
	}
	b, err := s.latestSBOM(ctx, tx, a.ID)
	return b, diff, err
}

func diffComponents(prev, cur []Component) *SBOMDiff {
	key := func(c Component) string {
		if c.Package != "" {
			return c.Ecosystem + "/" + c.Package
		}
		return c.Name
	}
	pv := map[string]string{}
	for _, c := range prev {
		pv[key(c)] = c.Version
	}
	d := &SBOMDiff{Added: []string{}, Removed: []string{}, Changed: []string{}}
	seen := map[string]bool{}
	for _, c := range cur {
		k := key(c)
		seen[k] = true
		v, ok := pv[k]
		switch {
		case !ok:
			d.Added = append(d.Added, k+"@"+c.Version)
		case v != c.Version:
			d.Changed = append(d.Changed, k+" "+v+" -> "+c.Version)
		}
	}
	for _, c := range prev {
		if !seen[key(c)] {
			d.Removed = append(d.Removed, key(c)+"@"+c.Version)
		}
	}
	return d
}

func (s *Service) components(ctx context.Context, tx pgx.Tx, sbomID string) ([]Component, error) {
	rows, err := tx.Query(ctx, `SELECT name, version, purl, ecosystem, package, licenses FROM sc_components WHERE sbom_id=$1 ORDER BY name, version`, sbomID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Component, error) {
		var c Component
		return c, r.Scan(&c.Name, &c.Version, &c.PURL, &c.Ecosystem, &c.Package, &c.Licenses)
	})
	if out == nil {
		out = []Component{}
	}
	return out, err
}

// Components returns the components of an artifact's latest SBOM.
func (s *Service) Components(ctx context.Context, tx pgx.Tx, artifactID string) ([]Component, error) {
	b, err := s.latestSBOM(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	return s.components(ctx, tx, b.ID)
}

// WhereUsed finds artifacts whose latest SBOM contains a package (by name or purl substring).
func (s *Service) WhereUsed(ctx context.Context, tx pgx.Tx, q string) ([]map[string]any, error) {
	q = strings.TrimSpace(q)
	if len(q) < 2 {
		return nil, bad("query needs at least 2 characters")
	}
	rows, err := tx.Query(ctx, `SELECT a.id::text, a.name, a.digest, c.name, c.version, c.purl FROM sc_components c
		JOIN sc_sboms b ON b.id=c.sbom_id JOIN sc_artifacts a ON a.id=b.artifact_id
		WHERE b.id=(SELECT id FROM sc_sboms WHERE artifact_id=a.id ORDER BY created_at DESC LIMIT 1)
		  AND (c.name ILIKE '%'||$1||'%' OR c.purl ILIKE '%'||$1||'%' OR c.package ILIKE '%'||$1||'%')
		ORDER BY a.name, c.name LIMIT 500`, q)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for rows.Next() {
		var id, an, dg, cn, cv, purl string
		if err := rows.Scan(&id, &an, &dg, &cn, &cv, &purl); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"artifact_id": id, "artifact": an, "digest": dg, "component": cn, "version": cv, "purl": purl})
	}
	return out, rows.Err()
}
