package supplychain

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/attest"
	"github.com/aetherion/aetherion/pkg/pqc"
)

// ---- signing (CAP-SEC-023) ----

// SimpleSigning is the cosign "simple signing" payload format, so signatures carry the same
// claims cosign signs (identity and digest). AETHERION stores them; it does not push them to
// an OCI registry.
type SimpleSigning struct {
	Critical struct {
		Identity struct {
			DockerReference string `json:"docker-reference"`
		} `json:"identity"`
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
	Optional map[string]string `json:"optional"`
}

// Signature is a stored artifact signature with its verification state.
type Signature struct {
	ID        string    `json:"id"`
	KeyID     string    `json:"key_id"`
	Payload   string    `json:"payload"`   // base64
	Signature string    `json:"signature"` // base64
	SignedBy  string    `json:"signed_by"`
	CreatedAt time.Time `json:"created_at"`
	Valid     bool      `json:"valid"`
	Revoked   bool      `json:"key_revoked"`
}

// Sign signs an artifact with the organization's signing key.
func (s *Service) Sign(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, artifactID string) (*Signature, error) {
	a, err := s.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	var p SimpleSigning
	p.Critical.Identity.DockerReference = a.Name
	p.Critical.Image.DockerManifestDigest = a.Digest
	p.Critical.Type = "cosign container image signature"
	p.Optional = map[string]string{"signed_by": "aetherion", "artifact_id": a.ID, "signed_at": s.now().Format(time.RFC3339)}
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	keyID, sig, err := s.Blueprints.SignWithOrgKey(ctx, tx, tenantID, cellID, payload)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO sc_signatures (id, tenant_id, cell_id, artifact_id, key_id, payload, signature, signed_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, a.ID, keyID, payload, sig, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "artifact.signed", "artifact:"+a.ID, map[string]any{"key_id": keyID, "digest": a.Digest}); err != nil {
		return nil, err
	}
	return &Signature{ID: id, KeyID: keyID, Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(sig), SignedBy: actor, CreatedAt: s.now(), Valid: true}, nil
}

// Signatures lists and re-verifies an artifact's signatures. A signature is valid only when
// it verifies with an organization key and its payload names this artifact's digest.
func (s *Service) Signatures(ctx context.Context, tx pgx.Tx, tenantID string, a *Artifact) ([]Signature, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, key_id, payload, signature, signed_by, created_at FROM sc_signatures WHERE artifact_id=$1 ORDER BY created_at`, a.ID)
	if err != nil {
		return nil, err
	}
	type raw struct {
		sig      Signature
		pl, sigb []byte
	}
	rs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (raw, error) {
		var x raw
		return x, r.Scan(&x.sig.ID, &x.sig.KeyID, &x.pl, &x.sigb, &x.sig.SignedBy, &x.sig.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	out := []Signature{}
	for _, x := range rs {
		ok, revoked, err := s.Blueprints.VerifyOrgSignature(ctx, tx, tenantID, x.sig.KeyID, x.pl, x.sigb)
		if err != nil {
			return nil, err
		}
		var p SimpleSigning
		if json.Unmarshal(x.pl, &p) != nil || p.Critical.Image.DockerManifestDigest != a.Digest {
			ok = false
		}
		x.sig.Valid, x.sig.Revoked = ok, revoked
		x.sig.Payload, x.sig.Signature = base64.StdEncoding.EncodeToString(x.pl), base64.StdEncoding.EncodeToString(x.sigb)
		out = append(out, x.sig)
	}
	return out, nil
}

// ---- attestations (CAP-SEC-024) ----

// Attestation is a stored DSSE envelope with its verification state.
type Attestation struct {
	ID            string           `json:"id"`
	PredicateType string           `json:"predicate_type"`
	KeyID         string           `json:"key_id"`
	Source        string           `json:"source"`
	CreatedBy     string           `json:"created_by"`
	CreatedAt     time.Time        `json:"created_at"`
	Verified      bool             `json:"verified"`
	PostQuantum   bool             `json:"post_quantum"` // an ML-DSA-65 organization signature verified (CAP-SEC-031)
	Algorithms    []string         `json:"algorithms"`   // algorithms of the verified organization signatures
	Detail        string           `json:"detail"`
	Envelope      *attest.Envelope `json:"envelope,omitempty"`
}

// AttestInput asks AETHERION to sign a statement about an artifact.
type AttestInput struct {
	PredicateType string          `json:"predicate_type"`
	Predicate     json.RawMessage `json:"predicate"`
}

var knownPredicates = []string{attest.PredicateSLSAProvenance, "https://slsa.dev/provenance/v0.2", attest.PredicateCycloneDX, attest.PredicateSPDX, attest.PredicateVulnScan}

// Attest signs an in-toto statement about the artifact with the organization key.
func (s *Service) Attest(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, artifactID string, in AttestInput) (*Attestation, error) {
	a, err := s.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	in.PredicateType = strings.TrimSpace(in.PredicateType)
	if in.PredicateType == "" || len(in.PredicateType) > 300 || !strings.Contains(in.PredicateType, "://") {
		return nil, bad("predicate_type must be a URI such as %s", attest.PredicateSLSAProvenance)
	}
	var pred map[string]any
	if len(in.Predicate) == 0 || json.Unmarshal(in.Predicate, &pred) != nil {
		return nil, bad("predicate must be a JSON object")
	}
	if len(in.Predicate) > 1<<20 {
		return nil, bad("predicate is larger than 1 MiB")
	}
	if strings.HasPrefix(in.PredicateType, "https://slsa.dev/provenance/v1") {
		bd, _ := pred["buildDefinition"].(map[string]any)
		if bd == nil || bd["buildType"] == nil {
			return nil, bad("SLSA provenance v1 needs buildDefinition.buildType")
		}
	}
	st, err := attest.NewStatement(a.Name, a.Digest, in.PredicateType, json.RawMessage(in.Predicate))
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	env, err := attest.SignAll(st, func(msg []byte) (string, []byte, error) {
		return s.Blueprints.SignWithOrgKey(ctx, tx, tenantID, cellID, msg)
	}, func(msg []byte) (string, []byte, error) {
		return s.Blueprints.SignWithOrgPQKey(ctx, tx, tenantID, cellID, msg)
	})
	if err != nil {
		return nil, err
	}
	return s.storeAttestation(ctx, tx, tenantID, cellID, actor, a, in.PredicateType, env, "signed")
}

// ImportAttestation stores an externally produced DSSE envelope. It must name this artifact's
// digest. It counts as verified only if it verifies with an organization key.
func (s *Service) ImportAttestation(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, artifactID string, env *attest.Envelope) (*Attestation, error) {
	a, err := s.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	if env == nil || len(env.Signatures) == 0 {
		return nil, bad("envelope with at least one signature is required")
	}
	st, _, err := env.Decode()
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	if !st.Covers(a.Digest) {
		return nil, bad("the statement does not name this artifact's digest %s", a.Digest)
	}
	return s.storeAttestation(ctx, tx, tenantID, cellID, actor, a, st.PredicateType, env, "imported")
}

func (s *Service) storeAttestation(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, a *Artifact, predType string, env *attest.Envelope, source string) (*Attestation, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO sc_attestations (id, tenant_id, cell_id, artifact_id, predicate_type, envelope, key_id, source, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, a.ID, predType, raw, env.Signatures[0].KeyID, source, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "artifact.attested", "artifact:"+a.ID, map[string]any{"predicate_type": predType, "source": source, "attestation_id": id}); err != nil {
		return nil, err
	}
	return s.GetAttestation(ctx, tx, tenantID, a, id)
}

func (s *Service) verifyEnvelope(ctx context.Context, tx pgx.Tx, tenantID string, a *Artifact, env *attest.Envelope) (envCheck, error) {
	var revoked bool
	st, valid, err := env.VerifyAll(func(keyID string, msg, sig []byte) (bool, error) {
		ok, rev, err := s.Blueprints.VerifyOrgSignature(ctx, tx, tenantID, keyID, msg, sig)
		if ok && rev {
			revoked = true
			return false, err
		}
		return ok, err
	})
	switch {
	case err != nil && strings.Contains(err.Error(), "no valid signature") && revoked:
		return envCheck{detail: "signed by a revoked organization key"}, nil
	case err != nil && strings.Contains(err.Error(), "no valid signature"):
		return envCheck{detail: "not signed by an organization key"}, nil
	case err != nil:
		return envCheck{detail: err.Error()}, nil
	case !st.Covers(a.Digest):
		return envCheck{detail: "statement does not name this artifact's digest"}, nil
	}
	c := envCheck{ok: true, algorithms: []string{}}
	for _, k := range valid {
		alg := pqc.AlgEd25519
		if pqc.IsMLDSAKeyID(k) {
			alg, c.pq = pqc.AlgMLDSA65, true
		}
		if !slices.Contains(c.algorithms, alg) {
			c.algorithms = append(c.algorithms, alg)
		}
	}
	c.detail = "signature verified with organization key (" + strings.Join(c.algorithms, ", ") + ")"
	if revoked {
		c.detail += "; another signature is by a revoked key"
	}
	return c, nil
}

type envCheck struct {
	ok, pq     bool
	algorithms []string
	detail     string
}

// GetAttestation returns one attestation with its envelope.
func (s *Service) GetAttestation(ctx context.Context, tx pgx.Tx, tenantID string, a *Artifact, id string) (*Attestation, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	list, err := s.attestations(ctx, tx, tenantID, a, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, db.ErrNotFound
	}
	return &list[0], nil
}

// Attestations lists an artifact's attestations with verification state (no envelopes).
func (s *Service) Attestations(ctx context.Context, tx pgx.Tx, tenantID string, a *Artifact) ([]Attestation, error) {
	list, err := s.attestations(ctx, tx, tenantID, a, "")
	for i := range list {
		list[i].Envelope = nil
	}
	return list, err
}

func (s *Service) attestations(ctx context.Context, tx pgx.Tx, tenantID string, a *Artifact, id string) ([]Attestation, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, predicate_type, envelope, key_id, source, created_by, created_at FROM sc_attestations WHERE artifact_id=$1 AND ($2='' OR id::text=$2) ORDER BY created_at`, a.ID, id)
	if err != nil {
		return nil, err
	}
	type raw struct {
		at  Attestation
		env []byte
	}
	rs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (raw, error) {
		var x raw
		return x, r.Scan(&x.at.ID, &x.at.PredicateType, &x.env, &x.at.KeyID, &x.at.Source, &x.at.CreatedBy, &x.at.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	out := []Attestation{}
	for _, x := range rs {
		var env attest.Envelope
		if err := json.Unmarshal(x.env, &env); err != nil {
			return nil, err
		}
		x.at.Envelope = &env
		c, err := s.verifyEnvelope(ctx, tx, tenantID, a, &env)
		if err != nil {
			return nil, err
		}
		x.at.Verified, x.at.PostQuantum, x.at.Algorithms, x.at.Detail = c.ok, c.pq, c.algorithms, c.detail
		out = append(out, x.at)
	}
	return out, nil
}

// ---- policy (CAP-SEC-025 and admission) ----

// Policy is the organization's supply-chain admission policy.
type Policy struct {
	RequireSignature  bool `json:"require_signature"`
	RequireProvenance bool `json:"require_provenance"`
	RequireSBOM       bool `json:"require_sbom"`
	// RequirePostQuantum counts provenance only when an ML-DSA-65 signature verifies (CAP-SEC-031).
	RequirePostQuantum bool       `json:"require_post_quantum"`
	BlockSeverity      string     `json:"block_severity"`
	LicenseAllow       []string   `json:"license_allow"`
	LicenseDeny        []string   `json:"license_deny"`
	UnknownLicense     string     `json:"unknown_license"`
	Configured         bool       `json:"configured"`
	UpdatedBy          string     `json:"updated_by,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
}

// DefaultPolicy applies until an organization sets its own.
func DefaultPolicy() *Policy {
	return &Policy{RequireSignature: true, RequireSBOM: true, BlockSeverity: "critical", LicenseAllow: []string{},
		LicenseDeny: []string{"AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"}, UnknownLicense: "warn"}
}

// GetPolicy returns the stored policy or the default.
func (s *Service) GetPolicy(ctx context.Context, tx pgx.Tx) (*Policy, error) {
	p := &Policy{}
	err := tx.QueryRow(ctx, `SELECT require_signature, require_provenance, require_sbom, require_post_quantum, block_severity, license_allow, license_deny, unknown_license, updated_by, updated_at FROM sc_policy`).
		Scan(&p.RequireSignature, &p.RequireProvenance, &p.RequireSBOM, &p.RequirePostQuantum, &p.BlockSeverity, &p.LicenseAllow, &p.LicenseDeny, &p.UnknownLicense, &p.UpdatedBy, &p.UpdatedAt)
	if err == pgx.ErrNoRows {
		return DefaultPolicy(), nil
	}
	p.Configured = true
	return p, err
}

// PutPolicy stores the policy.
func (s *Service) PutPolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Policy) (*Policy, error) {
	if !slices.Contains([]string{"critical", "high", "medium", "low", "none"}, in.BlockSeverity) {
		return nil, bad("block_severity must be critical, high, medium, low or none")
	}
	if in.UnknownLicense == "" {
		in.UnknownLicense = "warn"
	}
	if in.UnknownLicense != "warn" && in.UnknownLicense != "deny" {
		return nil, bad("unknown_license must be warn or deny")
	}
	clean := func(l []string) ([]string, error) {
		out := []string{}
		for _, x := range l {
			x = strings.TrimSpace(x)
			if x == "" || len(x) > 100 || strings.ContainsAny(x, " ()") {
				return nil, bad("license ids must be single SPDX identifiers, got %q", x)
			}
			out = append(out, x)
		}
		return out, nil
	}
	var err error
	if in.LicenseAllow, err = clean(in.LicenseAllow); err != nil {
		return nil, err
	}
	if in.LicenseDeny, err = clean(in.LicenseDeny); err != nil {
		return nil, err
	}
	for _, d := range in.LicenseDeny {
		if slices.ContainsFunc(in.LicenseAllow, func(a string) bool { return strings.EqualFold(a, d) }) {
			return nil, bad("%s is on both the allow and deny list", d)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sc_policy (tenant_id, cell_id, require_signature, require_provenance, require_sbom, block_severity, license_allow, license_deny, unknown_license, updated_by, require_post_quantum)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (tenant_id) DO UPDATE SET require_signature=EXCLUDED.require_signature, require_provenance=EXCLUDED.require_provenance, require_sbom=EXCLUDED.require_sbom, require_post_quantum=EXCLUDED.require_post_quantum,
		  block_severity=EXCLUDED.block_severity, license_allow=EXCLUDED.license_allow, license_deny=EXCLUDED.license_deny, unknown_license=EXCLUDED.unknown_license,
		  updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, in.RequireSignature, in.RequireProvenance, in.RequireSBOM, in.BlockSeverity, in.LicenseAllow, in.LicenseDeny, in.UnknownLicense, actor, in.RequirePostQuantum); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "supplychain.policy_updated", "supplychain_policy", map[string]any{
		"require_signature": in.RequireSignature, "require_provenance": in.RequireProvenance, "require_sbom": in.RequireSBOM, "require_post_quantum": in.RequirePostQuantum, "block_severity": in.BlockSeverity,
		"license_allow": in.LicenseAllow, "license_deny": in.LicenseDeny, "unknown_license": in.UnknownLicense}); err != nil {
		return nil, err
	}
	return s.GetPolicy(ctx, tx)
}

// LicenseFinding is one component's license verdict.
type LicenseFinding struct {
	Component string         `json:"component"`
	Version   string         `json:"version"`
	License   string         `json:"license"`
	Verdict   LicenseVerdict `json:"verdict"`
}

// Licenses evaluates every component of the artifact's latest SBOM against the policy.
func (s *Service) Licenses(ctx context.Context, tx pgx.Tx, artifactID string, p *Policy) ([]LicenseFinding, map[string]int, error) {
	comps, err := s.Components(ctx, tx, artifactID)
	if err != nil {
		return nil, nil, err
	}
	out := []LicenseFinding{}
	counts := map[string]int{"allowed": 0, "denied": 0, "unknown": 0}
	for _, c := range comps {
		expr := strings.Join(c.Licenses, " AND ")
		if len(c.Licenses) > 1 {
			parts := make([]string, len(c.Licenses))
			for i, l := range c.Licenses {
				parts[i] = "(" + l + ")"
			}
			expr = strings.Join(parts, " AND ")
		}
		v := EvaluateLicense(expr, p.LicenseAllow, p.LicenseDeny)
		counts[string(v)]++
		out = append(out, LicenseFinding{Component: c.Name, Version: c.Version, License: strings.Join(c.Licenses, ", "), Verdict: v})
	}
	return out, counts, nil
}

// Check is one admission requirement's outcome.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | fail | warn | skipped
	Detail string `json:"detail"`
}

// Decision is the admission verdict for an artifact.
type Decision struct {
	ArtifactID      string         `json:"artifact_id"`
	Digest          string         `json:"digest"`
	Allowed         bool           `json:"allowed"`
	Checks          []Check        `json:"checks"`
	Vulnerabilities map[string]int `json:"vulnerabilities"`
	Licenses        map[string]int `json:"licenses"`
	Policy          *Policy        `json:"policy"`
	EvaluatedAt     time.Time      `json:"evaluated_at"`
}

// Verify evaluates the artifact against the policy: signature, provenance, SBOM presence,
// vulnerabilities at or above the blocking severity (excepted findings don't block), and
// licenses. Each failed requirement is named; nothing is silently skipped.
func (s *Service) Verify(ctx context.Context, tx pgx.Tx, tenantID, artifactID string) (*Decision, error) {
	a, err := s.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	p, err := s.GetPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	d := &Decision{ArtifactID: a.ID, Digest: a.Digest, Policy: p, EvaluatedAt: s.now(), Vulnerabilities: map[string]int{}, Licenses: map[string]int{}}
	add := func(name, status, detail string) { d.Checks = append(d.Checks, Check{name, status, detail}) }
	req := func(required bool) string {
		if required {
			return "fail"
		}
		return "warn"
	}

	sigs, err := s.Signatures(ctx, tx, tenantID, a)
	if err != nil {
		return nil, err
	}
	valid := slices.ContainsFunc(sigs, func(x Signature) bool { return x.Valid && !x.Revoked })
	switch {
	case valid:
		add("signature", "pass", "signed with an active organization key")
	case len(sigs) > 0:
		add("signature", req(p.RequireSignature), "signatures present but none verify with an active organization key")
	default:
		add("signature", req(p.RequireSignature), "not signed")
	}

	atts, err := s.Attestations(ctx, tx, tenantID, a)
	if err != nil {
		return nil, err
	}
	isProv := func(x Attestation) bool {
		return x.Verified && strings.HasPrefix(x.PredicateType, "https://slsa.dev/provenance/")
	}
	prov := slices.ContainsFunc(atts, isProv)
	pqProv := slices.ContainsFunc(atts, func(x Attestation) bool { return isProv(x) && x.PostQuantum })
	switch {
	case prov && p.RequirePostQuantum && !pqProv:
		add("provenance", req(p.RequireProvenance), "SLSA provenance verifies only with classical signatures; the policy requires ML-DSA-65")
	case pqProv:
		add("provenance", "pass", "verified SLSA provenance attestation (post-quantum signature)")
	case prov:
		add("provenance", "pass", "verified SLSA provenance attestation")
	default:
		add("provenance", req(p.RequireProvenance), "no verified SLSA provenance attestation")
	}

	if a.SBOM == nil {
		add("sbom", req(p.RequireSBOM), "no SBOM uploaded")
		add("vulnerabilities", "skipped", "no SBOM to match against advisories")
		add("licenses", "skipped", "no SBOM to evaluate")
	} else {
		add("sbom", "pass", a.SBOM.Format+" "+a.SBOM.SpecVersion+" with "+itoa(a.SBOM.Components)+" components")
		fs, err := s.Vulnerabilities(ctx, tx, a.ID)
		if err != nil {
			return nil, err
		}
		blocking := 0
		for _, f := range fs {
			if f.Excepted {
				d.Vulnerabilities["excepted"]++
				continue
			}
			d.Vulnerabilities[f.Severity]++
			if p.BlockSeverity != "none" && severityRank[f.Severity] >= severityRank[p.BlockSeverity] && f.Severity != "unknown" {
				blocking++
			}
		}
		switch {
		case blocking > 0:
			add("vulnerabilities", "fail", itoa(blocking)+" open finding(s) at or above "+p.BlockSeverity)
		case len(fs) > 0:
			add("vulnerabilities", "warn", itoa(len(fs))+" finding(s) below the blocking severity or excepted")
		default:
			add("vulnerabilities", "pass", "no known vulnerabilities in imported advisories")
		}
		_, counts, err := s.Licenses(ctx, tx, a.ID, p)
		if err != nil {
			return nil, err
		}
		d.Licenses = counts
		switch {
		case counts["denied"] > 0:
			add("licenses", "fail", itoa(counts["denied"])+" component(s) with a denied license")
		case counts["unknown"] > 0 && p.UnknownLicense == "deny":
			add("licenses", "fail", itoa(counts["unknown"])+" component(s) with no declared license")
		case counts["unknown"] > 0:
			add("licenses", "warn", itoa(counts["unknown"])+" component(s) with no declared license")
		default:
			add("licenses", "pass", "all component licenses allowed")
		}
	}
	d.Allowed = !slices.ContainsFunc(d.Checks, func(c Check) bool { return c.Status == "fail" })
	return d, nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
