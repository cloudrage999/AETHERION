package extensions

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/internal/supplychain"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Install is an extension installed in an organization.
type Install struct {
	ID               string          `json:"id"`
	Package          string          `json:"package"`
	Version          string          `json:"version"`
	VersionID        string          `json:"version_id"`
	PreviousVersion  *string         `json:"previous_version,omitempty"`
	CandidateVersion *string         `json:"candidate_version,omitempty"`
	CanaryPercent    int             `json:"canary_percent"`
	UpdatePolicy     string          `json:"update_policy"`
	Status           string          `json:"status"`
	StatusReason     *string         `json:"status_reason,omitempty"`
	DependencyOf     *string         `json:"dependency_of,omitempty"`
	Config           map[string]any  `json:"config"`
	WebhookSecretRef *string         `json:"webhook_secret_ref,omitempty"`
	Lock             []Locked        `json:"lock"`
	ArtifactID       *string         `json:"artifact_id,omitempty"`
	Admission        json.RawMessage `json:"admission,omitempty"`
	Events           []string        `json:"events"`
	Webhook          bool            `json:"webhook"`
	InstalledBy      string          `json:"installed_by"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

const installSelect = `SELECT i.id::text, p.full_name, v.version, v.id::text, pv.version, cv.version, i.canary_percent, i.update_policy, i.status, i.status_reason,
	i.dependency_of::text, i.config, i.webhook_secret_ref, i.lock, i.artifact_id::text, i.admission, COALESCE(v.manifest->'events','[]'::jsonb),
	COALESCE((v.manifest->>'webhook')::boolean,false), i.installed_by, i.created_at, i.updated_at
	FROM ext_installs i JOIN ext_packages p ON p.id=i.package_id JOIN ext_versions v ON v.id=i.version_id
	LEFT JOIN ext_versions pv ON pv.id=i.previous_version_id LEFT JOIN ext_versions cv ON cv.id=i.candidate_version_id`

func scanInstall(r pgx.Row) (*Install, error) {
	var i Install
	var lock, events []byte
	if err := r.Scan(&i.ID, &i.Package, &i.Version, &i.VersionID, &i.PreviousVersion, &i.CandidateVersion, &i.CanaryPercent, &i.UpdatePolicy, &i.Status,
		&i.StatusReason, &i.DependencyOf, &i.Config, &i.WebhookSecretRef, &lock, &i.ArtifactID, &i.Admission, &events, &i.Webhook, &i.InstalledBy,
		&i.CreatedAt, &i.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(lock, &i.Lock)
	_ = json.Unmarshal(events, &i.Events)
	if i.Lock == nil {
		i.Lock = []Locked{}
	}
	if i.Events == nil {
		i.Events = []string{}
	}
	return &i, nil
}

// GetInstall loads an install by id.
func (s *Service) GetInstall(ctx context.Context, tx pgx.Tx, id string) (*Install, error) {
	if !ids.Valid(id) {
		return nil, notFound("install")
	}
	i, err := scanInstall(tx.QueryRow(ctx, installSelect+` WHERE i.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("install")
	}
	return i, err
}

// Installs lists the organization's installs.
func (s *Service) Installs(ctx context.Context, tx pgx.Tx) ([]Install, error) {
	rows, err := tx.Query(ctx, installSelect+` ORDER BY p.full_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Install{}
	for rows.Next() {
		i, err := scanInstall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *i)
	}
	return out, rows.Err()
}

// ---- resolution ----

type versionRow struct {
	id, pkgID, pkg, version, status, digest, sha string
	manifest                                     *Manifest
	sbom                                         []byte
}

// catalogFor loads every active version reachable from root through dependencies.
func (s *Service) catalogFor(ctx context.Context, tx pgx.Tx, tenantID, root string) (map[string][]Candidate, map[string]map[string]versionRow, error) {
	cat := map[string][]Candidate{}
	rowsBy := map[string]map[string]versionRow{}
	queue := []string{root}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if _, seen := rowsBy[name]; seen {
			continue
		}
		rowsBy[name] = map[string]versionRow{}
		rows, err := tx.Query(ctx, `SELECT v.id::text, p.id::text, p.full_name, v.version, v.status, v.digest, v.module_sha256, v.manifest_raw, v.sbom
			FROM ext_versions v JOIN ext_packages p ON p.id=v.package_id WHERE `+visible+` AND p.full_name=$2 AND v.status<>'revoked'`, tenantID, name)
		if err != nil {
			return nil, nil, err
		}
		var list []versionRow
		for rows.Next() {
			var vr versionRow
			var raw string
			if err := rows.Scan(&vr.id, &vr.pkgID, &vr.pkg, &vr.version, &vr.status, &vr.digest, &vr.sha, &raw, &vr.sbom); err != nil {
				rows.Close()
				return nil, nil, err
			}
			m, err := ParseManifest([]byte(raw))
			if err != nil {
				continue
			}
			vr.manifest = m
			list = append(list, vr)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
		for _, vr := range list {
			rowsBy[name][vr.version] = vr
			if vr.status != "active" {
				continue // yanked versions stay installed where pinned but are never chosen anew
			}
			v, err := ParseVersion(vr.version)
			if err != nil {
				continue
			}
			cat[name] = append(cat[name], Candidate{Version: v, Digest: vr.digest, Deps: vr.manifest.Dependencies})
			for d := range vr.manifest.Dependencies {
				queue = append(queue, d)
			}
		}
	}
	if len(rowsBy[root]) == 0 {
		return nil, nil, notFound("extension " + root)
	}
	return cat, rowsBy, nil
}

// pinnedVersions are the versions already installed (other than skip), which a new
// resolution must keep.
func (s *Service) pinnedVersions(ctx context.Context, tx pgx.Tx, skip string) (map[string]Version, error) {
	rows, err := tx.Query(ctx, `SELECT p.full_name, v.version FROM ext_installs i JOIN ext_packages p ON p.id=i.package_id JOIN ext_versions v ON v.id=i.version_id WHERE p.full_name<>$1`, skip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Version{}
	for rows.Next() {
		var n, v string
		if err := rows.Scan(&n, &v); err != nil {
			return nil, err
		}
		if pv, err := ParseVersion(v); err == nil {
			out[n] = pv
		}
	}
	return out, rows.Err()
}

// ---- admission ----

// Admission is the supply-chain decision for one version in one organization.
type Admission struct {
	Allowed         bool           `json:"allowed"`
	Reasons         []string       `json:"reasons"`
	Warnings        []string       `json:"warnings"`
	ArtifactID      string         `json:"artifact_id"`
	Signed          bool           `json:"signed"`
	SBOM            bool           `json:"sbom"`
	License         string         `json:"license"`
	LicenseVerdict  string         `json:"license_verdict"`
	Vulnerabilities map[string]int `json:"vulnerabilities"`
	Policy          string         `json:"policy"`
	CheckedAt       time.Time      `json:"checked_at"`
}

// admit registers the module as a supply-chain artifact (with its SBOM) and evaluates the
// organization's admission policy: signature (always required for extensions), SBOM,
// vulnerability severity and licenses of the extension and of its SBOM components.
func (s *Service) admit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, vr versionRow) (*Admission, error) {
	ad := &Admission{Signed: true, SBOM: vr.sbom != nil, License: vr.manifest.License, Vulnerabilities: map[string]int{}, Reasons: []string{}, Warnings: []string{}, CheckedAt: s.now()}
	if s.SupplyChain == nil {
		return nil, fmt.Errorf("supply chain service is not configured")
	}
	art, _, err := s.SupplyChain.CreateArtifact(ctx, tx, tenantID, cellID, actor, supplychain.ArtifactInput{Name: "extension:" + vr.pkg + "@" + vr.version, Digest: "sha256:" + vr.sha, Kind: "package"})
	if err != nil {
		return nil, err
	}
	ad.ArtifactID = art.ID
	if vr.sbom != nil && art.SBOM == nil {
		if _, _, err := s.SupplyChain.UploadSBOM(ctx, tx, tenantID, cellID, actor, art.ID, vr.sbom); err != nil {
			return nil, err
		}
	}
	pol, err := s.SupplyChain.GetPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	if pol.Configured {
		ad.Policy = "organization"
	} else {
		ad.Policy = "default"
	}
	if pol.RequireSBOM && vr.sbom == nil {
		ad.Reasons = append(ad.Reasons, "policy requires an SBOM and this version has none")
	}
	lv := supplychain.EvaluateLicense(vr.manifest.License, pol.LicenseAllow, pol.LicenseDeny)
	ad.LicenseVerdict = string(lv)
	switch {
	case lv == supplychain.LicenseDenied:
		ad.Reasons = append(ad.Reasons, "license "+vr.manifest.License+" is denied by policy")
	case lv == supplychain.LicenseUnknown && pol.UnknownLicense == "block":
		ad.Reasons = append(ad.Reasons, "license "+vr.manifest.License+" is not on the allow list")
	case lv == supplychain.LicenseUnknown:
		ad.Warnings = append(ad.Warnings, "license "+vr.manifest.License+" is not on the allow list")
	}
	if vr.sbom != nil {
		lf, _, err := s.SupplyChain.Licenses(ctx, tx, art.ID, pol)
		if err != nil {
			return nil, err
		}
		for _, f := range lf {
			if f.Verdict == supplychain.LicenseDenied {
				ad.Reasons = append(ad.Reasons, fmt.Sprintf("component %s %s has denied license %s", f.Component, f.Version, f.License))
			}
		}
		findings, err := s.SupplyChain.Vulnerabilities(ctx, tx, art.ID)
		if err != nil {
			return nil, err
		}
		block := sevRank[pol.BlockSeverity]
		for _, f := range findings {
			if f.Excepted {
				continue
			}
			ad.Vulnerabilities[f.Severity]++
			if block > 0 && sevRank[f.Severity] >= block {
				ad.Reasons = append(ad.Reasons, fmt.Sprintf("%s %s in %s %s", f.Severity, f.AdvisoryID, f.Component, f.Version))
			}
		}
	}
	ad.Allowed = len(ad.Reasons) == 0
	return ad, nil
}

var sevRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

// ---- install ----

// InstallInput installs a package.
type InstallInput struct {
	Package          string         `json:"package"`
	Constraint       string         `json:"constraint"`
	Config           map[string]any `json:"config"`
	UpdatePolicy     string         `json:"update_policy"`
	WebhookSecretRef string         `json:"webhook_secret_ref"`
}

// validateConfig checks values against the manifest's declared fields. Secret fields must be
// secret references; values are never accepted for them.
func validateConfig(m *Manifest, cfg map[string]any) (map[string]any, error) {
	if cfg == nil {
		cfg = map[string]any{}
	}
	for k := range cfg {
		if _, ok := m.Config[k]; !ok {
			return nil, bad("config %s is not declared by %s", k, m.Name)
		}
	}
	for k, f := range m.Config {
		v, ok := cfg[k]
		if !ok {
			if f.Required {
				return nil, bad("config %s is required", k)
			}
			continue
		}
		switch f.Type {
		case "string":
			sv, ok := v.(string)
			if !ok {
				return nil, bad("config %s must be a string", k)
			}
			if f.Secret && (sv == "" || !strings.Contains(sv, ":") || !secrets.ValidRef(sv)) {
				return nil, bad("config %s is secret: give a secret reference (local:, env:, vault:), never the value", k)
			}
		case "number":
			if _, ok := v.(float64); !ok {
				return nil, bad("config %s must be a number", k)
			}
		case "boolean":
			if _, ok := v.(bool); !ok {
				return nil, bad("config %s must be a boolean", k)
			}
		}
	}
	return cfg, nil
}

// Install resolves the package and its dependencies, admits every version that is not yet
// installed, and records the lockfile on the root install. Dependencies are installed as
// their own installs marked with dependency_of.
func (s *Service) Install(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in InstallInput) (*Install, error) {
	if in.Constraint == "" {
		in.Constraint = "*"
	}
	if in.UpdatePolicy == "" {
		in.UpdatePolicy = "manual"
	}
	if !slices.Contains([]string{"manual", "patch", "minor"}, in.UpdatePolicy) {
		return nil, bad("update_policy must be manual, patch or minor")
	}
	if in.WebhookSecretRef != "" && !secrets.ValidRef(in.WebhookSecretRef) {
		return nil, bad("webhook_secret_ref is not a valid secret reference")
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ext_installs i JOIN ext_packages p ON p.id=i.package_id WHERE p.full_name=$1 AND i.dependency_of IS NULL)`, in.Package).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, conflict("%s is already installed; upgrade it instead", in.Package)
	}
	cat, rowsBy, err := s.catalogFor(ctx, tx, tenantID, in.Package)
	if err != nil {
		return nil, err
	}
	pinned, err := s.pinnedVersions(ctx, tx, in.Package)
	if err != nil {
		return nil, err
	}
	lock, err := Resolve(in.Package, in.Constraint, cat, pinned)
	if err != nil {
		return nil, conflict("cannot resolve %s %s: %v", in.Package, in.Constraint, err)
	}
	rootRow := rowsBy[in.Package][versionOf(lock, in.Package)]
	cfg, err := validateConfig(rootRow.manifest, in.Config)
	if err != nil {
		return nil, err
	}
	if rootRow.manifest.Webhook && in.WebhookSecretRef == "" {
		return nil, bad("%s takes webhooks: give webhook_secret_ref, the secret used to verify their signatures", in.Package)
	}
	// Admit everything first so a refused dependency installs nothing.
	type plan struct {
		row versionRow
		ad  *Admission
	}
	var plans []plan
	for _, l := range lock {
		if _, isPinned := pinned[l.Name]; isPinned && l.Name != in.Package {
			continue
		}
		vr := rowsBy[l.Name][l.Version]
		ad, err := s.admit(ctx, tx, tenantID, cellID, actor, vr)
		if err != nil {
			return nil, err
		}
		if !ad.Allowed {
			_ = s.audit(ctx, tx, tenantID, cellID, actor, "extension.admission_refused", "extension:"+l.Name+"@"+l.Version, map[string]any{"reasons": ad.Reasons})
			return nil, forbidden("admission refused %s %s: %s", l.Name, l.Version, strings.Join(ad.Reasons, "; "))
		}
		plans = append(plans, plan{vr, ad})
	}
	rootID := ids.New()
	lockJSON, _ := json.Marshal(lock)
	// root first so dependencies can reference it
	for _, p := range plans {
		if p.row.pkg != in.Package {
			continue
		}
		adJSON, _ := json.Marshal(p.ad)
		var hook *string
		if in.WebhookSecretRef != "" {
			hook = &in.WebhookSecretRef
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ext_installs (id, tenant_id, cell_id, package_id, version_id, update_policy, config, webhook_secret_ref, lock, artifact_id, admission, installed_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, rootID, tenantID, cellID, p.row.pkgID, p.row.id, in.UpdatePolicy, cfg, hook, lockJSON, p.ad.ArtifactID, adJSON, actor); err != nil {
			return nil, err
		}
	}
	for _, p := range plans {
		if p.row.pkg == in.Package {
			continue
		}
		adJSON, _ := json.Marshal(p.ad)
		if _, err := tx.Exec(ctx, `INSERT INTO ext_installs (id, tenant_id, cell_id, package_id, version_id, dependency_of, lock, artifact_id, admission, installed_by)
			VALUES ($1,$2,$3,$4,$5,$6,'[]',$7,$8,$9)`, ids.New(), tenantID, cellID, p.row.pkgID, p.row.id, rootID, p.ad.ArtifactID, adJSON, actor); err != nil {
			return nil, err
		}
	}
	for _, p := range plans {
		if _, err := tx.Exec(ctx, `UPDATE ext_packages SET installs=installs+1 WHERE id=$1`, p.row.pkgID); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.installed", "extension_install:"+rootID, map[string]any{"package": in.Package,
		"version": versionOf(lock, in.Package), "constraint": in.Constraint, "lock": lock}); err != nil {
		return nil, err
	}
	return s.GetInstall(ctx, tx, rootID)
}

func versionOf(lock []Locked, name string) string {
	for _, l := range lock {
		if l.Name == name {
			return l.Version
		}
	}
	return ""
}

// UpgradeInput moves an install to a new version, optionally as a canary.
type UpgradeInput struct {
	Constraint    string `json:"constraint"`
	CanaryPercent int    `json:"canary_percent"`
}

// Upgrade resolves the highest version allowed by the constraint (keeping other installs
// pinned), admits it, and either switches to it or starts a canary that routes
// canary_percent of invocations to it.
func (s *Service) Upgrade(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in UpgradeInput) (*Install, error) {
	i, err := s.GetInstall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if i.DependencyOf != nil {
		return nil, conflict("%s is a dependency; upgrade the extension that needs it", i.Package)
	}
	if i.Status == "revoked" {
		return nil, conflict("install is revoked")
	}
	if in.CanaryPercent < 0 || in.CanaryPercent > 100 {
		return nil, bad("canary_percent must be 0-100")
	}
	if in.Constraint == "" {
		in.Constraint = "*"
	}
	cat, rowsBy, err := s.catalogFor(ctx, tx, tenantID, i.Package)
	if err != nil {
		return nil, err
	}
	pinned, err := s.pinnedVersions(ctx, tx, i.Package)
	if err != nil {
		return nil, err
	}
	lock, err := Resolve(i.Package, in.Constraint, cat, pinned)
	if err != nil {
		return nil, conflict("cannot resolve %s %s: %v", i.Package, in.Constraint, err)
	}
	target := versionOf(lock, i.Package)
	if target == i.Version {
		return nil, conflict("%s %s is already the installed version", i.Package, target)
	}
	for _, l := range lock {
		if _, ok := pinned[l.Name]; ok {
			continue
		}
		if l.Name != i.Package {
			return nil, conflict("version %s needs %s %s, which is not installed; install it first", target, l.Name, l.Version)
		}
	}
	vr := rowsBy[i.Package][target]
	if _, err := validateConfig(vr.manifest, i.Config); err != nil {
		return nil, bad("the current configuration does not fit %s: %v", target, err)
	}
	ad, err := s.admit(ctx, tx, tenantID, cellID, actor, vr)
	if err != nil {
		return nil, err
	}
	if !ad.Allowed {
		return nil, forbidden("admission refused %s %s: %s", i.Package, target, strings.Join(ad.Reasons, "; "))
	}
	adJSON, _ := json.Marshal(ad)
	lockJSON, _ := json.Marshal(lock)
	if in.CanaryPercent > 0 && in.CanaryPercent < 100 {
		_, err = tx.Exec(ctx, `UPDATE ext_installs SET candidate_version_id=$2, canary_percent=$3, admission=$4, updated_at=now() WHERE id=$1`, id, vr.id, in.CanaryPercent, adJSON)
	} else {
		_, err = tx.Exec(ctx, `UPDATE ext_installs SET previous_version_id=version_id, version_id=$2, candidate_version_id=NULL, canary_percent=0, admission=$3, lock=$4,
			artifact_id=$5, status=CASE WHEN status='quarantined' THEN 'active' ELSE status END, status_reason=NULL, updated_at=now() WHERE id=$1`, id, vr.id, adJSON, lockJSON, ad.ArtifactID)
	}
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.upgraded", "extension_install:"+id, map[string]any{"from": i.Version, "to": target, "canary_percent": in.CanaryPercent}); err != nil {
		return nil, err
	}
	return s.GetInstall(ctx, tx, id)
}

// Promote makes the canary version the installed version.
func (s *Service) Promote(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Install, error) {
	i, err := s.GetInstall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if i.CandidateVersion == nil {
		return nil, conflict("no canary in progress")
	}
	if _, err := tx.Exec(ctx, `UPDATE ext_installs SET previous_version_id=version_id, version_id=candidate_version_id, candidate_version_id=NULL, canary_percent=0,
		lock=(SELECT jsonb_agg(CASE WHEN e->>'name'=$2 THEN jsonb_set(jsonb_set(e,'{version}',to_jsonb(cv.version)),'{digest}',to_jsonb(cv.digest)) ELSE e END) FROM jsonb_array_elements(lock) e,
		ext_versions cv WHERE cv.id=ext_installs.candidate_version_id), updated_at=now() WHERE id=$1`, id, i.Package); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.promoted", "extension_install:"+id, map[string]any{"from": i.Version, "to": *i.CandidateVersion}); err != nil {
		return nil, err
	}
	return s.GetInstall(ctx, tx, id)
}

// Rollback aborts a canary, or returns to the previous version.
func (s *Service) Rollback(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) (*Install, error) {
	i, err := s.GetInstall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return i, s.rollback(ctx, tx, tenantID, cellID, actor, i, reason)
}

func (s *Service) rollback(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, i *Install, reason string) error {
	var from, to string
	switch {
	case i.CandidateVersion != nil:
		from, to = *i.CandidateVersion, i.Version
		if _, err := tx.Exec(ctx, `UPDATE ext_installs SET candidate_version_id=NULL, canary_percent=0, updated_at=now() WHERE id=$1`, i.ID); err != nil {
			return err
		}
	case i.PreviousVersion != nil:
		var st string
		if err := tx.QueryRow(ctx, `SELECT v.status FROM ext_installs i JOIN ext_versions v ON v.id=i.previous_version_id WHERE i.id=$1`, i.ID).Scan(&st); err != nil {
			return err
		}
		if st == "revoked" {
			return conflict("the previous version %s is revoked", *i.PreviousVersion)
		}
		from, to = i.Version, *i.PreviousVersion
		if _, err := tx.Exec(ctx, `UPDATE ext_installs SET version_id=previous_version_id, previous_version_id=version_id,
			lock=(SELECT jsonb_agg(CASE WHEN e->>'name'=$2 THEN jsonb_set(jsonb_set(e,'{version}',to_jsonb(pv.version)),'{digest}',to_jsonb(pv.digest)) ELSE e END) FROM jsonb_array_elements(lock) e,
			ext_versions pv WHERE pv.id=ext_installs.previous_version_id),
			status=CASE WHEN status='quarantined' THEN 'active' ELSE status END, status_reason=NULL, updated_at=now() WHERE id=$1`, i.ID, i.Package); err != nil {
			return err
		}
	default:
		return conflict("nothing to roll back to")
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "extension.rolled_back", "extension_install:"+i.ID, map[string]any{"from": from, "to": to, "reason": reason})
}

// SetStatus enables or disables an install. Quarantined installs are re-enabled the same way
// after review; revoked ones cannot be.
func (s *Service) SetStatus(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, enabled bool, reason string) (*Install, error) {
	i, err := s.GetInstall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if i.Status == "revoked" {
		return nil, conflict("install is revoked: the version was withdrawn by its publisher")
	}
	st, action := "disabled", "extension.disabled"
	if enabled {
		st, action = "active", "extension.enabled"
	}
	if _, err := tx.Exec(ctx, `UPDATE ext_installs SET status=$2, status_reason=NULLIF($3,''), updated_at=now() WHERE id=$1`, id, st, reason); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, action, "extension_install:"+id, map[string]any{"previous": i.Status, "reason": reason}); err != nil {
		return nil, err
	}
	return s.GetInstall(ctx, tx, id)
}

// Configure replaces the install's configuration.
func (s *Service) Configure(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, cfg map[string]any, webhookRef *string) (*Install, error) {
	i, err := s.GetInstall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	var raw string
	if err := tx.QueryRow(ctx, `SELECT manifest_raw FROM ext_versions WHERE id=$1`, i.VersionID).Scan(&raw); err != nil {
		return nil, err
	}
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		return nil, err
	}
	cfg, err = validateConfig(m, cfg)
	if err != nil {
		return nil, err
	}
	if webhookRef != nil && *webhookRef != "" && !secrets.ValidRef(*webhookRef) {
		return nil, bad("webhook_secret_ref is not a valid secret reference")
	}
	if _, err := tx.Exec(ctx, `UPDATE ext_installs SET config=$2, webhook_secret_ref=COALESCE(NULLIF($3,''), webhook_secret_ref), updated_at=now() WHERE id=$1`, id, cfg, strOr(webhookRef)); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.configured", "extension_install:"+id, map[string]any{"keys": keys}); err != nil {
		return nil, err
	}
	return s.GetInstall(ctx, tx, id)
}

func strOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Uninstall removes an install and the dependencies installed only for it. A package another
// install depends on cannot be removed.
func (s *Service) Uninstall(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) error {
	i, err := s.GetInstall(ctx, tx, id)
	if err != nil {
		return err
	}
	var users []string
	rows, err := tx.Query(ctx, `SELECT p.full_name FROM ext_installs i JOIN ext_packages p ON p.id=i.package_id
		WHERE i.id<>$1 AND i.dependency_of IS DISTINCT FROM $1 AND EXISTS (SELECT 1 FROM jsonb_array_elements(i.lock) e WHERE e->>'name'=$2)`, id, i.Package)
	if err != nil {
		return err
	}
	users, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(users) > 0 {
		return conflict("%s is needed by %s", i.Package, strings.Join(users, ", "))
	}
	// Dependencies of this install that no other install's lock references.
	if _, err := tx.Exec(ctx, `DELETE FROM ext_installs d WHERE d.dependency_of=$1 AND NOT EXISTS (
		SELECT 1 FROM ext_installs o JOIN ext_packages dp ON dp.id=d.package_id WHERE o.id<>$1 AND o.dependency_of IS DISTINCT FROM $1
		AND EXISTS (SELECT 1 FROM jsonb_array_elements(o.lock) e WHERE e->>'name'=dp.full_name))`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ext_installs SET dependency_of=NULL WHERE dependency_of=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ext_installs WHERE id=$1`, id); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "extension.uninstalled", "extension_install:"+id, map[string]any{"package": i.Package, "version": i.Version})
}

// ---- invocation ----

// Invocation is one run of an extension.
type Invocation struct {
	ID          string          `json:"id"`
	InstallID   string          `json:"install_id"`
	Package     string          `json:"package"`
	Version     string          `json:"version"`
	Canary      bool            `json:"canary"`
	Trigger     string          `json:"trigger"`
	TriggerRef  string          `json:"trigger_ref"`
	Status      string          `json:"status"`
	Input       json.RawMessage `json:"input"`
	Output      json.RawMessage `json:"output,omitempty"`
	Error       *string         `json:"error,omitempty"`
	Stderr      *string         `json:"stderr,omitempty"`
	DurationMS  *float64        `json:"duration_ms,omitempty"`
	JobID       *string         `json:"job_id,omitempty"`
	RequestedBy string          `json:"requested_by"`
	CreatedAt   time.Time       `json:"created_at"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
}

const invocationSelect = `SELECT x.id::text, x.install_id::text, p.full_name, v.version, x.canary, x.trigger, x.trigger_ref, x.status, x.input, x.output, x.error, x.stderr,
	x.duration_ms, x.job_id::text, x.requested_by, x.created_at, x.finished_at
	FROM ext_invocations x JOIN ext_versions v ON v.id=x.version_id JOIN ext_packages p ON p.id=v.package_id`

func scanInvocation(r pgx.Row) (*Invocation, error) {
	var x Invocation
	return &x, r.Scan(&x.ID, &x.InstallID, &x.Package, &x.Version, &x.Canary, &x.Trigger, &x.TriggerRef, &x.Status, &x.Input, &x.Output, &x.Error, &x.Stderr,
		&x.DurationMS, &x.JobID, &x.RequestedBy, &x.CreatedAt, &x.FinishedAt)
}

// GetInvocation loads one invocation.
func (s *Service) GetInvocation(ctx context.Context, tx pgx.Tx, id string) (*Invocation, error) {
	if !ids.Valid(id) {
		return nil, notFound("invocation")
	}
	x, err := scanInvocation(tx.QueryRow(ctx, invocationSelect+` WHERE x.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("invocation")
	}
	return x, err
}

// Invocations lists recent invocations of an install.
func (s *Service) Invocations(ctx context.Context, tx pgx.Tx, installID string, before string, limit int) ([]Invocation, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := tx.Query(ctx, invocationSelect+` WHERE x.install_id=$1 AND ($3='' OR (x.created_at,x.id) < (SELECT created_at,id FROM ext_invocations WHERE id=nullif($3,'')::uuid)) ORDER BY x.created_at DESC, x.id DESC LIMIT $2`, installID, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Invocation{}
	for rows.Next() {
		x, err := scanInvocation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// MaxPayload is the largest invocation payload.
const MaxPayload = 64 << 10

// canaryBucket deterministically maps an invocation to 0-99.
func canaryBucket(id string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return int(h.Sum32() % 100)
}

// Invoke queues a run of the install. Disabled, quarantined and revoked installs refuse (the
// refusal is recorded); during a canary a stable share of invocations runs the candidate.
func (s *Service) Invoke(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, installID, trigger, triggerRef string, payload json.RawMessage) (*Invocation, error) {
	i, err := s.GetInstall(ctx, tx, installID)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	if len(payload) > MaxPayload {
		return nil, bad("payload is limited to 64 KiB")
	}
	if !json.Valid(payload) {
		return nil, bad("payload must be JSON")
	}
	id := ids.New()
	versionID, canary := i.VersionID, false
	if i.CandidateVersion != nil && canaryBucket(id) < i.CanaryPercent {
		if err := tx.QueryRow(ctx, `SELECT candidate_version_id::text FROM ext_installs WHERE id=$1`, installID).Scan(&versionID); err != nil {
			return nil, err
		}
		canary = true
	}
	var vstatus, raw, sha, version string
	if err := tx.QueryRow(ctx, `SELECT status, manifest_raw, module_sha256, version FROM ext_versions WHERE id=$1`, versionID).Scan(&vstatus, &raw, &sha, &version); err != nil {
		return nil, err
	}
	refuse := ""
	switch {
	case i.Status != "active":
		refuse = "install is " + i.Status
		if i.StatusReason != nil {
			refuse += ": " + *i.StatusReason
		}
	case vstatus == "revoked":
		refuse = "version is revoked"
	}
	status := "queued"
	if refuse != "" {
		status = "refused"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ext_invocations (id, tenant_id, cell_id, install_id, version_id, canary, trigger, trigger_ref, status, input, error, requested_by, finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),$12, CASE WHEN $9='refused' THEN now() END)`, id, tenantID, cellID, installID, versionID, canary, trigger, triggerRef, status, payload, refuse, actor); err != nil {
		return nil, err
	}
	if refuse != "" {
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "extension.invocation_refused", "extension_install:"+installID, map[string]any{"reason": refuse, "trigger": trigger}); err != nil {
			return nil, err
		}
		return s.GetInvocation(ctx, tx, id)
	}
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		return nil, err
	}
	plain := map[string]any{}
	for k, v := range i.Config {
		if f, ok := m.Config[k]; ok && !f.Secret {
			plain[k] = v
		}
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "extension.invoke", "extension_invocation:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolExtension, Kind: jobs.KindExtInvoke,
		Key: "ext:" + id, MaxAttempts: 1, Input: jobs.ExtensionInput{InvocationID: id, InstallID: installID, Package: i.Package, Version: version, ModuleSHA256: sha,
			MemoryMB: m.Limits.MemoryMB, TimeoutSeconds: m.Limits.TimeoutSeconds, OutputKB: m.Limits.OutputKB, Trigger: trigger, TriggerRef: triggerRef,
			Payload: payload, Config: plain}})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE ext_invocations SET job_id=$2 WHERE id=$1`, id, jobID); err != nil {
		return nil, err
	}
	return s.GetInvocation(ctx, tx, id)
}

// JobModule returns the module and the resolved secret configuration for the extension job
// the worker holds. The module is read by the version the invocation recorded, and its hash
// is checked again by the worker.
func (s *Service) JobModule(ctx context.Context, job *workflow.Job) ([]byte, map[string]string, error) {
	var in jobs.ExtensionInput
	if err := json.Unmarshal(job.Input, &in); err != nil || job.Kind != jobs.KindExtInvoke {
		return nil, nil, bad("job is not an extension invocation")
	}
	var module []byte
	var raw string
	var cfg map[string]any
	if err := s.DB.InTenant(ctx, job.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT v.module, v.manifest_raw, i.config FROM ext_invocations x JOIN ext_versions v ON v.id=x.version_id JOIN ext_installs i ON i.id=x.install_id
			WHERE x.id=$1 AND x.job_id=$2`, in.InvocationID, job.ID).Scan(&module, &raw, &cfg)
	}); err != nil {
		return nil, nil, notFound("invocation module")
	}
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		return nil, nil, err
	}
	sec := map[string]string{}
	for k, f := range m.Config {
		ref, _ := cfg[k].(string)
		if !f.Secret || ref == "" {
			continue
		}
		if s.Secrets == nil {
			return nil, nil, fmt.Errorf("secrets are not configured")
		}
		v, err := s.Secrets.Resolve(ctx, job.TenantID, ref)
		if err != nil {
			return nil, nil, &Error{424, "secret for config " + k + " is unavailable"}
		}
		sec[k] = v
	}
	return module, sec, nil
}

// ---- health: canary rollback and quarantine ----

// Thresholds for automatic action.
const (
	canaryFailLimit     = 3 // failed canary invocations (in the last 10) that roll the canary back
	quarantineFailLimit = 5 // consecutive failures of the stable version that quarantine the install
)

func (s *Service) checkHealth(ctx context.Context, tx pgx.Tx, tenantID, cellID, installID string, canary bool) error {
	i, err := s.GetInstall(ctx, tx, installID)
	if err != nil {
		return err
	}
	if canary && i.CandidateVersion != nil {
		var failed int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='failed') FROM (SELECT status FROM ext_invocations WHERE install_id=$1 AND canary
			AND version_id=(SELECT candidate_version_id FROM ext_installs WHERE id=$1) AND status IN ('succeeded','failed') ORDER BY created_at DESC LIMIT 10) t`, installID).Scan(&failed); err != nil {
			return err
		}
		if failed >= canaryFailLimit {
			return s.rollback(ctx, tx, tenantID, cellID, "system:extensions", i, fmt.Sprintf("%d of the last canary invocations failed", failed))
		}
		return nil
	}
	if i.Status != "active" {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT status FROM ext_invocations WHERE install_id=$1 AND NOT canary
		AND version_id=(SELECT version_id FROM ext_installs WHERE id=$1) AND status IN ('succeeded','failed') ORDER BY created_at DESC LIMIT $2`, installID, quarantineFailLimit)
	if err != nil {
		return err
	}
	sts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(sts) < quarantineFailLimit || slices.Contains(sts, "succeeded") {
		return nil
	}
	reason := fmt.Sprintf("quarantined after %d consecutive failures", quarantineFailLimit)
	if _, err := tx.Exec(ctx, `UPDATE ext_installs SET status='quarantined', status_reason=$2, updated_at=now() WHERE id=$1`, installID, reason); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, "system:extensions", "extension.quarantined", "extension_install:"+installID, map[string]any{"reason": reason, "version": i.Version})
}

// ---- webhooks ----

// WebhookTarget returns the tenant of an install, for routing an inbound webhook.
func (s *Service) WebhookTarget(ctx context.Context, installID string) (tenantID, cellID string, err error) {
	if !ids.Valid(installID) {
		return "", "", notFound("install")
	}
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text, cell_id FROM ext_installs WHERE id=$1`, installID).Scan(&tenantID, &cellID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", notFound("install")
	}
	if err != nil {
		return "", "", err
	}
	return tenantID, cellID, nil
}

// Webhook verifies an inbound webhook (X-Aether-Signature: sha256=<hex HMAC of the body>
// with the install's webhook secret) and invokes the extension with the body as payload.
func (s *Service) Webhook(ctx context.Context, tx pgx.Tx, tenantID, cellID, installID, signature, delivery string, body []byte) (*Invocation, error) {
	i, err := s.GetInstall(ctx, tx, installID)
	if err != nil {
		return nil, err
	}
	if !i.Webhook || i.WebhookSecretRef == nil {
		return nil, notFound("webhook")
	}
	if s.Secrets == nil {
		return nil, fmt.Errorf("secrets are not configured")
	}
	secret, err := s.Secrets.Resolve(ctx, tenantID, *i.WebhookSecretRef)
	if err != nil || secret == "" {
		return nil, &Error{424, "webhook secret is unavailable"}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(signature)) {
		_ = s.audit(ctx, tx, tenantID, cellID, "webhook", "extension.webhook_rejected", "extension_install:"+installID, map[string]any{"reason": "bad signature"})
		return nil, &Error{401, "webhook signature does not verify"}
	}
	if delivery != "" {
		var dup bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ext_invocations WHERE install_id=$1 AND trigger='webhook' AND trigger_ref=$2)`, installID, delivery).Scan(&dup); err != nil {
			return nil, err
		}
		if dup {
			return nil, conflict("delivery %s was already received", delivery)
		}
	}
	payload := json.RawMessage(body)
	if !json.Valid(body) {
		b, _ := json.Marshal(map[string]string{"body": string(body)})
		payload = b
	}
	return s.Invoke(ctx, tx, tenantID, cellID, "webhook", installID, "webhook", delivery, payload)
}
