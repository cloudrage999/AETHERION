package supplychain

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- advisories and vulnerability matching (CAP-SEC-021) ----

// OSV is the subset of the OSV schema (https://ossf.github.io/osv-schema/) AETHERION reads.
type OSV struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges           []Range         `json:"ranges"`
		Versions         []string        `json:"versions"`
		DatabaseSpecific json.RawMessage `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// AffectedPackage is the stored form of one OSV affected entry.
type AffectedPackage struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Ranges    []Range  `json:"ranges"`
	Versions  []string `json:"versions"`
}

// Advisory is a stored advisory.
type Advisory struct {
	ID         string            `json:"id"`
	Aliases    []string          `json:"aliases"`
	Summary    string            `json:"summary"`
	Severity   string            `json:"severity"`
	Affected   []AffectedPackage `json:"affected"`
	ModifiedAt *time.Time        `json:"modified_at,omitempty"`
	Withdrawn  bool              `json:"withdrawn"`
	ImportedAt time.Time         `json:"imported_at"`
}

// CVSS3Score computes the CVSS v3.0/v3.1 base score from a vector string. ok is false when the
// vector is not a complete v3 base vector.
func CVSS3Score(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if ok {
			m[k] = v
		}
	}
	look := func(k string, t map[string]float64) (float64, bool) { v, ok := t[m[k]]; return v, ok }
	av, ok1 := look("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := look("AC", map[string]float64{"L": 0.77, "H": 0.44})
	ui, ok3 := look("UI", map[string]float64{"N": 0.85, "R": 0.62})
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok4 := look("C", cia)
	i, ok5 := look("I", cia)
	a, ok6 := look("A", cia)
	scope := m["S"]
	pr, ok7 := look("PR", map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27})
	if scope == "C" {
		pr, ok7 = look("PR", map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5})
	}
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (scope != "U" && scope != "C") {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if scope == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	base := impact + expl
	if scope == "C" {
		base *= 1.08
	}
	return roundUp(math.Min(base, 10)), true
}

func roundUp(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}

// SeverityFromScore maps a CVSS score to a qualitative rating.
func SeverityFromScore(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return "unknown"
}

func osvSeverity(o *OSV) string {
	switch strings.ToUpper(o.DatabaseSpecific.Severity) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MODERATE", "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	}
	best := 0.0
	for _, sv := range o.Severity {
		if strings.HasPrefix(sv.Type, "CVSS_V3") {
			if sc, ok := CVSS3Score(sv.Score); ok && sc > best {
				best = sc
			}
		}
	}
	return SeverityFromScore(best)
}

// ImportResult summarizes an advisory import.
type ImportResult struct {
	Imported int      `json:"imported"`
	Updated  int      `json:"updated"`
	Skipped  int      `json:"skipped"`
	Errors   []string `json:"errors"`
}

// ParseAdvisories accepts one OSV object, an array of them, or {"vulns": [...]}.
func ParseAdvisories(raw []byte) ([]OSV, error) {
	trim := strings.TrimSpace(string(raw))
	var list []OSV
	switch {
	case strings.HasPrefix(trim, "["):
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, bad("advisories are not valid OSV JSON: %v", err)
		}
	case strings.HasPrefix(trim, "{"):
		var wrap struct {
			Vulns []OSV `json:"vulns"`
		}
		if err := json.Unmarshal(raw, &wrap); err == nil && len(wrap.Vulns) > 0 {
			list = wrap.Vulns
		} else {
			var one OSV
			if err := json.Unmarshal(raw, &one); err != nil {
				return nil, bad("advisory is not valid OSV JSON: %v", err)
			}
			list = []OSV{one}
		}
	default:
		return nil, bad("advisories must be OSV JSON")
	}
	if len(list) > 5000 {
		return nil, bad("at most 5000 advisories per import")
	}
	return list, nil
}

// ImportAdvisories upserts OSV advisories. An advisory is replaced only by a newer or equal
// modified time, so re-importing an older feed never rolls data back.
func (s *Service) ImportAdvisories(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, list []OSV) (*ImportResult, error) {
	res := &ImportResult{Errors: []string{}}
	for i := range list {
		o := &list[i]
		if o.ID == "" || len(o.ID) > 100 {
			res.Skipped++
			res.Errors = append(res.Errors, "an advisory has no id")
			continue
		}
		var aff []AffectedPackage
		for _, a := range o.Affected {
			if a.Package.Ecosystem == "" || a.Package.Name == "" {
				continue
			}
			eco := a.Package.Ecosystem
			if j := strings.Index(eco, ":"); j > 0 { // "Debian:12" -> "Debian"
				eco = eco[:j]
			}
			aff = append(aff, AffectedPackage{Ecosystem: eco, Name: a.Package.Name, Ranges: a.Ranges, Versions: a.Versions})
		}
		if len(aff) == 0 {
			res.Skipped++
			res.Errors = append(res.Errors, o.ID+": no affected packages")
			continue
		}
		var mod *time.Time
		if t, err := time.Parse(time.RFC3339, o.Modified); err == nil {
			mod = &t
		}
		summary := o.Summary
		if summary == "" {
			summary = o.Details
		}
		if len(summary) > 500 {
			summary = strings.ToValidUTF8(summary[:500], "")
		}
		affJSON, _ := json.Marshal(aff)
		if o.Aliases == nil {
			o.Aliases = []string{}
		}
		var inserted bool
		err := tx.QueryRow(ctx, `INSERT INTO sc_advisories (tenant_id, cell_id, id, aliases, summary, severity, affected, modified_at, withdrawn, imported_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (tenant_id, id) DO UPDATE SET aliases=EXCLUDED.aliases, summary=EXCLUDED.summary, severity=EXCLUDED.severity, affected=EXCLUDED.affected,
			  modified_at=EXCLUDED.modified_at, withdrawn=EXCLUDED.withdrawn, imported_by=EXCLUDED.imported_by, imported_at=now()
			WHERE sc_advisories.modified_at IS NULL OR EXCLUDED.modified_at IS NULL OR EXCLUDED.modified_at >= sc_advisories.modified_at
			RETURNING (xmax = 0)`,
			tenantID, cellID, o.ID, o.Aliases, summary, osvSeverity(o), affJSON, mod, o.Withdrawn != "", actor).Scan(&inserted)
		switch {
		case err == pgx.ErrNoRows:
			res.Skipped++
			res.Errors = append(res.Errors, o.ID+": stored copy is newer")
		case err != nil:
			return nil, err
		case inserted:
			res.Imported++
		default:
			res.Updated++
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "advisories.imported", "advisories", map[string]any{"received": len(list), "imported": res.Imported, "updated": res.Updated, "skipped": res.Skipped}); err != nil {
		return nil, err
	}
	return res, nil
}

// Advisories lists advisories, optionally filtered by id/alias or package name.
func (s *Service) Advisories(ctx context.Context, tx pgx.Tx, q, before string, limit int) ([]Advisory, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT id, aliases, summary, severity, affected, modified_at, withdrawn, imported_at FROM sc_advisories
		WHERE ($1='' OR id ILIKE $1 OR $1 ILIKE ANY(aliases) OR affected::text ILIKE '%"name": "'||$1||'"%')
		AND ($3='' OR (coalesce(modified_at, imported_at),id) < (SELECT coalesce(modified_at, imported_at),id FROM sc_advisories WHERE id=$3))
		ORDER BY coalesce(modified_at, imported_at) DESC, id DESC LIMIT $2`, q, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanAdvisory)
	if out == nil {
		out = []Advisory{}
	}
	return out, err
}

func scanAdvisory(r pgx.CollectableRow) (Advisory, error) {
	var a Advisory
	var aff []byte
	if err := r.Scan(&a.ID, &a.Aliases, &a.Summary, &a.Severity, &aff, &a.ModifiedAt, &a.Withdrawn, &a.ImportedAt); err != nil {
		return a, err
	}
	return a, json.Unmarshal(aff, &a.Affected)
}

// Finding is a component affected by an advisory.
type Finding struct {
	AdvisoryID   string     `json:"advisory_id"`
	Aliases      []string   `json:"aliases"`
	Summary      string     `json:"summary"`
	Severity     string     `json:"severity"`
	Component    string     `json:"component"`
	Version      string     `json:"version"`
	PURL         string     `json:"purl,omitempty"`
	FixedVersion string     `json:"fixed_version,omitempty"`
	Excepted     bool       `json:"excepted"`
	ExceptionID  *string    `json:"exception_id,omitempty"`
	ExceptUntil  *time.Time `json:"excepted_until,omitempty"`
}

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

// Vulnerabilities matches an artifact's latest SBOM against imported advisories. Active
// exceptions mark findings as excepted; they never hide them.
func (s *Service) Vulnerabilities(ctx context.Context, tx pgx.Tx, artifactID string) ([]Finding, error) {
	comps, err := s.Components(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	byPkg := map[string][]Component{}
	var ecos, names []string
	for _, c := range comps {
		if c.Ecosystem == "" || c.Package == "" || c.Version == "" {
			continue
		}
		k := c.Ecosystem + "\x00" + c.Package
		if _, ok := byPkg[k]; !ok {
			ecos, names = append(ecos, c.Ecosystem), append(names, c.Package)
		}
		byPkg[k] = append(byPkg[k], c)
	}
	out := []Finding{}
	if len(byPkg) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT id, aliases, summary, severity, affected, modified_at, withdrawn, imported_at FROM sc_advisories a
		WHERE NOT withdrawn AND EXISTS (SELECT 1 FROM jsonb_array_elements(a.affected) x WHERE x->>'ecosystem' = ANY($1) AND x->>'name' = ANY($2))`, ecos, names)
	if err != nil {
		return nil, err
	}
	advs, err := pgx.CollectRows(rows, scanAdvisory)
	if err != nil {
		return nil, err
	}
	exc, err := s.activeExceptions(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, a := range advs {
		for _, ap := range a.Affected {
			for _, c := range byPkg[ap.Ecosystem+"\x00"+ap.Name] {
				if !Affected(c.Version, ap.Ranges, ap.Versions) {
					continue
				}
				k := a.ID + "\x00" + c.Package + "\x00" + c.Version
				if seen[k] {
					continue
				}
				seen[k] = true
				f := Finding{AdvisoryID: a.ID, Aliases: a.Aliases, Summary: a.Summary, Severity: a.Severity, Component: c.Package, Version: c.Version, PURL: c.PURL, FixedVersion: FixedVersion(c.Version, ap.Ranges)}
				for _, e := range exc {
					if e.AdvisoryID == a.ID || slices.Contains(a.Aliases, e.AdvisoryID) {
						f.Excepted, f.ExceptionID, f.ExceptUntil = true, &e.ID, &e.ExpiresAt
						break
					}
				}
				out = append(out, f)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if severityRank[out[i].Severity] != severityRank[out[j].Severity] {
			return severityRank[out[i].Severity] > severityRank[out[j].Severity]
		}
		return out[i].AdvisoryID < out[j].AdvisoryID
	})
	return out, nil
}

// Exception accepts a vulnerability risk for a limited time.
type Exception struct {
	ID         string    `json:"id"`
	AdvisoryID string    `json:"advisory_id"`
	ArtifactID *string   `json:"artifact_id,omitempty"`
	Reason     string    `json:"reason"`
	ExpiresAt  time.Time `json:"expires_at"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	Active     bool      `json:"active"`
}

// ExceptionInput creates an exception.
type ExceptionInput struct {
	AdvisoryID string    `json:"advisory_id"`
	ArtifactID *string   `json:"artifact_id"`
	Reason     string    `json:"reason"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// MaxExceptionDays bounds how long a risk can be accepted.
const MaxExceptionDays = 180

// CreateException records a time-boxed risk acceptance; it is audited and never permanent.
func (s *Service) CreateException(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ExceptionInput) (*Exception, error) {
	in.AdvisoryID = strings.TrimSpace(in.AdvisoryID)
	in.Reason = strings.TrimSpace(in.Reason)
	if in.AdvisoryID == "" {
		return nil, bad("advisory_id is required")
	}
	if len(in.Reason) < 10 || len(in.Reason) > 2000 {
		return nil, bad("reason must be 10 to 2000 characters")
	}
	now := s.now()
	if !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.AddDate(0, 0, MaxExceptionDays)) {
		return nil, bad("expires_at must be in the future and within %d days", MaxExceptionDays)
	}
	if in.ArtifactID != nil {
		if _, err := s.GetArtifact(ctx, tx, *in.ArtifactID); err != nil {
			if err == db.ErrNotFound {
				return nil, bad("artifact not found")
			}
			return nil, err
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO sc_vuln_exceptions (id, tenant_id, cell_id, advisory_id, artifact_id, reason, expires_at, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, in.AdvisoryID, in.ArtifactID, in.Reason, in.ExpiresAt, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "vulnerability.exception_created", "advisory:"+in.AdvisoryID,
		map[string]any{"exception_id": id, "artifact_id": in.ArtifactID, "expires_at": in.ExpiresAt}); err != nil {
		return nil, err
	}
	return &Exception{ID: id, AdvisoryID: in.AdvisoryID, ArtifactID: in.ArtifactID, Reason: in.Reason, ExpiresAt: in.ExpiresAt, CreatedBy: actor, CreatedAt: now, Active: true}, nil
}

// Exceptions lists exceptions, newest first.
func (s *Service) Exceptions(ctx context.Context, tx pgx.Tx, before string) ([]Exception, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, advisory_id, artifact_id::text, reason, expires_at, created_by, created_at FROM sc_vuln_exceptions WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM sc_vuln_exceptions WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 500`, before)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Exception, error) {
		var e Exception
		err := r.Scan(&e.ID, &e.AdvisoryID, &e.ArtifactID, &e.Reason, &e.ExpiresAt, &e.CreatedBy, &e.CreatedAt)
		e.Active = e.ExpiresAt.After(now)
		return e, err
	})
	if out == nil {
		out = []Exception{}
	}
	return out, err
}

func (s *Service) activeExceptions(ctx context.Context, tx pgx.Tx, artifactID string) ([]Exception, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, advisory_id, expires_at FROM sc_vuln_exceptions WHERE expires_at > $2 AND (artifact_id IS NULL OR artifact_id::text=$1)`, artifactID, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Exception, error) {
		var e Exception
		return e, r.Scan(&e.ID, &e.AdvisoryID, &e.ExpiresAt)
	})
}
