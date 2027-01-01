package quality

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service wires code quality.
type Service struct {
	DB       *db.DB
	Evidence *evidence.Service
	Log      *slog.Logger
	Now      func() time.Time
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

// Target says which code a scan or coverage report belongs to. A run fills in repo and
// commit from the pipeline run.
type Target struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
	RunID  string `json:"run_id"`
}

func (s *Service) resolve(ctx context.Context, tx pgx.Tx, t *Target) error {
	if t.RunID != "" {
		if !ids.Valid(t.RunID) {
			return bad("run not found")
		}
		var repo, commit string
		if err := tx.QueryRow(ctx, `SELECT p.repo, r.commit_sha FROM dl_runs r JOIN dl_pipelines p ON p.id=r.pipeline_id WHERE r.id=$1`, t.RunID).Scan(&repo, &commit); err != nil {
			return bad("run not found")
		}
		if t.Repo == "" {
			t.Repo = repo
		}
		if t.Commit == "" {
			t.Commit = commit
		}
	}
	t.Repo, t.Commit = strings.TrimSpace(t.Repo), strings.ToLower(strings.TrimSpace(t.Commit))
	if t.Repo == "" || len(t.Repo) > 300 {
		return bad("repo is required")
	}
	if len(t.Commit) < 7 || len(t.Commit) > 64 || strings.Trim(t.Commit, "0123456789abcdef") != "" {
		return bad("commit must be a hex commit id")
	}
	return nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Scan is a stored report.
type Scan struct {
	ID          string         `json:"id"`
	Repo        string         `json:"repo"`
	Commit      string         `json:"commit"`
	RunID       *string        `json:"run_id,omitempty"`
	Format      string         `json:"format"`
	Tool        string         `json:"tool"`
	ToolVersion string         `json:"tool_version"`
	Category    string         `json:"category"`
	Findings    int            `json:"findings"`
	NewFindings int            `json:"new_findings"`
	BaselineID  *string        `json:"baseline_id,omitempty"`
	EvidenceID  *string        `json:"evidence_id,omitempty"`
	CreatedBy   string         `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	BySeverity  map[string]int `json:"by_severity,omitempty"`
}

// MaxReportBytes caps an upload.
const MaxReportBytes = 32 << 20

// Upload parses a report, stores it as evidence and its normalized findings. A finding is new
// when its fingerprint was not in the previous scan by the same tool of the same repository.
func (s *Service) Upload(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, t Target, format, tool, category string, raw []byte) (*Scan, error) {
	if err := s.resolve(ctx, tx, &t); err != nil {
		return nil, err
	}
	if len(raw) > MaxReportBytes {
		return nil, bad("report is larger than %d bytes", MaxReportBytes)
	}
	p, err := Parse(format, tool, category, raw)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	if tool != "" && format != "format-list" {
		p.Tool = strings.ToLower(tool)
		for i := range p.Findings {
			p.Findings[i].Tool = p.Tool
		}
	}
	if len(p.Findings) > 100000 {
		return nil, bad("report has more than 100000 findings")
	}
	cat := category
	if cat == "" && len(p.Findings) > 0 {
		cat = p.Findings[0].Category
	}
	if cat == "" {
		cat = DefaultCategory(p.Tool)
	}
	var baseline *string
	prev := map[string]bool{}
	var bid string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM cq_scans WHERE repo=$1 AND tool=$2 ORDER BY created_at DESC LIMIT 1`, t.Repo, p.Tool).Scan(&bid); err == nil {
		baseline = &bid
		rows, err := tx.Query(ctx, `SELECT fingerprint FROM cq_findings WHERE scan_id=$1`, bid)
		if err != nil {
			return nil, err
		}
		fps, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		for _, f := range fps {
			prev[f] = true
		}
	} else if err != pgx.ErrNoRows {
		return nil, err
	}
	newN := 0
	for _, f := range p.Findings {
		if baseline == nil || !prev[f.Fingerprint] {
			newN++
		}
	}
	if p.Format == "libfuzzer" {
		raw = RedactFuzzInput(raw) // the evidence keeps the report, not the crashing input
	}
	item, err := evidence.NewItem("report", string(raw))
	if err != nil {
		return nil, err
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "repo:" + t.Repo + "@" + t.Commit, Kind: "quality_scan", CreatedAt: s.now(), Items: []evidence.BundleItem{item},
		Summary: map[string]any{"tool": p.Tool, "format": p.Format, "category": cat, "findings": len(p.Findings), "new": newN}})
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO cq_scans (id, tenant_id, cell_id, repo, commit_sha, run_id, format, tool, tool_version, category, findings, new_findings, baseline_id, evidence_id, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		id, tenantID, cellID, t.Repo, t.Commit, nullable(t.RunID), p.Format, p.Tool, p.ToolVersion, cat, len(p.Findings), newN, baseline, rec.ID, actor); err != nil {
		return nil, err
	}
	for start := 0; start < len(p.Findings); start += 1000 {
		end := min(start+1000, len(p.Findings))
		batch := p.Findings[start:end]
		js, _ := json.Marshal(batch)
		isNew := make([]bool, len(batch))
		fid := make([]string, len(batch))
		for i, f := range batch {
			isNew[i] = baseline == nil || !prev[f.Fingerprint]
			fid[i] = ids.New()
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cq_findings (id, tenant_id, cell_id, scan_id, fingerprint, rule_id, level, severity, message, file, line, col, category, is_new, tool_suppressed, properties)
			SELECT u.id::uuid, $1, $2, $3, f.fingerprint, f.rule_id, f.level, f.severity, f.message, coalesce(f.file,''), nullif(f.line,0), nullif(f."column",0), f.category, u.is_new, coalesce(f.tool_suppressed,false), f.properties
			FROM ROWS FROM (jsonb_to_recordset($4::jsonb) AS (fingerprint text, rule_id text, level text, severity text, message text, file text, line int, "column" int, category text, tool_suppressed boolean, properties jsonb)) WITH ORDINALITY AS f(fingerprint, rule_id, level, severity, message, file, line, "column", category, tool_suppressed, properties, ord)
			JOIN unnest($5::text[], $6::boolean[]) WITH ORDINALITY AS u(id, is_new, ord) ON u.ord = f.ord`,
			tenantID, cellID, id, js, fid, isNew); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "quality.scan_uploaded", "repo:"+t.Repo, map[string]any{"tool": p.Tool, "commit": t.Commit, "findings": len(p.Findings), "new": newN, "evidence_id": rec.ID}); err != nil {
		return nil, err
	}
	return s.GetScan(ctx, tx, id)
}

const scanCols = `id::text, repo, commit_sha, run_id::text, format, tool, tool_version, category, findings, new_findings, baseline_id::text, evidence_id::text, created_by, created_at`

func scanScan(r pgx.Row) (*Scan, error) {
	var x Scan
	err := r.Scan(&x.ID, &x.Repo, &x.Commit, &x.RunID, &x.Format, &x.Tool, &x.ToolVersion, &x.Category, &x.Findings, &x.NewFindings, &x.BaselineID, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt)
	return &x, err
}

// GetScan returns a scan with counts by severity.
func (s *Service) GetScan(ctx context.Context, tx pgx.Tx, id string) (*Scan, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	x, err := scanScan(tx.QueryRow(ctx, `SELECT `+scanCols+` FROM cq_scans WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	x.BySeverity = map[string]int{}
	rows, err := tx.Query(ctx, `SELECT severity, count(*) FROM cq_findings WHERE scan_id=$1 GROUP BY severity`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		x.BySeverity[sev] = n
	}
	return x, rows.Err()
}

// Scans lists scans, newest first.
func (s *Service) Scans(ctx context.Context, tx pgx.Tx, repo, commit string, before string, limit int) ([]Scan, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+scanCols+` FROM cq_scans WHERE ($1='' OR repo=$1) AND ($2='' OR commit_sha LIKE lower($2)||'%') AND ($4='' OR (created_at,id) < (SELECT created_at,id FROM cq_scans WHERE id=nullif($4,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $3`, repo, commit, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Scan, error) { x, err := scanScan(r); return *x, err })
	if out == nil {
		out = []Scan{}
	}
	return out, err
}

// StoredFinding is a finding with its triage state.
type StoredFinding struct {
	Finding
	ID            string  `json:"id"`
	ScanID        string  `json:"scan_id"`
	New           bool    `json:"new"`
	Status        string  `json:"status"` // open | suppressed | tool_suppressed
	SuppressionID *string `json:"suppression_id,omitempty"`
}

// Suppression accepts a finding (or a rule under a path) with a rationale.
type Suppression struct {
	ID          string     `json:"id"`
	Repo        string     `json:"repo"`
	Fingerprint *string    `json:"fingerprint,omitempty"`
	RuleID      *string    `json:"rule_id,omitempty"`
	PathPrefix  string     `json:"path_prefix"`
	Reason      string     `json:"reason"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedBy   *string    `json:"revoked_by,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	Active      bool       `json:"active"`
}

func (sp *Suppression) matches(f *Finding) bool {
	if sp.Fingerprint != nil && *sp.Fingerprint != f.Fingerprint {
		return false
	}
	if sp.RuleID != nil && *sp.RuleID != f.RuleID {
		return false
	}
	return sp.PathPrefix == "" || strings.HasPrefix(f.File, sp.PathPrefix)
}

func (s *Service) suppressions(ctx context.Context, tx pgx.Tx, repo string, activeOnly bool) ([]Suppression, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, repo, fingerprint, rule_id, path_prefix, reason, expires_at, created_by, created_at, revoked_by, revoked_at FROM cq_suppressions
		WHERE ($1='' OR repo=$1) ORDER BY created_at DESC LIMIT 1000`, repo)
	if err != nil {
		return nil, err
	}
	now := s.now()
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Suppression, error) {
		var x Suppression
		err := r.Scan(&x.ID, &x.Repo, &x.Fingerprint, &x.RuleID, &x.PathPrefix, &x.Reason, &x.ExpiresAt, &x.CreatedBy, &x.CreatedAt, &x.RevokedBy, &x.RevokedAt)
		x.Active = x.RevokedAt == nil && (x.ExpiresAt == nil || x.ExpiresAt.After(now))
		return x, err
	})
	if err != nil {
		return nil, err
	}
	if !activeOnly {
		if all == nil {
			all = []Suppression{}
		}
		return all, nil
	}
	var out []Suppression
	for _, x := range all {
		if x.Active {
			out = append(out, x)
		}
	}
	return out, nil
}

// FindingFilter narrows Findings.
type FindingFilter struct {
	Before                                           string // id of the last entry of the previous page
	ScanID, Repo, Commit, Severity, Status, Category string
	NewOnly                                          bool
	Limit                                            int
}

// Findings lists findings from one scan, or from the latest scan of every tool for a repo
// (and commit), with suppressions applied.
func (s *Service) Findings(ctx context.Context, tx pgx.Tx, f FindingFilter) ([]StoredFinding, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 500
	}
	var scanIDs []string
	repo := f.Repo
	if f.ScanID != "" {
		sc, err := s.GetScan(ctx, tx, f.ScanID)
		if err != nil {
			return nil, err
		}
		scanIDs, repo = []string{sc.ID}, sc.Repo
	} else {
		if repo == "" {
			return nil, bad("give scan_id or repo")
		}
		var err error
		if scanIDs, err = s.latestScans(ctx, tx, repo, f.Commit); err != nil {
			return nil, err
		}
	}
	sups, err := s.suppressions(ctx, tx, repo, true)
	if err != nil {
		return nil, err
	}
	// The status is worked out here, not in SQL, so a page may need more than one read to fill.
	out := []StoredFinding{}
	for cursor := f.Before; len(out) < f.Limit; {
		rows, err := tx.Query(ctx, `SELECT f.id::text, f.scan_id::text, f.fingerprint, f.rule_id, f.level, f.severity, f.message, f.file, coalesce(f.line,0), coalesce(f.col,0), sc.tool, f.category, f.is_new, f.tool_suppressed, f.properties
		FROM cq_findings f JOIN cq_scans sc ON sc.id=f.scan_id WHERE f.scan_id::text = ANY($1) AND ($2='' OR f.severity=$2) AND ($3='' OR f.category=$3) AND (NOT $4 OR f.is_new)
		AND ($6='' OR (CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, coalesce(f.file,''), coalesce(f.line,0), f.id) > (SELECT CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, coalesce(file,''), coalesce(line,0), id FROM cq_findings WHERE id=nullif($6,'')::uuid))
		ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, coalesce(f.file,''), coalesce(f.line,0), f.id LIMIT $5`,
			scanIDs, f.Severity, f.Category, f.NewOnly, f.Limit, cursor)
		if err != nil {
			return nil, err
		}
		all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (StoredFinding, error) {
			var x StoredFinding
			err := r.Scan(&x.ID, &x.ScanID, &x.Fingerprint, &x.RuleID, &x.Level, &x.Severity, &x.Message, &x.File, &x.Line, &x.Column, &x.Tool, &x.Category, &x.New, &x.ToolSuppressed, &x.Properties)
			return x, err
		})
		if err != nil {
			return nil, err
		}
		for _, x := range all {
			x.Status = "open"
			if x.ToolSuppressed {
				x.Status = "tool_suppressed"
			}
			for i := range sups {
				if sups[i].matches(&x.Finding) {
					x.Status, x.SuppressionID = "suppressed", &sups[i].ID
					break
				}
			}
			if (f.Status == "" || f.Status == x.Status) && len(out) < f.Limit {
				out = append(out, x)
			}
		}
		if len(all) < f.Limit {
			break
		}
		cursor = all[len(all)-1].ID
	}
	return out, nil
}

func (s *Service) latestScans(ctx context.Context, tx pgx.Tx, repo, commit string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (tool) id::text FROM cq_scans WHERE repo=$1 AND ($2='' OR commit_sha LIKE lower($2)||'%') ORDER BY tool, created_at DESC`, repo, commit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if out == nil {
		out = []string{}
	}
	return out, err
}

// SuppressionInput creates a suppression.
type SuppressionInput struct {
	Repo        string     `json:"repo"`
	Fingerprint *string    `json:"fingerprint"`
	RuleID      *string    `json:"rule_id"`
	PathPrefix  string     `json:"path_prefix"`
	Reason      string     `json:"reason"`
	ExpiresAt   *time.Time `json:"expires_at"`
}

// Suppress records a suppression. Secrets can only be suppressed by fingerprint and for at
// most 30 days, so a rotated credential is confirmed rather than ignored forever.
func (s *Service) Suppress(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in SuppressionInput) (*Suppression, error) {
	in.Repo, in.Reason = strings.TrimSpace(in.Repo), strings.TrimSpace(in.Reason)
	if in.Repo == "" {
		return nil, bad("repo is required")
	}
	if in.Fingerprint == nil && in.RuleID == nil {
		return nil, bad("give fingerprint or rule_id")
	}
	if len(in.Reason) < 10 || len(in.Reason) > 2000 {
		return nil, bad("reason must be 10 to 2000 characters")
	}
	now := s.now()
	if in.ExpiresAt != nil && (!in.ExpiresAt.After(now) || in.ExpiresAt.After(now.AddDate(1, 0, 0))) {
		return nil, bad("expires_at must be in the future and within a year")
	}
	if in.Fingerprint != nil {
		var cat string
		_ = tx.QueryRow(ctx, `SELECT f.category FROM cq_findings f JOIN cq_scans s ON s.id=f.scan_id WHERE s.repo=$1 AND f.fingerprint=$2 LIMIT 1`, in.Repo, *in.Fingerprint).Scan(&cat)
		if cat == "" {
			return nil, bad("no finding with that fingerprint in %s", in.Repo)
		}
		if cat == "secrets" && (in.ExpiresAt == nil || in.ExpiresAt.After(now.AddDate(0, 0, 30))) {
			return nil, bad("a secret finding can be suppressed for at most 30 days; rotate the credential")
		}
	} else if in.RuleID != nil {
		var cat string
		_ = tx.QueryRow(ctx, `SELECT f.category FROM cq_findings f JOIN cq_scans s ON s.id=f.scan_id WHERE s.repo=$1 AND f.rule_id=$2 LIMIT 1`, in.Repo, *in.RuleID).Scan(&cat)
		if cat == "secrets" {
			return nil, bad("secret findings can only be suppressed one by one, by fingerprint")
		}
	}
	id := ids.New()
	if in.ExpiresAt == nil { // every suppression expires
		d := now.AddDate(0, 0, 90)
		in.ExpiresAt = &d
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cq_suppressions (id, tenant_id, cell_id, repo, fingerprint, rule_id, path_prefix, reason, expires_at, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, tenantID, cellID, in.Repo, in.Fingerprint, in.RuleID, in.PathPrefix, in.Reason, in.ExpiresAt, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "quality.suppression_created", "repo:"+in.Repo, map[string]any{"suppression_id": id, "fingerprint": in.Fingerprint, "rule_id": in.RuleID, "path_prefix": in.PathPrefix, "expires_at": in.ExpiresAt, "reason": in.Reason}); err != nil {
		return nil, err
	}
	list, err := s.suppressions(ctx, tx, in.Repo, false)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, db.ErrNotFound
}

// Suppressions lists suppressions for a repo ("" = all), including expired and revoked ones.
func (s *Service) Suppressions(ctx context.Context, tx pgx.Tx, repo string) ([]Suppression, error) {
	return s.suppressions(ctx, tx, repo, false)
}

// RevokeSuppression ends a suppression early.
func (s *Service) RevokeSuppression(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) error {
	if !ids.Valid(id) {
		return db.ErrNotFound
	}
	tag, err := tx.Exec(ctx, `UPDATE cq_suppressions SET revoked_by=$2, revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id, actor)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "quality.suppression_revoked", "suppression:"+id, nil)
}

// ---- coverage (CAP-CQS-018) ----

// CoverageRecord is a stored coverage summary.
type CoverageRecord struct {
	ID        string    `json:"id"`
	Repo      string    `json:"repo"`
	Commit    string    `json:"commit"`
	Format    string    `json:"format"`
	Covered   int       `json:"covered"`
	Total     int       `json:"total"`
	Percent   float64   `json:"percent"`
	Delta     *float64  `json:"delta,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// UploadCoverage stores a coverage report and its change from the previous one.
func (s *Service) UploadCoverage(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, t Target, raw []byte) (*CoverageRecord, error) {
	if err := s.resolve(ctx, tx, &t); err != nil {
		return nil, err
	}
	c, err := ParseCoverage(raw)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	rec := &CoverageRecord{ID: ids.New(), Repo: t.Repo, Commit: t.Commit, Format: c.Format, Covered: c.Covered, Total: c.Total, Percent: c.Percent, CreatedAt: s.now()}
	var prev float64
	if err := tx.QueryRow(ctx, `SELECT percent FROM cq_coverage WHERE repo=$1 ORDER BY created_at DESC LIMIT 1`, t.Repo).Scan(&prev); err == nil {
		d := round2(c.Percent - prev)
		rec.Delta = &d
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cq_coverage (id, tenant_id, cell_id, repo, commit_sha, run_id, format, covered, total, percent, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		rec.ID, tenantID, cellID, t.Repo, t.Commit, nullable(t.RunID), c.Format, c.Covered, c.Total, c.Percent, actor); err != nil {
		return nil, err
	}
	return rec, s.audit(ctx, tx, tenantID, cellID, actor, "quality.coverage_uploaded", "repo:"+t.Repo, map[string]any{"commit": t.Commit, "percent": c.Percent})
}

// CoverageTrend lists a repo's coverage history, newest first.
func (s *Service) CoverageTrend(ctx context.Context, tx pgx.Tx, repo string, before string, limit int) ([]CoverageRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT id::text, repo, commit_sha, format, covered, total, percent::float8, created_at FROM cq_coverage WHERE repo=$1 AND ($3='' OR (created_at,id) < (SELECT created_at,id FROM cq_coverage WHERE id=nullif($3,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $2`, repo, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (CoverageRecord, error) {
		var x CoverageRecord
		return x, r.Scan(&x.ID, &x.Repo, &x.Commit, &x.Format, &x.Covered, &x.Total, &x.Percent, &x.CreatedAt)
	})
	if out == nil {
		out = []CoverageRecord{}
	}
	for i := 0; i+1 < len(out); i++ {
		d := round2(out[i].Percent - out[i+1].Percent)
		out[i].Delta = &d
	}
	return out, err
}

// ---- quality gates (CAP-CQS-003) ----

// Gate is the organization's quality gate.
type Gate struct {
	BlockSeverity              string     `json:"block_severity"`
	BlockCategories            []string   `json:"block_categories"`
	BlockSecrets               bool       `json:"block_secrets"`
	MaxNewFindings             int        `json:"max_new_findings"` // -1 disables
	MinCoverage                *float64   `json:"min_coverage,omitempty"`
	RequiredCategories         []string   `json:"required_categories"`
	RequireLoadTest            bool       `json:"require_load_test"`
	MaxP95RegressionPct        *float64   `json:"max_p95_regression_pct,omitempty"`
	RequireCompatibleContracts bool       `json:"require_compatible_contracts"`
	Configured                 bool       `json:"configured"`
	UpdatedBy                  string     `json:"updated_by,omitempty"`
	UpdatedAt                  *time.Time `json:"updated_at,omitempty"`
}

// GetGate returns the configured gate; Configured is false when none is set (deployments then
// skip the quality check and say so).
func (s *Service) GetGate(ctx context.Context, tx pgx.Tx) (*Gate, error) {
	g := &Gate{}
	err := tx.QueryRow(ctx, `SELECT block_severity, block_categories, block_secrets, max_new_findings, min_coverage::float8, required_categories, require_load_test, max_p95_regression_pct, require_compatible_contracts, updated_by, updated_at FROM cq_gates`).
		Scan(&g.BlockSeverity, &g.BlockCategories, &g.BlockSecrets, &g.MaxNewFindings, &g.MinCoverage, &g.RequiredCategories, &g.RequireLoadTest, &g.MaxP95RegressionPct, &g.RequireCompatibleContracts, &g.UpdatedBy, &g.UpdatedAt)
	if err == pgx.ErrNoRows {
		return &Gate{BlockSeverity: "high", BlockCategories: []string{"sast", "secrets", "sca", "container", "iac", "runtime"}, BlockSecrets: true, MaxNewFindings: -1, RequiredCategories: []string{}}, nil
	}
	g.Configured = true
	return g, err
}

// PutGate sets the gate.
func (s *Service) PutGate(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Gate) (*Gate, error) {
	if !slices.Contains([]string{"critical", "high", "medium", "low", "none"}, in.BlockSeverity) {
		return nil, bad("block_severity must be critical, high, medium, low or none")
	}
	for _, c := range append(slices.Clone(in.BlockCategories), in.RequiredCategories...) {
		if !slices.Contains(Categories, c) {
			return nil, bad("unknown category %q", c)
		}
	}
	if in.MaxNewFindings < -1 {
		return nil, bad("max_new_findings must be -1 (off) or more")
	}
	if in.MinCoverage != nil && (*in.MinCoverage < 0 || *in.MinCoverage > 100) {
		return nil, bad("min_coverage must be between 0 and 100")
	}
	if in.MaxP95RegressionPct != nil && (*in.MaxP95RegressionPct < 0 || *in.MaxP95RegressionPct > 1000) {
		return nil, bad("max_p95_regression_pct must be between 0 and 1000")
	}
	if in.BlockCategories == nil {
		in.BlockCategories = []string{}
	}
	if in.RequiredCategories == nil {
		in.RequiredCategories = []string{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cq_gates (tenant_id, cell_id, block_severity, block_categories, block_secrets, max_new_findings, min_coverage, required_categories, updated_by, require_load_test, max_p95_regression_pct, require_compatible_contracts) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (tenant_id) DO UPDATE SET block_severity=EXCLUDED.block_severity, block_categories=EXCLUDED.block_categories, block_secrets=EXCLUDED.block_secrets,
		  max_new_findings=EXCLUDED.max_new_findings, min_coverage=EXCLUDED.min_coverage, required_categories=EXCLUDED.required_categories, updated_by=EXCLUDED.updated_by, updated_at=now(),
		  require_load_test=EXCLUDED.require_load_test, max_p95_regression_pct=EXCLUDED.max_p95_regression_pct, require_compatible_contracts=EXCLUDED.require_compatible_contracts`,
		tenantID, cellID, in.BlockSeverity, in.BlockCategories, in.BlockSecrets, in.MaxNewFindings, in.MinCoverage, in.RequiredCategories, actor, in.RequireLoadTest, in.MaxP95RegressionPct, in.RequireCompatibleContracts); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "quality.gate_updated", "quality_gate", map[string]any{"block_severity": in.BlockSeverity, "max_new_findings": in.MaxNewFindings, "min_coverage": in.MinCoverage}); err != nil {
		return nil, err
	}
	return s.GetGate(ctx, tx)
}

// Check is one quality gate condition.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | fail
	Detail string `json:"detail"`
}

// Result is a gate evaluation.
type Result struct {
	Repo       string  `json:"repo"`
	Commit     string  `json:"commit"`
	Configured bool    `json:"configured"`
	Passed     bool    `json:"passed"`
	Checks     []Check `json:"checks"`
	Scans      int     `json:"scans"`
}

var sevRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

// Evaluate checks the latest scans of every tool for a commit against the gate. Suppressed
// findings do not block; a category the gate requires but nobody scanned fails.
func (s *Service) Evaluate(ctx context.Context, tx pgx.Tx, repo, commit string) (*Result, error) {
	t := Target{Repo: repo, Commit: commit}
	if err := s.resolve(ctx, tx, &t); err != nil {
		return nil, err
	}
	g, err := s.GetGate(ctx, tx)
	if err != nil {
		return nil, err
	}
	res := &Result{Repo: t.Repo, Commit: t.Commit, Configured: g.Configured, Checks: []Check{}}
	add := func(n string, ok bool, d string) {
		st := "fail"
		if ok {
			st = "pass"
		}
		res.Checks = append(res.Checks, Check{n, st, d})
	}
	scans, err := s.latestScans(ctx, tx, t.Repo, t.Commit)
	if err != nil {
		return nil, err
	}
	res.Scans = len(scans)
	fs, err := s.Findings(ctx, tx, FindingFilter{Repo: t.Repo, Commit: t.Commit, Status: "open", Limit: 5000})
	if err != nil {
		return nil, err
	}
	var blocking, secrets, newN int
	cats := map[string]bool{}
	for _, f := range fs {
		if f.Category == "secrets" {
			secrets++
		}
		if f.New {
			newN++
		}
		if g.BlockSeverity != "none" && slices.Contains(g.BlockCategories, f.Category) && sevRank[f.Severity] >= sevRank[g.BlockSeverity] {
			blocking++
		}
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT category FROM cq_scans WHERE id::text = ANY($1)`, scans)
	if err != nil {
		return nil, err
	}
	cl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, c := range cl {
		cats[c] = true
	}
	var missing []string
	for _, c := range g.RequiredCategories {
		if !cats[c] {
			missing = append(missing, c)
		}
	}
	add("required_scans", len(missing) == 0, map[bool]string{true: fmt.Sprintf("%d scan(s) for this commit", len(scans)), false: "no scan for: " + strings.Join(missing, ", ")}[len(missing) == 0])
	add("severity", blocking == 0, fmt.Sprintf("%d open finding(s) at or above %s in blocking categories", blocking, g.BlockSeverity))
	if g.BlockSecrets {
		add("secrets", secrets == 0, fmt.Sprintf("%d unsuppressed secret finding(s)", secrets))
	}
	if g.MaxNewFindings >= 0 {
		add("new_findings", newN <= g.MaxNewFindings, fmt.Sprintf("%d new open finding(s), at most %d allowed", newN, g.MaxNewFindings))
	}
	if g.MinCoverage != nil {
		var pct float64
		err := tx.QueryRow(ctx, `SELECT percent::float8 FROM cq_coverage WHERE repo=$1 AND commit_sha LIKE $2||'%' ORDER BY created_at DESC LIMIT 1`, t.Repo, t.Commit).Scan(&pct)
		switch {
		case err == pgx.ErrNoRows:
			add("coverage", false, "no coverage report for this commit")
		case err != nil:
			return nil, err
		default:
			add("coverage", pct >= *g.MinCoverage, fmt.Sprintf("%.2f%% coverage, at least %.2f%% required", pct, *g.MinCoverage))
		}
	}
	if err := s.loadTestChecks(ctx, tx, g, t, add); err != nil {
		return nil, err
	}
	if err := s.contractChecks(ctx, tx, g, t, add); err != nil {
		return nil, err
	}
	res.Passed = !slices.ContainsFunc(res.Checks, func(c Check) bool { return c.Status == "fail" })
	return res, nil
}
