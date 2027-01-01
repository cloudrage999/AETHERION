package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- evolution findings and the SPOF register (CAP-NEX-037, REL-002) ----

// Finding is something the evolution detectors found worth changing.
type Finding struct {
	ID               string         `json:"id"`
	Detector         string         `json:"detector"`
	SubjectKind      string         `json:"subject_kind"`
	SubjectID        *string        `json:"subject_id,omitempty"`
	Title            string         `json:"title"`
	Severity         string         `json:"severity"`
	Detail           map[string]any `json:"detail"`
	Status           string         `json:"status"`
	FailureMode      string         `json:"failure_mode"`
	Detection        string         `json:"detection"`
	DegradedBehavior string         `json:"degraded_behavior"`
	Recovery         string         `json:"recovery"`
	Note             string         `json:"note"`
	FirstSeen        time.Time      `json:"first_seen"`
	LastSeen         time.Time      `json:"last_seen"`
	ResolvedAt       *time.Time     `json:"resolved_at,omitempty"`
}

type detected struct {
	fp, detector, subjectKind string
	subjectID                 *string
	title, severity           string
	detail                    map[string]any
}

// eol is a small built-in end-of-life table: product → version → end of upstream support.
// It is dated; newer releases reaching end of life later are not known to it.
var eol = map[string]map[string]string{
	"postgresql": {"10": "2022-11-10", "11": "2023-11-09", "12": "2024-11-21", "13": "2025-11-13"},
	"kubernetes": {"1.27": "2024-06-28", "1.28": "2024-10-28", "1.29": "2025-02-28", "1.30": "2025-06-28", "1.31": "2025-10-28", "1.32": "2026-02-28", "1.33": "2026-06-28"},
	"mysql":      {"5.7": "2023-10-31"},
}

// EOLTableDate is when the end-of-life table was last reviewed.
const EOLTableDate = "2026-12-01"

var verRe = regexp.MustCompile(`(\d+)(?:\.(\d+))?`)

func productVersion(typ string, attrs map[string]any) (string, string) {
	v, _ := attrs["version"].(string)
	m := verRe.FindStringSubmatch(v)
	if m == nil {
		return "", ""
	}
	switch {
	case strings.HasPrefix(typ, "postgres.server"):
		major, _ := strconv.Atoi(m[1])
		if major < 10 && m[2] != "" { // 9.6 style
			return "postgresql", m[1] + "." + m[2]
		}
		return "postgresql", m[1]
	case strings.HasPrefix(typ, "k8s.cluster"):
		return "kubernetes", m[1] + "." + m[2]
	case strings.HasPrefix(typ, "mysql.server"):
		return "mysql", m[1] + "." + m[2]
	}
	return "", ""
}

func (s *Service) detectFindings(ctx context.Context, tx pgx.Tx) ([]detected, error) {
	out := []detected{}
	now := s.now()
	// SPOFs: a service that two or more services, or any tier-1 service, depend on (directly or
	// through others), when nothing records redundancy for its entity.
	rows, err := tx.Query(ctx, `WITH RECURSIVE dep(target, dependent) AS (
			SELECT depends_on_id, service_id FROM ops_service_deps
			UNION SELECT d.target, x.service_id FROM dep d JOIN ops_service_deps x ON x.depends_on_id = d.dependent)
		SELECT s.id::text, s.name, s.tier, array_agg(DISTINCT t.name ORDER BY t.name), count(DISTINCT t.id), coalesce(min(t.tier), 4),
			s.entity_id IS NOT NULL AND EXISTS (SELECT 1 FROM relationships r WHERE r.valid_to IS NULL AND r.type IN ('replica_of','failover_for','member_of') AND (r.dst_id=s.entity_id OR r.src_id=s.entity_id)),
			EXISTS (SELECT 1 FROM ops_service_deps d WHERE d.depends_on_id=s.id GROUP BY d.depends_on_id HAVING count(*) >= 2)
		FROM dep JOIN ops_services s ON s.id=dep.target JOIN ops_services t ON t.id=dep.dependent
		GROUP BY s.id, s.name, s.tier, s.entity_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		var tier, n, minTier int
		var deps []string
		var redundant, fanIn bool
		if err := rows.Scan(&id, &name, &tier, &deps, &n, &minTier, &redundant, &fanIn); err != nil {
			rows.Close()
			return nil, err
		}
		if redundant || (!fanIn && minTier > 1) {
			continue
		}
		sev := "medium"
		if minTier == 1 {
			sev = "high"
		}
		sid := id
		out = append(out, detected{fp: "spof:service:" + id, detector: "spof", subjectKind: "service", subjectID: &sid, severity: sev,
			title:  fmt.Sprintf("%s is a single point of failure for %d service(s)", name, n),
			detail: map[string]any{"dependents": deps, "most_critical_dependent_tier": minTier, "redundancy_recorded": false}})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Tier 1 and 2 services nobody owns.
	rows, err = tx.Query(ctx, `SELECT id::text, name, tier FROM ops_services WHERE tier <= 2 AND owner_id IS NULL AND team = ''`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		var tier int
		if err := rows.Scan(&id, &name, &tier); err != nil {
			rows.Close()
			return nil, err
		}
		sid := id
		out = append(out, detected{fp: "unowned:service:" + id, detector: "unowned_critical", subjectKind: "service", subjectID: &sid, severity: "medium",
			title: fmt.Sprintf("tier %d service %s has no owner or team", tier, name), detail: map[string]any{"tier": tier}})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Overprovisioned capacity: 30-day p95 under 40% of the limit.
	rows, err = tx.Query(ctx, `SELECT c.id::text, c.name, c.limit_value, percentile_cont(0.95) WITHIN GROUP (ORDER BY m.value), count(*)
		FROM cap_items c JOIN mt_samples m ON m.series_id=c.series_id AND m.ts >= $1 GROUP BY c.id, c.name, c.limit_value HAVING count(*) >= 24`, now.AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		var limit, p95 float64
		var n int
		if err := rows.Scan(&id, &name, &limit, &p95, &n); err != nil {
			rows.Close()
			return nil, err
		}
		if limit <= 0 || p95/limit >= 0.4 {
			continue
		}
		cid := id
		out = append(out, detected{fp: "overprovisioned:capacity:" + id, detector: "overprovisioned", subjectKind: "capacity", subjectID: &cid, severity: "low",
			title:  fmt.Sprintf("%s uses %.0f%% of its limit at p95", name, 100*p95/limit),
			detail: map[string]any{"limit": limit, "p95": math.Round(p95*100) / 100, "samples": n}})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Legacy: entities running a version past upstream end of life.
	rows, err = tx.Query(ctx, `SELECT id::text, type, name, attrs FROM entities WHERE lifecycle_state <> 'retired' AND (type LIKE 'postgres.server%' OR type LIKE 'k8s.cluster%' OR type LIKE 'mysql.server%')`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, typ, name string
		var raw []byte
		if err := rows.Scan(&id, &typ, &name, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var attrs map[string]any
		_ = json.Unmarshal(raw, &attrs)
		prod, ver := productVersion(typ, attrs)
		end, ok := eol[prod][ver]
		if !ok {
			continue
		}
		d, _ := time.Parse("2006-01-02", end)
		if d.After(now) {
			continue
		}
		eid := id
		sev := "medium"
		if now.Sub(d) > 365*24*time.Hour {
			sev = "high"
		}
		out = append(out, detected{fp: "legacy:entity:" + id, detector: "legacy", subjectKind: "entity", subjectID: &eid, severity: sev,
			title:  fmt.Sprintf("%s runs %s %s, out of upstream support since %s", name, prod, ver, end),
			detail: map[string]any{"product": prod, "version": ver, "end_of_life": end, "eol_table_reviewed": EOLTableDate}})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Duplicate tools: more than one tool doing the same job.
	dup := func(fp, title string, q string, args ...any) error {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		tools := map[string]int{}
		for rows.Next() {
			var t string
			var n int
			if err := rows.Scan(&t, &n); err != nil {
				rows.Close()
				return err
			}
			tools[t] = n
		}
		rows.Close()
		if len(tools) > 1 {
			names := []string{}
			for t := range tools {
				names = append(names, t)
			}
			slices.Sort(names)
			out = append(out, detected{fp: fp, detector: "duplicate_tool", subjectKind: "organization", severity: "low",
				title:  fmt.Sprintf("%s: %s", title, strings.Join(names, ", ")),
				detail: map[string]any{"tools": tools, "note": "overlap can be intentional during a migration; accept the finding if so"}})
		}
		return rows.Err()
	}
	if err := dup("duplicate:ci", "several CI systems in use", `SELECT provider, count(*) FROM dl_pipelines GROUP BY 1`); err != nil {
		return nil, err
	}
	if err := dup("duplicate:metrics", "several metric stores in use", `SELECT kind, count(*) FROM mt_sources GROUP BY 1`); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT category, array_agg(DISTINCT tool ORDER BY tool) FROM cq_scans WHERE created_at >= $1 AND category IN ('sast','secrets','sca','iac','container')
		GROUP BY category HAVING count(DISTINCT tool) > 1`, now.AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var cat string
		var tools []string
		if err := rows.Scan(&cat, &tools); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, detected{fp: "duplicate:scan:" + cat, detector: "duplicate_tool", subjectKind: "organization", severity: "low",
			title:  fmt.Sprintf("several %s scanners in use: %s", cat, strings.Join(tools, ", ")),
			detail: map[string]any{"category": cat, "tools": tools, "note": "two scanners can be deliberate for coverage; accept the finding if so"}})
	}
	rows.Close()
	return out, rows.Err()
}

const findingCols = `id::text, detector, subject_kind, subject_id::text, title, severity, detail, status, failure_mode, detection, degraded_behavior, recovery, note, first_seen, last_seen, resolved_at`

func scanFinding(r pgx.Row) (*Finding, error) {
	var f Finding
	var raw []byte
	if err := r.Scan(&f.ID, &f.Detector, &f.SubjectKind, &f.SubjectID, &f.Title, &f.Severity, &raw, &f.Status, &f.FailureMode, &f.Detection, &f.DegradedBehavior, &f.Recovery, &f.Note, &f.FirstSeen, &f.LastSeen, &f.ResolvedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &f.Detail)
	return &f, nil
}

// ScanResult counts what a detector run changed.
type ScanResult struct {
	Findings        int `json:"findings"`
	NewFindings     int `json:"new_findings"`
	Resolved        int `json:"resolved_findings"`
	Unknowns        int `json:"unknowns"`
	NewUnknowns     int `json:"new_unknowns"`
	ResolvedUnknown int `json:"resolved_unknowns"`
}

// Detect runs every detector, upserts findings and known unknowns, and resolves those that are
// no longer detected. Accepted findings and acknowledged unknowns keep their status while seen.
func (s *Service) Detect(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string) (*ScanResult, error) {
	now := s.now()
	res := &ScanResult{}
	fs, err := s.detectFindings(ctx, tx)
	if err != nil {
		return nil, err
	}
	fps := []string{}
	for _, f := range fs {
		det, _ := json.Marshal(f.detail)
		var inserted bool
		if err := tx.QueryRow(ctx, `INSERT INTO mem_findings (id, tenant_id, cell_id, fingerprint, detector, subject_kind, subject_id, title, severity, detail, first_seen, last_seen)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)
			ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET title=EXCLUDED.title, severity=EXCLUDED.severity, detail=EXCLUDED.detail, last_seen=EXCLUDED.last_seen,
				status=CASE WHEN mem_findings.status='resolved' THEN 'open' ELSE mem_findings.status END,
				resolved_at=CASE WHEN mem_findings.status='resolved' THEN NULL ELSE mem_findings.resolved_at END
			RETURNING xmax = 0`, ids.New(), tenantID, cellID, f.fp, f.detector, f.subjectKind, f.subjectID, f.title, f.severity, det, now).Scan(&inserted); err != nil {
			return nil, err
		}
		if inserted {
			res.NewFindings++
		}
		fps = append(fps, f.fp)
	}
	res.Findings = len(fs)
	tag, err := tx.Exec(ctx, `UPDATE mem_findings SET status='resolved', resolved_at=$2 WHERE status <> 'resolved' AND NOT (fingerprint = ANY($1))`, fps, now)
	if err != nil {
		return nil, err
	}
	res.Resolved = int(tag.RowsAffected())
	us, err := s.detectUnknowns(ctx, tx)
	if err != nil {
		return nil, err
	}
	fps = fps[:0]
	for _, u := range us {
		var inserted bool
		if err := tx.QueryRow(ctx, `INSERT INTO mem_unknowns (id, tenant_id, cell_id, fingerprint, kind, subject_kind, subject_id, description, impact, detected_by, first_seen, last_seen)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'auto',$10,$10)
			ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET description=EXCLUDED.description, impact=EXCLUDED.impact, last_seen=EXCLUDED.last_seen,
				status=CASE WHEN mem_unknowns.status='resolved' THEN 'open' ELSE mem_unknowns.status END,
				resolved_at=CASE WHEN mem_unknowns.status='resolved' THEN NULL ELSE mem_unknowns.resolved_at END
			RETURNING xmax = 0`, ids.New(), tenantID, cellID, u.fp, u.kind, u.subjectKind, u.subjectID, u.description, u.impact, now).Scan(&inserted); err != nil {
			return nil, err
		}
		if inserted {
			res.NewUnknowns++
		}
		fps = append(fps, u.fp)
	}
	res.Unknowns = len(us)
	tag, err = tx.Exec(ctx, `UPDATE mem_unknowns SET status='resolved', resolved_at=$2 WHERE detected_by='auto' AND status <> 'resolved' AND NOT (fingerprint = ANY($1))`, fps, now)
	if err != nil {
		return nil, err
	}
	res.ResolvedUnknown = int(tag.RowsAffected())
	return res, s.audit(ctx, tx, tenantID, cellID, actor, "memory.detect", "organization", map[string]any{"findings": res.Findings, "unknowns": res.Unknowns})
}

// Findings lists findings by detector and status.
func (s *Service) Findings(ctx context.Context, tx pgx.Tx, detector, status, before string) ([]*Finding, error) {
	rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM mem_findings WHERE ($1='' OR detector=$1) AND ($2='' OR status=$2)
		AND ($3='' OR (CASE status WHEN 'open' THEN 0 WHEN 'accepted' THEN 1 ELSE 2 END, CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, -extract(epoch FROM last_seen), id) > (SELECT CASE status WHEN 'open' THEN 0 WHEN 'accepted' THEN 1 ELSE 2 END, CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, -extract(epoch FROM last_seen), id FROM mem_findings WHERE id=nullif($3,'')::uuid))
		ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'accepted' THEN 1 ELSE 2 END, CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, -extract(epoch FROM last_seen), id LIMIT 500`, detector, status, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Finding, error) { return scanFinding(r) })
}

// FindingInput updates the human parts of a finding: the SPOF register fields and the status.
type FindingInput struct {
	Status           *string `json:"status"`
	FailureMode      *string `json:"failure_mode"`
	Detection        *string `json:"detection"`
	DegradedBehavior *string `json:"degraded_behavior"`
	Recovery         *string `json:"recovery"`
	Note             *string `json:"note"`
}

// UpdateFinding records failure mode, detection, degraded behaviour and recovery, or accepts a finding.
func (s *Service) UpdateFinding(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in FindingInput) (*Finding, error) {
	if !ids.Valid(id) {
		return nil, notFound("finding")
	}
	if in.Status != nil {
		if !slices.Contains([]string{"open", "accepted"}, *in.Status) {
			return nil, bad("status can be set to open or accepted; findings resolve when no longer detected")
		}
		if *in.Status == "accepted" && (in.Note == nil || strings.TrimSpace(*in.Note) == "") {
			return nil, bad("accepting a finding needs a note saying why")
		}
	}
	f, err := scanFinding(tx.QueryRow(ctx, `UPDATE mem_findings SET status=coalesce($2,status), failure_mode=coalesce($3,failure_mode), detection=coalesce($4,detection),
		degraded_behavior=coalesce($5,degraded_behavior), recovery=coalesce($6,recovery), note=coalesce($7,note) WHERE id=$1 RETURNING `+findingCols,
		id, in.Status, in.FailureMode, in.Detection, in.DegradedBehavior, in.Recovery, in.Note))
	if err == pgx.ErrNoRows {
		return nil, notFound("finding")
	}
	if err != nil {
		return nil, err
	}
	return f, s.audit(ctx, tx, tenantID, cellID, actor, "memory.finding.update", "finding:"+id, map[string]any{"status": f.Status})
}

// ---- known unknowns (CAP-RES-012) ----

// Unknown is something AETHERION knows it does not know.
type Unknown struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	SubjectKind string     `json:"subject_kind"`
	SubjectID   *string    `json:"subject_id,omitempty"`
	Description string     `json:"description"`
	Impact      string     `json:"impact"`
	DetectedBy  string     `json:"detected_by"`
	Status      string     `json:"status"`
	Note        string     `json:"note"`
	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
}

type unknownDet struct {
	fp, kind, subjectKind string
	subjectID             *string
	description, impact   string
}

func (s *Service) detectUnknowns(ctx context.Context, tx pgx.Tx) ([]unknownDet, error) {
	out := []unknownDet{}
	now := s.now()
	rows, err := tx.Query(ctx, `SELECT id::text, name, provider, last_discovery_at, coalesce(last_error,'') FROM connections WHERE management_mode <> 'retired'`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name, prov, lastErr string
		var last *time.Time
		if err := rows.Scan(&id, &name, &prov, &last, &lastErr); err != nil {
			rows.Close()
			return nil, err
		}
		cid := id
		switch {
		case lastErr != "":
			out = append(out, unknownDet{fp: "unreachable:connection:" + id, kind: "unreachable", subjectKind: "connection", subjectID: &cid,
				description: fmt.Sprintf("connection %s (%s) failed its last discovery", name, prov), impact: "inventory and relationships from this source may be out of date"})
		case last == nil:
			out = append(out, unknownDet{fp: "stale:connection:" + id, kind: "never_discovered", subjectKind: "connection", subjectID: &cid,
				description: fmt.Sprintf("connection %s (%s) has never been discovered", name, prov), impact: "nothing behind this connection is in the inventory"})
		case now.Sub(*last) > 24*time.Hour:
			out = append(out, unknownDet{fp: "stale:connection:" + id, kind: "stale", subjectKind: "connection", subjectID: &cid,
				description: fmt.Sprintf("connection %s (%s) was last discovered %s ago", name, prov, now.Sub(*last).Round(time.Hour)), impact: "changes since then are not reflected"})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text, name FROM mt_sources WHERE last_error <> ''`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, err
		}
		sid := id
		out = append(out, unknownDet{fp: "unreachable:metric_source:" + id, kind: "unreachable", subjectKind: "metric_source", subjectID: &sid,
			description: fmt.Sprintf("metric source %s failed its last pull", name), impact: "forecasts using its series are based on old data"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT type, count(*) FROM entities WHERE lifecycle_state <> 'retired' AND owner_ref = '' GROUP BY type ORDER BY type`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var typ string
		var n int
		if err := rows.Scan(&typ, &n); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, unknownDet{fp: "unowned:entity_type:" + typ, kind: "unowned", subjectKind: "entity_type",
			description: fmt.Sprintf("%d %s entit%s with no owner", n, typ, map[bool]string{true: "y", false: "ies"}[n == 1]), impact: "nobody is accountable or reachable when these break"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var low int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM relationships WHERE valid_to IS NULL AND confidence < 0.5`).Scan(&low); err != nil {
		return nil, err
	}
	if low > 0 {
		out = append(out, unknownDet{fp: "low_confidence:relationships", kind: "low_confidence", subjectKind: "relationship",
			description: fmt.Sprintf("%d relationship(s) are inferred with confidence below 0.5", low), impact: "impact analysis through them may be wrong"})
	}
	rows, err = tx.Query(ctx, `SELECT id::text, name FROM ops_services WHERE entity_id IS NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, err
		}
		sid := id
		out = append(out, unknownDet{fp: "unmapped:service:" + id, kind: "unmapped", subjectKind: "service", subjectID: &sid,
			description: fmt.Sprintf("service %s is not mapped to any inventory entity", name), impact: "what it runs on, and what breaks it, is unknown"})
	}
	rows.Close()
	return out, rows.Err()
}

const unknownCols = `id::text, kind, subject_kind, subject_id::text, description, impact, detected_by, status, note, first_seen, last_seen, resolved_at`

func scanUnknown(r pgx.Row) (*Unknown, error) {
	var u Unknown
	return &u, r.Scan(&u.ID, &u.Kind, &u.SubjectKind, &u.SubjectID, &u.Description, &u.Impact, &u.DetectedBy, &u.Status, &u.Note, &u.FirstSeen, &u.LastSeen, &u.ResolvedAt)
}

// Unknowns lists the register.
func (s *Service) Unknowns(ctx context.Context, tx pgx.Tx, status, before string) ([]*Unknown, error) {
	rows, err := tx.Query(ctx, `SELECT `+unknownCols+` FROM mem_unknowns WHERE ($1='' OR status=$1) AND ($2='' OR (CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, -extract(epoch FROM last_seen), id) > (SELECT CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, -extract(epoch FROM last_seen), id FROM mem_unknowns WHERE id=nullif($2,'')::uuid))
		ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, -extract(epoch FROM last_seen), id LIMIT 500`, status, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Unknown, error) { return scanUnknown(r) })
}

// UnknownInput records a manual unknown.
type UnknownInput struct {
	Description string `json:"description"`
	Impact      string `json:"impact"`
	SubjectKind string `json:"subject_kind"`
	SubjectID   string `json:"subject_id"`
}

// AddUnknown records something known to be unknown, such as a datacenter nobody has inventoried.
func (s *Service) AddUnknown(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in UnknownInput) (*Unknown, error) {
	if len(strings.TrimSpace(in.Description)) < 5 || len(in.Description) > 500 {
		return nil, bad("description must be 5 to 500 characters")
	}
	var sid *string
	if in.SubjectID != "" {
		if _, ok := title(ctx, tx, in.SubjectKind, in.SubjectID); !ok || !ids.Valid(in.SubjectID) {
			return nil, notFound("subject")
		}
		sid = &in.SubjectID
	}
	if in.SubjectKind == "" {
		in.SubjectKind = "organization"
	}
	id := ids.New()
	u, err := scanUnknown(tx.QueryRow(ctx, `INSERT INTO mem_unknowns (id, tenant_id, cell_id, fingerprint, kind, subject_kind, subject_id, description, impact, detected_by)
		VALUES ($1,$2,$3,$4,'manual',$5,$6,$7,$8,'manual') RETURNING `+unknownCols, id, tenantID, cellID, "manual:"+id, in.SubjectKind, sid, strings.TrimSpace(in.Description), in.Impact))
	if err != nil {
		return nil, err
	}
	return u, s.audit(ctx, tx, tenantID, cellID, actor, "memory.unknown.add", "unknown:"+id, nil)
}

// SetUnknownStatus acknowledges an unknown, reopens it, or resolves a manual one.
func (s *Service) SetUnknownStatus(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, status, note string) (*Unknown, error) {
	if !ids.Valid(id) {
		return nil, notFound("unknown")
	}
	var by string
	if err := tx.QueryRow(ctx, `SELECT detected_by FROM mem_unknowns WHERE id=$1`, id).Scan(&by); err == pgx.ErrNoRows {
		return nil, notFound("unknown")
	} else if err != nil {
		return nil, err
	}
	switch status {
	case "open", "acknowledged":
	case "resolved":
		if by == "auto" {
			return nil, &Error{409, "automatically detected unknowns resolve themselves once the gap is closed; acknowledge it instead"}
		}
	default:
		return nil, bad("status must be open, acknowledged or resolved")
	}
	if status == "acknowledged" && strings.TrimSpace(note) == "" {
		return nil, bad("acknowledging needs a note")
	}
	u, err := scanUnknown(tx.QueryRow(ctx, `UPDATE mem_unknowns SET status=$2, note=CASE WHEN $3='' THEN note ELSE $3 END, resolved_at=CASE WHEN $2='resolved' THEN now() ELSE NULL END WHERE id=$1 RETURNING `+unknownCols, id, status, note))
	if err != nil {
		return nil, err
	}
	return u, s.audit(ctx, tx, tenantID, cellID, actor, "memory.unknown.status", "unknown:"+id, map[string]any{"status": status})
}

// ---- integration health (CAP-XPR-006) ----

// Integration is the health of one data source.
type Integration struct {
	Kind         string     `json:"kind"` // connection | metric_source | pipeline
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Provider     string     `json:"provider"`
	LastActivity *time.Time `json:"last_activity,omitempty"`
	AgeSeconds   *int64     `json:"age_seconds,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	Yield        int        `json:"yield"` // entities, series or runs it produced
	Freshness    int        `json:"freshness_score"`
	Score        int        `json:"score"`
	Level        string     `json:"level"` // good | fair | poor
	Reasons      []string   `json:"reasons"`
}

func freshness(age time.Duration, expected time.Duration) int {
	switch {
	case age <= expected:
		return 100
	case age <= 4*expected:
		return 70
	case age <= 12*expected:
		return 40
	}
	return 0
}

// Integrations scores every connection, metric source and pipeline on freshness (60%) and
// error-free operation (40%). A source that produced nothing is capped at fair.
func (s *Service) Integrations(ctx context.Context, tx pgx.Tx) ([]Integration, int, error) {
	now := s.now()
	out := []Integration{}
	add := func(it Integration, expected time.Duration) {
		it.Reasons = []string{}
		if it.LastActivity == nil {
			it.Reasons = append(it.Reasons, "no activity recorded yet")
		} else {
			age := now.Sub(*it.LastActivity)
			sec := int64(age.Seconds())
			it.AgeSeconds = &sec
			it.Freshness = freshness(age, expected)
			if it.Freshness < 100 {
				it.Reasons = append(it.Reasons, fmt.Sprintf("last activity %s ago (expected within %s)", age.Round(time.Minute), expected))
			}
		}
		errScore := 100
		if it.LastError != "" {
			errScore = 0
			it.Reasons = append(it.Reasons, "last attempt failed")
		}
		it.Score = (it.Freshness*60 + errScore*40) / 100
		if it.Yield == 0 && it.Score > 79 {
			it.Score = 79
			it.Reasons = append(it.Reasons, "has produced nothing yet")
		}
		it.Level = "poor"
		if it.Score >= 80 {
			it.Level = "good"
		} else if it.Score >= 50 {
			it.Level = "fair"
		}
		out = append(out, it)
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.name, c.provider, c.last_discovery_at, coalesce(c.last_error,''), (SELECT count(*) FROM entities e WHERE e.connection_id=c.id)
		FROM connections c WHERE c.management_mode <> 'retired' ORDER BY c.name`)
	if err != nil {
		return nil, 0, err
	}
	var items []Integration
	for rows.Next() {
		it := Integration{Kind: "connection"}
		if err := rows.Scan(&it.ID, &it.Name, &it.Provider, &it.LastActivity, &it.LastError, &it.Yield); err != nil {
			rows.Close()
			return nil, 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for _, it := range items {
		add(it, 6*time.Hour)
	}
	items = items[:0]
	rows, err = tx.Query(ctx, `SELECT m.id::text, m.name, m.kind, m.last_pull_at, m.last_error, (SELECT count(*) FROM mt_series s WHERE s.source_id=m.id) FROM mt_sources m ORDER BY m.name`)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		it := Integration{Kind: "metric_source"}
		if err := rows.Scan(&it.ID, &it.Name, &it.Provider, &it.LastActivity, &it.LastError, &it.Yield); err != nil {
			rows.Close()
			return nil, 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for _, it := range items {
		add(it, time.Hour)
	}
	items = items[:0]
	rows, err = tx.Query(ctx, `SELECT p.id::text, p.name, p.provider, (SELECT max(updated_at) FROM dl_runs r WHERE r.pipeline_id=p.id), (SELECT count(*) FROM dl_runs r WHERE r.pipeline_id=p.id) FROM dl_pipelines p ORDER BY p.name`)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		it := Integration{Kind: "pipeline"}
		if err := rows.Scan(&it.ID, &it.Name, &it.Provider, &it.LastActivity, &it.Yield); err != nil {
			rows.Close()
			return nil, 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	for _, it := range items {
		add(it, 7*24*time.Hour)
	}
	overall := 0
	for _, it := range out {
		overall += it.Score
	}
	if len(out) > 0 {
		overall /= len(out)
	}
	return out, overall, rows.Err()
}

// Tick runs the detectors for every organization.
func (s *Service) Tick(ctx context.Context) error {
	type org struct{ id, cell string }
	var orgs []org
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, cell_id FROM organizations`)
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
			var o org
			return o, r.Scan(&o.id, &o.cell)
		})
		return err
	}); err != nil {
		return err
	}
	var first error
	for _, o := range orgs {
		if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
			_, err := s.Detect(ctx, tx, o.id, o.cell, "system:memory")
			return err
		}); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// RunScheduler runs Tick every interval until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = s.Tick(ctx)
		}
	}
}
