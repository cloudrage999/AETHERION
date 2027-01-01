package devportal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/clip"
)

// ---- task-to-code traceability (CAP-DEV-014) ----

var (
	issueKeyRe = regexp.MustCompile(`\b[A-Z][A-Z0-9]{1,9}-[1-9][0-9]{0,6}\b`)
	ghIssueRe  = regexp.MustCompile(`(?:^|[\s(\[,])#([1-9][0-9]{0,6})\b`)
	shaRe      = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

// IssueKeys extracts tracker keys (PROJ-123) and GitHub/GitLab references (#123) from text.
func IssueKeys(text string) []string {
	out := []string{}
	for _, k := range issueKeyRe.FindAllString(text, -1) {
		if !slices.Contains(out, k) && !strings.HasPrefix(k, "CVE-") && !strings.HasPrefix(k, "GHSA-") && !strings.HasPrefix(k, "SHA-") {
			out = append(out, k)
		}
	}
	for _, m := range ghIssueRe.FindAllStringSubmatch(text, -1) {
		if k := "#" + m[1]; !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// Commit is a commit reported by CI or a webhook.
type Commit struct {
	Repo        string     `json:"repo"`
	SHA         string     `json:"sha"`
	Message     string     `json:"message"`
	Author      string     `json:"author"`
	CommittedAt *time.Time `json:"committed_at"`
	IssueKeys   []string   `json:"issue_keys"`
}

// RecordCommits stores commits with the issue keys found in their messages. Re-sending a
// commit is harmless.
func (s *Service) RecordCommits(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in []Commit) (int, error) {
	if len(in) == 0 || len(in) > 1000 {
		return 0, bad("send 1 to 1000 commits")
	}
	n := 0
	for i, c := range in {
		c.SHA = strings.ToLower(strings.TrimSpace(c.SHA))
		if !shaRe.MatchString(c.SHA) || strings.TrimSpace(c.Repo) == "" {
			return 0, bad("commit %d needs a repo and a hex sha", i+1)
		}
		if len(c.Message) > 20000 {
			c.Message = clip.Text(c.Message, 20000)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO dp_commits (id, tenant_id, cell_id, repo, sha, message, author, committed_at, issue_keys) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (tenant_id, repo, sha) DO NOTHING`, ids.New(), tenantID, cellID, strings.TrimSuffix(c.Repo, ".git"), c.SHA, c.Message, c.Author, c.CommittedAt, IssueKeys(c.Message))
		if err != nil {
			return n, err
		}
		n += int(tag.RowsAffected())
	}
	return n, s.audit(ctx, tx, tenantID, cellID, actor, "devportal.commits.record", "commits", map[string]any{"received": len(in), "new": n})
}

// TraceStep is one stage of an issue's path to production.
type TraceStep struct {
	Kind   string         `json:"kind"` // commit | run | release | deployment
	ID     string         `json:"id"`
	Title  string         `json:"title"`
	Status string         `json:"status,omitempty"`
	At     *time.Time     `json:"at,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

// Trace is everything recorded for one issue key.
type Trace struct {
	Issue       string      `json:"issue"`
	Commits     []TraceStep `json:"commits"`
	Runs        []TraceStep `json:"runs"`
	Releases    []TraceStep `json:"releases"`
	Deployments []TraceStep `json:"deployments"`
	Stages      []string    `json:"stages_reached"`
	Summary     string      `json:"summary"`
}

// TraceIssue follows an issue key from commits (and branch names) to pipeline runs, releases
// built from those runs and their deployments.
func (s *Service) TraceIssue(ctx context.Context, tx pgx.Tx, issue, repo string) (*Trace, error) {
	issue = strings.TrimSpace(issue)
	if len(IssueKeys(" "+issue)) != 1 || IssueKeys(" " + issue)[0] != issue {
		return nil, bad("issue must look like PROJ-123 or #123")
	}
	t := &Trace{Issue: issue, Commits: []TraceStep{}, Runs: []TraceStep{}, Releases: []TraceStep{}, Deployments: []TraceStep{}, Stages: []string{}}
	rows, err := tx.Query(ctx, `SELECT sha, repo, split_part(message, E'\n', 1), author, committed_at FROM dp_commits WHERE issue_keys @> ARRAY[$1] AND ($2='' OR repo=$2) ORDER BY committed_at NULLS LAST LIMIT 200`, issue, repo)
	if err != nil {
		return nil, err
	}
	shas := []string{}
	for rows.Next() {
		var st TraceStep
		var r, author string
		if err := rows.Scan(&st.ID, &r, &st.Title, &author, &st.At); err != nil {
			rows.Close()
			return nil, err
		}
		st.Kind, st.Data = "commit", map[string]any{"repo": r, "author": author}
		shas = append(shas, st.ID)
		t.Commits = append(t.Commits, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Runs of those commits, or of branches named after the issue.
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(issue) + "%"
	if strings.HasPrefix(issue, "#") {
		like = "" // branch names do not carry #123 references
	}
	rows, err = tx.Query(ctx, `SELECT r.id::text, p.name, r.status, r.commit_sha, r.ref, r.url, coalesce(r.finished_at, r.started_at, r.updated_at) FROM dl_runs r JOIN dl_pipelines p ON p.id=r.pipeline_id
		WHERE (r.commit_sha = ANY($1) OR ($2 <> '' AND r.ref ILIKE $2)) AND ($3='' OR p.repo=$3) ORDER BY 7 LIMIT 200`, shas, like, repo)
	if err != nil {
		return nil, err
	}
	runIDs := []string{}
	for rows.Next() {
		var st TraceStep
		var sha, ref, url string
		if err := rows.Scan(&st.ID, &st.Title, &st.Status, &sha, &ref, &url, &st.At); err != nil {
			rows.Close()
			return nil, err
		}
		st.Kind, st.Data = "run", map[string]any{"commit": sha, "ref": ref, "url": url}
		runIDs = append(runIDs, st.ID)
		t.Runs = append(t.Runs, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT r.id::text, s.name || ' ' || r.version, r.status, r.created_at FROM dl_releases r JOIN ops_services s ON s.id=r.service_id
		WHERE r.run_id::text = ANY($1) OR ($2 <> '' AND r.notes LIKE '%' || $2 || '%') ORDER BY r.created_at LIMIT 200`, runIDs, issue)
	if err != nil {
		return nil, err
	}
	relIDs := []string{}
	for rows.Next() {
		var st TraceStep
		if err := rows.Scan(&st.ID, &st.Title, &st.Status, &st.At); err != nil {
			rows.Close()
			return nil, err
		}
		st.Kind = "release"
		relIDs = append(relIDs, st.ID)
		t.Releases = append(t.Releases, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT d.id::text, s.name || ' ' || r.version || ' to ' || d.stage, d.status, d.stage, coalesce(d.finished_at, d.created_at) FROM dl_deployments d
		JOIN dl_releases r ON r.id=d.release_id JOIN ops_services s ON s.id=d.service_id WHERE d.release_id::text = ANY($1) ORDER BY d.created_at LIMIT 200`, relIDs)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st TraceStep
		var stage string
		if err := rows.Scan(&st.ID, &st.Title, &st.Status, &stage, &st.At); err != nil {
			rows.Close()
			return nil, err
		}
		st.Kind, st.Data = "deployment", map[string]any{"stage": stage}
		if st.Status == "succeeded" && !slices.Contains(t.Stages, stage) {
			t.Stages = append(t.Stages, stage)
		}
		t.Deployments = append(t.Deployments, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch {
	case len(t.Commits) == 0 && len(t.Runs) == 0:
		t.Summary = "no recorded commits or runs mention " + issue
	case len(t.Stages) > 0:
		t.Summary = "deployed to " + strings.Join(t.Stages, ", ")
	case len(t.Releases) > 0:
		t.Summary = "released, not deployed yet"
	case len(t.Runs) > 0:
		t.Summary = "built, not released yet"
	default:
		t.Summary = "committed, no pipeline run recorded"
	}
	return t, rows.Err()
}

// ---- repository explorer (CAP-DEV-001) ----

// Repo summarizes one repository from what AETHERION has seen of it.
type Repo struct {
	URL           string     `json:"url"`
	Pipelines     int        `json:"pipelines"`
	Services      []string   `json:"services"`
	LastRunStatus *string    `json:"last_run_status,omitempty"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastCommitAt  *time.Time `json:"last_commit_at,omitempty"`
	Commits       int        `json:"commits"`
	OpenHigh      int        `json:"open_high_findings"`
	Coverage      *float64   `json:"coverage_pct,omitempty"`
	LatestScanSHA *string    `json:"latest_scanned_commit,omitempty"`
}

// Repos lists repositories known from pipelines, scans, coverage reports and commits.
func (s *Service) Repos(ctx context.Context, tx pgx.Tx, q string) ([]Repo, error) {
	rows, err := tx.Query(ctx, `WITH repos AS (
			SELECT repo FROM dl_pipelines WHERE repo <> '' UNION SELECT repo FROM cq_scans UNION SELECT repo FROM cq_coverage UNION SELECT repo FROM dp_commits)
		SELECT r.repo,
			(SELECT count(*) FROM dl_pipelines p WHERE p.repo=r.repo),
			coalesce((SELECT array_agg(DISTINCT s.name ORDER BY s.name) FROM dl_pipelines p JOIN ops_services s ON s.id=p.service_id WHERE p.repo=r.repo), '{}'),
			lr.status, lr.at,
			(SELECT max(committed_at) FROM dp_commits c WHERE c.repo=r.repo),
			(SELECT count(*) FROM dp_commits c WHERE c.repo=r.repo),
			ls.commit_sha,
			coalesce((SELECT count(*) FROM cq_findings f JOIN cq_scans sc ON sc.id=f.scan_id WHERE sc.repo=r.repo AND sc.commit_sha=ls.commit_sha AND NOT f.tool_suppressed AND f.severity IN ('critical','high')), 0),
			(SELECT percent::float8 FROM cq_coverage cv WHERE cv.repo=r.repo ORDER BY created_at DESC LIMIT 1)
		FROM repos r
		LEFT JOIN LATERAL (SELECT x.status, coalesce(x.finished_at, x.updated_at) AS at FROM dl_runs x JOIN dl_pipelines p ON p.id=x.pipeline_id WHERE p.repo=r.repo ORDER BY x.updated_at DESC LIMIT 1) lr ON true
		LEFT JOIN LATERAL (SELECT commit_sha FROM cq_scans sc WHERE sc.repo=r.repo ORDER BY created_at DESC LIMIT 1) ls ON true
		WHERE $1='' OR r.repo ILIKE '%' || $1 || '%' ORDER BY r.repo LIMIT 500`, q)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Repo, error) {
		var x Repo
		return x, r.Scan(&x.URL, &x.Pipelines, &x.Services, &x.LastRunStatus, &x.LastRunAt, &x.LastCommitAt, &x.Commits, &x.LatestScanSHA, &x.OpenHigh, &x.Coverage)
	})
}

// ---- dependency intelligence (CAP-DEV-016) ----

// DepUse is one package version and who ships it.
type DepUse struct {
	Version  string   `json:"version"`
	Services []string `json:"services"`
}

// Dependency is a package across the latest release of every service.
type Dependency struct {
	Name      string   `json:"name"`
	Ecosystem string   `json:"ecosystem"`
	Licenses  []string `json:"licenses"`
	Versions  []DepUse `json:"versions"`
	Services  int      `json:"services"`
	Drift     bool     `json:"version_drift"`
	Copyleft  bool     `json:"copyleft"`
}

func copyleft(lic []string) bool {
	for _, l := range lic {
		u := strings.ToUpper(l)
		if strings.Contains(u, "GPL") || strings.Contains(u, "EUPL") || strings.Contains(u, "MPL") || strings.Contains(u, "SSPL") {
			return true
		}
	}
	return false
}

// Dependencies lists packages shipped in the latest release of each service, from the newest
// SBOM of each release artifact. q filters by package name; driftOnly keeps packages shipped
// in more than one version.
func (s *Service) Dependencies(ctx context.Context, tx pgx.Tx, q string, driftOnly bool) ([]Dependency, error) {
	rows, err := tx.Query(ctx, `WITH lr AS (SELECT DISTINCT ON (service_id) id, service_id FROM dl_releases WHERE status <> 'withdrawn' ORDER BY service_id, created_at DESC),
			sb AS (SELECT DISTINCT ON (artifact_id) id, artifact_id FROM sc_sboms ORDER BY artifact_id, created_at DESC)
		SELECT c.name, c.ecosystem, c.version, s.name, c.licenses FROM lr JOIN dl_release_artifacts ra ON ra.release_id=lr.id JOIN sb ON sb.artifact_id=ra.artifact_id
			JOIN sc_components c ON c.sbom_id=sb.id JOIN ops_services s ON s.id=lr.service_id
		WHERE $1='' OR c.name ILIKE '%' || $1 || '%' OR c.purl ILIKE '%' || $1 || '%' ORDER BY c.name, c.ecosystem, c.version, s.name LIMIT 100000`, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	idx := map[string]*Dependency{}
	order := []string{}
	for rows.Next() {
		var name, eco, ver, svc string
		var lic []string
		if err := rows.Scan(&name, &eco, &ver, &svc, &lic); err != nil {
			return nil, err
		}
		k := eco + "|" + name
		d, ok := idx[k]
		if !ok {
			d = &Dependency{Name: name, Ecosystem: eco, Licenses: []string{}, Versions: []DepUse{}}
			idx[k] = d
			order = append(order, k)
		}
		for _, l := range lic {
			if !slices.Contains(d.Licenses, l) {
				d.Licenses = append(d.Licenses, l)
			}
		}
		i := slices.IndexFunc(d.Versions, func(u DepUse) bool { return u.Version == ver })
		if i < 0 {
			d.Versions = append(d.Versions, DepUse{Version: ver, Services: []string{}})
			i = len(d.Versions) - 1
		}
		if !slices.Contains(d.Versions[i].Services, svc) {
			d.Versions[i].Services = append(d.Versions[i].Services, svc)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []Dependency{}
	for _, k := range order {
		d := idx[k]
		seen := map[string]bool{}
		for _, v := range d.Versions {
			for _, sv := range v.Services {
				seen[sv] = true
			}
		}
		d.Services, d.Drift, d.Copyleft = len(seen), len(d.Versions) > 1, copyleft(d.Licenses)
		if !driftOnly || d.Drift {
			out = append(out, *d)
		}
	}
	slices.SortStableFunc(out, func(a, b Dependency) int { return b.Services - a.Services })
	if len(out) > 2000 {
		out = out[:2000]
	}
	return out, nil
}

// ---- developer dashboard (CAP-DEV-019) ----

// Dashboard is one person's view of the work around them.
func (s *Service) Dashboard(ctx context.Context, tx pgx.Tx, userID string) (map[string]any, error) {
	out := map[string]any{}
	q := func(key, sql string, scan func(pgx.CollectableRow) (map[string]any, error), args ...any) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, scan)
		if err != nil {
			return err
		}
		out[key] = orEmpty(items)
		return nil
	}
	if err := q("my_services", `SELECT id::text, name, tier, (SELECT count(*) FROM incidents i WHERE i.service_id=s.id AND i.status IN ('triggered','acknowledged','mitigated')) FROM ops_services s WHERE owner_id=$1 ORDER BY tier, name`,
		func(r pgx.CollectableRow) (map[string]any, error) {
			var id, name string
			var tier, open int
			err := r.Scan(&id, &name, &tier, &open)
			return map[string]any{"id": id, "name": name, "tier": tier, "open_incidents": open}, err
		}, userID); err != nil {
		return nil, err
	}
	if err := q("my_changes", `SELECT id::text, title, status, updated_at FROM change_requests WHERE requested_by=$1 AND status NOT IN ('succeeded','failed','cancelled','rejected','policy_denied') ORDER BY updated_at DESC LIMIT 20`,
		func(r pgx.CollectableRow) (map[string]any, error) {
			var id, title, st string
			var at time.Time
			err := r.Scan(&id, &title, &st, &at)
			return map[string]any{"id": id, "title": title, "status": st, "updated_at": at}, err
		}, userID); err != nil {
		return nil, err
	}
	if err := q("awaiting_others_approval", `SELECT id::text, title, risk_level, created_at FROM change_requests WHERE status='awaiting_approval' AND requested_by <> $1 ORDER BY created_at LIMIT 20`,
		func(r pgx.CollectableRow) (map[string]any, error) {
			var id, title string
			var risk *string
			var at time.Time
			err := r.Scan(&id, &title, &risk, &at)
			return map[string]any{"id": id, "title": title, "risk_level": risk, "created_at": at}, err
		}, userID); err != nil {
		return nil, err
	}
	if err := q("failing_pipelines", `SELECT p.id::text, p.name, p.repo, lr.url, lr.at FROM dl_pipelines p JOIN ops_services s ON s.id=p.service_id
			JOIN LATERAL (SELECT status, url, updated_at AS at FROM dl_runs WHERE pipeline_id=p.id ORDER BY updated_at DESC LIMIT 1) lr ON true
			WHERE s.owner_id=$1 AND lr.status='failed' ORDER BY lr.at DESC`,
		func(r pgx.CollectableRow) (map[string]any, error) {
			var id, name, repo, url string
			var at time.Time
			err := r.Scan(&id, &name, &repo, &url, &at)
			return map[string]any{"id": id, "name": name, "repo": repo, "url": url, "at": at}, err
		}, userID); err != nil {
		return nil, err
	}
	if err := q("recent_deployments", `SELECT d.id::text, s.name, r.version, d.stage, d.status, d.created_at FROM dl_deployments d JOIN ops_services s ON s.id=d.service_id JOIN dl_releases r ON r.id=d.release_id
			WHERE s.owner_id=$1 ORDER BY d.created_at DESC LIMIT 10`,
		func(r pgx.CollectableRow) (map[string]any, error) {
			var id, svc, ver, stage, st string
			var at time.Time
			err := r.Scan(&id, &svc, &ver, &stage, &st, &at)
			return map[string]any{"id": id, "service": svc, "version": ver, "stage": stage, "status": st, "created_at": at}, err
		}, userID); err != nil {
		return nil, err
	}
	if err := q("my_environments", `SELECT id::text, name, status, expires_at FROM environments WHERE created_by=$1 AND status NOT IN ('torn_down') ORDER BY created_at DESC LIMIT 20`,
		func(r pgx.CollectableRow) (map[string]any, error) {
			var id, name, st string
			var exp *time.Time
			err := r.Scan(&id, &name, &st, &exp)
			return map[string]any{"id": id, "name": name, "status": st, "expires_at": exp}, err
		}, userID); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- architecture view (CAP-DEV-018) ----

// ArchNode is a box in the architecture view.
type ArchNode struct {
	ID    string         `json:"id"` // kind:id
	Kind  string         `json:"kind"`
	Label string         `json:"label"`
	Layer int            `json:"layer"`
	Data  map[string]any `json:"data,omitempty"`
}

// ArchEdge is an arrow in the architecture view.
type ArchEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"` // depends_on | runs_on | exposes
}

// Architecture returns services in layers (callers above what they call), the inventory
// entities they run on and the APIs they expose.
func (s *Service) Architecture(ctx context.Context, tx pgx.Tx) ([]ArchNode, []ArchEdge, error) {
	nodes := []ArchNode{}
	edges := []ArchEdge{}
	rows, err := tx.Query(ctx, `SELECT id::text, name, tier, team, entity_id::text FROM ops_services ORDER BY name`)
	if err != nil {
		return nil, nil, err
	}
	type svc struct {
		id, name, team string
		tier           int
		entity         *string
	}
	var svcs []svc
	for rows.Next() {
		var x svc
		if err := rows.Scan(&x.id, &x.name, &x.tier, &x.team, &x.entity); err != nil {
			rows.Close()
			return nil, nil, err
		}
		svcs = append(svcs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	deps := map[string][]string{}
	rows, err = tx.Query(ctx, `SELECT service_id::text, depends_on_id::text FROM ops_service_deps`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var a, b string
		if err := rows.Scan(&a, &b); err != nil {
			rows.Close()
			return nil, nil, err
		}
		deps[a] = append(deps[a], b)
		edges = append(edges, ArchEdge{From: "service:" + a, To: "service:" + b, Kind: "depends_on"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	// Layer = longest path from a caller; bounded so cycles cannot loop.
	layer := map[string]int{}
	for i := 0; i < len(svcs)+1; i++ {
		changed := false
		for a, bs := range deps {
			for _, b := range bs {
				if layer[a]+1 > layer[b] && layer[a]+1 <= len(svcs) {
					layer[b] = layer[a] + 1
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	maxL := 0
	for _, x := range svcs {
		nodes = append(nodes, ArchNode{ID: "service:" + x.id, Kind: "service", Label: x.name, Layer: layer[x.id], Data: map[string]any{"tier": x.tier, "team": x.team}})
		maxL = max(maxL, layer[x.id])
	}
	seenEnt := map[string]bool{}
	for _, x := range svcs {
		if x.entity == nil {
			continue
		}
		edges = append(edges, ArchEdge{From: "service:" + x.id, To: "entity:" + *x.entity, Kind: "runs_on"})
		if seenEnt[*x.entity] {
			continue
		}
		seenEnt[*x.entity] = true
		var typ, name string
		if err := tx.QueryRow(ctx, `SELECT type, name FROM entities WHERE id=$1`, *x.entity).Scan(&typ, &name); err == nil {
			nodes = append(nodes, ArchNode{ID: "entity:" + *x.entity, Kind: "entity", Label: name, Layer: maxL + 1, Data: map[string]any{"type": typ}})
		}
	}
	rows, err = tx.Query(ctx, `SELECT a.id::text, a.name, a.service_id::text FROM dp_apis a WHERE a.service_id IS NOT NULL ORDER BY a.name`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id, name, sid string
		if err := rows.Scan(&id, &name, &sid); err != nil {
			rows.Close()
			return nil, nil, err
		}
		nodes = append(nodes, ArchNode{ID: "api:" + id, Kind: "api", Label: name, Layer: layer[sid], Data: map[string]any{"service_id": sid}})
		edges = append(edges, ArchEdge{From: "service:" + sid, To: "api:" + id, Kind: "exposes"})
	}
	rows.Close()
	return nodes, edges, rows.Err()
}

// ---- tenant export (CAP-XPR-007) ----

// exportTables lists what an export contains. Secret material (sealed secrets, session and
// token hashes, CA keys, signing keys, SCIM tokens) is never exported; secret references are.
var exportTables = []string{
	"projects", "connections", "entities", "relationships", "blueprints", "environments", "change_requests", "approvals",
	"ops_services", "ops_service_deps", "runbooks", "slos", "incidents", "incident_events", "postmortems", "alert_rules",
	"escalation_policies", "oncall_schedules", "cost_records", "budgets", "backup_policies", "dr_plans",
	"dl_pipelines", "dl_releases", "dl_deployments", "dl_promotion_paths", "cq_gates", "cap_items", "mt_series", "mt_sources",
	"sc_artifacts", "sc_sboms", "sc_policy", "rm_targets", "rm_gateways", "mem_decisions", "mem_lessons", "mem_links", "mem_findings", "mem_unknowns",
	"dp_apis", "dp_api_versions", "dp_commits",
}

// ExportTable is one table of an export.
type ExportTable struct {
	Rows      int             `json:"rows"`
	Truncated bool            `json:"truncated"`
	SHA256    string          `json:"sha256"`
	Data      json.RawMessage `json:"data"`
}

// Export returns the organization's configuration and records as JSON, table by table, with
// a SHA-256 of each table's rows. Up to 50 000 rows per table are included.
func (s *Service) Export(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, slug string) (map[string]any, error) {
	const limit = 50000
	tables := map[string]ExportTable{}
	total := 0
	for _, t := range exportTables {
		var raw []byte
		var n int
		if err := tx.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(x) - 'tenant_id' - 'cell_id'), '[]'::jsonb), count(*) FROM (SELECT * FROM `+pgx.Identifier{t}.Sanitize()+` LIMIT $1) x`, limit+1).Scan(&raw, &n); err != nil {
			return nil, err
		}
		et := ExportTable{Rows: n, Data: raw}
		if n > limit {
			var rows []json.RawMessage
			_ = json.Unmarshal(raw, &rows)
			raw, _ = json.Marshal(rows[:limit])
			et = ExportTable{Rows: limit, Truncated: true, Data: raw}
		}
		sum := sha256.Sum256(et.Data)
		et.SHA256 = hex.EncodeToString(sum[:])
		tables[t] = et
		total += et.Rows
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "devportal.export", "organization", map[string]any{"tables": len(tables), "rows": total}); err != nil {
		return nil, err
	}
	return map[string]any{"format": "aetherion-export/v1", "organization": slug, "exported_at": s.now(), "excluded": []string{"secret values", "sessions", "API token hashes", "SSH CA and signing keys", "SCIM tokens", "users' credentials"},
		"rows": total, "tables": tables}, nil
}
