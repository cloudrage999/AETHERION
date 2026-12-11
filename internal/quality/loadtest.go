package quality

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/providers/k6"
)

// ---- performance and load tests (CAP-CQS-016) ----

// LoadTest is one stored load test result.
type LoadTest struct {
	ID           string    `json:"id"`
	Repo         string    `json:"repo"`
	Commit       string    `json:"commit"`
	Name         string    `json:"name"`
	Tool         string    `json:"tool"`
	Requests     int64     `json:"requests"`
	RPS          float64   `json:"rps"`
	P95Ms        float64   `json:"p95_ms"`
	P99Ms        float64   `json:"p99_ms"`
	AvgMs        float64   `json:"avg_ms"`
	ErrorRate    float64   `json:"error_rate"`
	ThresholdsOK bool      `json:"thresholds_ok"`
	Failed       []string  `json:"failed_thresholds"`
	BaselineID   *string   `json:"baseline_id,omitempty"`
	P95ChangePct *float64  `json:"p95_change_pct,omitempty"`
	EvidenceID   *string   `json:"evidence_id,omitempty"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

var loadNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

// UploadLoadTest stores a k6 --summary-export document and compares it with the previous run of
// the same test in the same repository.
func (s *Service) UploadLoadTest(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, t Target, name string, raw []byte) (*LoadTest, error) {
	if err := s.resolve(ctx, tx, &t); err != nil {
		return nil, err
	}
	if !loadNameRe.MatchString(name) {
		return nil, bad("name must be 1-100 lowercase letters, digits, dots, dashes or underscores")
	}
	if len(raw) > MaxReportBytes {
		return nil, bad("report is larger than %d bytes", MaxReportBytes)
	}
	sum, err := k6.ParseSummary(raw)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	for _, v := range []float64{sum.RPS, sum.P95Ms, sum.P99Ms, sum.AvgMs, sum.ErrorRate} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return nil, bad("summary has invalid numbers")
		}
	}
	lt := &LoadTest{ID: ids.New(), Repo: t.Repo, Commit: t.Commit, Name: name, Tool: "k6", Requests: sum.Requests, RPS: sum.RPS, P95Ms: sum.P95Ms,
		P99Ms: sum.P99Ms, AvgMs: sum.AvgMs, ErrorRate: sum.ErrorRate, ThresholdsOK: sum.Passed, Failed: sum.Failed, CreatedBy: actor, CreatedAt: s.now()}
	if lt.Failed == nil {
		lt.Failed = []string{}
	}
	var bid string
	var bp95 float64
	if err := tx.QueryRow(ctx, `SELECT id::text, p95_ms FROM cq_load_tests WHERE repo=$1 AND name=$2 AND commit_sha<>$3 ORDER BY created_at DESC LIMIT 1`, t.Repo, name, t.Commit).Scan(&bid, &bp95); err == nil {
		lt.BaselineID = &bid
		if bp95 > 0 {
			ch := round2((lt.P95Ms - bp95) / bp95 * 100)
			lt.P95ChangePct = &ch
		}
	} else if err != pgx.ErrNoRows {
		return nil, err
	}
	item, err := evidence.NewItem("k6-summary", string(raw))
	if err != nil {
		return nil, err
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "repo:" + t.Repo + "@" + t.Commit, Kind: "load_test", CreatedAt: s.now(), Items: []evidence.BundleItem{item},
		Summary: map[string]any{"name": name, "requests": lt.Requests, "p95_ms": lt.P95Ms, "error_rate": lt.ErrorRate, "thresholds_ok": lt.ThresholdsOK}})
	if err != nil {
		return nil, err
	}
	lt.EvidenceID = &rec.ID
	if _, err := tx.Exec(ctx, `INSERT INTO cq_load_tests (id, tenant_id, cell_id, repo, commit_sha, run_id, name, tool, requests, rps, p95_ms, p99_ms, avg_ms, error_rate, thresholds_ok, failed, baseline_id, p95_change_pct, evidence_id, created_by, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		lt.ID, tenantID, cellID, lt.Repo, lt.Commit, nullable(t.RunID), name, lt.Tool, lt.Requests, lt.RPS, lt.P95Ms, lt.P99Ms, lt.AvgMs, lt.ErrorRate, lt.ThresholdsOK, lt.Failed,
		lt.BaselineID, lt.P95ChangePct, rec.ID, actor, lt.CreatedAt); err != nil {
		return nil, err
	}
	return lt, s.audit(ctx, tx, tenantID, cellID, actor, "quality.load_test_uploaded", "repo:"+t.Repo, map[string]any{"commit": t.Commit, "name": name, "p95_ms": lt.P95Ms, "thresholds_ok": lt.ThresholdsOK})
}

// LoadTests lists a repository's load test history, newest first.
func (s *Service) LoadTests(ctx context.Context, tx pgx.Tx, repo, name string, limit int) ([]LoadTest, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT id::text, repo, commit_sha, name, tool, requests, rps, p95_ms, p99_ms, avg_ms, error_rate, thresholds_ok, failed, baseline_id::text, p95_change_pct, evidence_id::text, created_by, created_at
		FROM cq_load_tests WHERE repo=$1 AND ($2='' OR name=$2) ORDER BY created_at DESC LIMIT $3`, repo, name, limit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (LoadTest, error) {
		var x LoadTest
		return x, r.Scan(&x.ID, &x.Repo, &x.Commit, &x.Name, &x.Tool, &x.Requests, &x.RPS, &x.P95Ms, &x.P99Ms, &x.AvgMs, &x.ErrorRate, &x.ThresholdsOK, &x.Failed, &x.BaselineID, &x.P95ChangePct, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt)
	})
	if out == nil {
		out = []LoadTest{}
	}
	return out, err
}

// loadTestChecks adds the gate's load test conditions for a commit.
func (s *Service) loadTestChecks(ctx context.Context, tx pgx.Tx, g *Gate, t Target, add func(string, bool, string)) error {
	if !g.RequireLoadTest && g.MaxP95RegressionPct == nil {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (name) name, thresholds_ok, p95_change_pct FROM cq_load_tests WHERE repo=$1 AND commit_sha LIKE $2||'%' ORDER BY name, created_at DESC`, t.Repo, t.Commit)
	if err != nil {
		return err
	}
	type latest struct {
		name   string
		ok     bool
		change *float64
	}
	ls, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (latest, error) {
		var x latest
		return x, r.Scan(&x.name, &x.ok, &x.change)
	})
	if err != nil {
		return err
	}
	if g.RequireLoadTest {
		failed := 0
		for _, l := range ls {
			if !l.ok {
				failed++
			}
		}
		switch {
		case len(ls) == 0:
			add("load_test", false, "no load test result for this commit")
		default:
			add("load_test", failed == 0, fmt.Sprintf("%d load test(s), %d crossed thresholds", len(ls), failed))
		}
	}
	if g.MaxP95RegressionPct != nil {
		worst, worstName := math.Inf(-1), ""
		for _, l := range ls {
			if l.change != nil && *l.change > worst {
				worst, worstName = *l.change, l.name
			}
		}
		if worstName == "" {
			add("p95_regression", !g.RequireLoadTest || len(ls) > 0, "no baseline to compare with")
		} else {
			add("p95_regression", worst <= *g.MaxP95RegressionPct, fmt.Sprintf("p95 of %s changed %+.2f%%, at most +%.2f%% allowed", worstName, worst, *g.MaxP95RegressionPct))
		}
	}
	return nil
}
