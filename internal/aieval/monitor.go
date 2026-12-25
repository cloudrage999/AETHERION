package aieval

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// Thresholds mark a model degraded (CAP-AIC-008). Zero values use the defaults.
type Thresholds struct {
	MaxErrorRate float64 `json:"max_error_rate"` // failed / (succeeded + failed); default 0.05
	MaxP95MS     float64 `json:"max_p95_ms"`     // default 10000
	MinPassRate  float64 `json:"min_pass_rate"`  // latest evaluation; default 0 (off)
}

// ModelHealth is one model's behaviour in a window, from the gateway's request traces.
type ModelHealth struct {
	Model         string     `json:"model"`
	Requests      int        `json:"requests"`
	Succeeded     int        `json:"succeeded"`
	Failed        int        `json:"failed"`
	Refused       int        `json:"refused"`
	ErrorRate     float64    `json:"error_rate"`
	P50MS         float64    `json:"latency_p50_ms"`
	P95MS         float64    `json:"latency_p95_ms"`
	P99MS         float64    `json:"latency_p99_ms"`
	InputTokens   int64      `json:"input_tokens"`
	OutputTokens  int64      `json:"output_tokens"`
	Cost          float64    `json:"cost"`
	FallbackRate  float64    `json:"fallback_rate"`  // requests that needed more than one attempt
	InjectionRate float64    `json:"injection_rate"` // requests with prompt-injection findings
	Redactions    int64      `json:"redactions"`
	EvalPassRate  *float64   `json:"latest_eval_pass_rate,omitempty"`
	EvalRunID     *string    `json:"latest_eval_run_id,omitempty"`
	EvalAt        *time.Time `json:"latest_eval_at,omitempty"`
	Status        string     `json:"status"` // ok | degraded | idle
	Reasons       []string   `json:"reasons"`
	Series        []Bucket   `json:"series"`
}

// Bucket is one hour of a model's traffic.
type Bucket struct {
	Hour     time.Time `json:"hour"`
	Requests int       `json:"requests"`
	Failed   int       `json:"failed"`
	P95MS    float64   `json:"latency_p95_ms"`
}

func r3(v float64) float64 { return math.Round(v*1000) / 1000 }

// Monitor reports per-model (alias) health since a time.
func (s *Service) Monitor(ctx context.Context, tx pgx.Tx, since time.Time, th Thresholds) ([]ModelHealth, error) {
	if th.MaxErrorRate == 0 {
		th.MaxErrorRate = 0.05
	}
	if th.MaxP95MS == 0 {
		th.MaxP95MS = 10000
	}
	rows, err := tx.Query(ctx, `SELECT alias, count(*), count(*) FILTER (WHERE status='succeeded'), count(*) FILTER (WHERE status='failed'), count(*) FILTER (WHERE status='refused'),
		COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status='succeeded'),0),
		COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status='succeeded'),0),
		COALESCE(percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status='succeeded'),0),
		COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0), COALESCE(sum(cost),0)::float8,
		count(*) FILTER (WHERE jsonb_array_length(attempts) > 1), count(*) FILTER (WHERE jsonb_array_length(injection) > 0),
		COALESCE(sum((SELECT COALESCE(sum(value::text::bigint),0) FROM jsonb_each(redactions))),0)
		FROM ai_requests WHERE created_at >= $1 GROUP BY alias ORDER BY 2 DESC, 1`, since)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ModelHealth, error) {
		var m ModelHealth
		var fb, inj int
		err := r.Scan(&m.Model, &m.Requests, &m.Succeeded, &m.Failed, &m.Refused, &m.P50MS, &m.P95MS, &m.P99MS, &m.InputTokens, &m.OutputTokens, &m.Cost, &fb, &inj, &m.Redactions)
		if m.Succeeded+m.Failed > 0 {
			m.ErrorRate = r3(float64(m.Failed) / float64(m.Succeeded+m.Failed))
		}
		if m.Requests > 0 {
			m.FallbackRate, m.InjectionRate = r3(float64(fb)/float64(m.Requests)), r3(float64(inj)/float64(m.Requests))
		}
		m.P50MS, m.P95MS, m.P99MS, m.Cost = math.Round(m.P50MS*10)/10, math.Round(m.P95MS*10)/10, math.Round(m.P99MS*10)/10, math.Round(m.Cost*1e6)/1e6
		return m, err
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		m := &out[i]
		m.Reasons, m.Series = []string{}, []Bucket{}
		brows, err := tx.Query(ctx, `SELECT date_trunc('hour', created_at), count(*), count(*) FILTER (WHERE status='failed'),
			COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status='succeeded'),0)
			FROM ai_requests WHERE created_at >= $1 AND alias=$2 GROUP BY 1 ORDER BY 1`, since, m.Model)
		if err != nil {
			return nil, err
		}
		m.Series, err = pgx.CollectRows(brows, func(r pgx.CollectableRow) (Bucket, error) {
			var b Bucket
			err := r.Scan(&b.Hour, &b.Requests, &b.Failed, &b.P95MS)
			b.P95MS = math.Round(b.P95MS*10) / 10
			return b, err
		})
		if err != nil {
			return nil, err
		}
		// The latest completed evaluation that covered this model.
		var sum []ModelSummary
		var runID string
		var at time.Time
		err = tx.QueryRow(ctx, `SELECT id::text, summary, finished_at FROM ai_eval_runs WHERE status='completed' AND $1 = ANY(models) ORDER BY finished_at DESC LIMIT 1`, m.Model).
			Scan(&runID, &sum, &at)
		if err == nil {
			for _, x := range sum {
				if x.Model == m.Model {
					pr := x.PassRate
					m.EvalPassRate, m.EvalRunID, m.EvalAt = &pr, &runID, &at
				}
			}
		} else if err != pgx.ErrNoRows {
			return nil, err
		}
		switch {
		case m.Succeeded+m.Failed == 0:
			m.Status = "idle"
		default:
			m.Status = "ok"
		}
		if m.Succeeded+m.Failed > 0 && m.ErrorRate > th.MaxErrorRate {
			m.Reasons = append(m.Reasons, "error rate above threshold")
		}
		if m.P95MS > th.MaxP95MS {
			m.Reasons = append(m.Reasons, "p95 latency above threshold")
		}
		if th.MinPassRate > 0 && m.EvalPassRate != nil && *m.EvalPassRate < th.MinPassRate {
			m.Reasons = append(m.Reasons, "latest evaluation pass rate below threshold")
		}
		if len(m.Reasons) > 0 {
			m.Status = "degraded"
		}
	}
	return out, nil
}
