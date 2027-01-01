// Package oracle stores metrics, plans capacity and makes forecasts that are checked against
// what actually happened (CAP-NEX-023..027, CAP-XPR-003, CAP-FIN-006/007/009, CAP-INT-033/038).
package oracle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(w string) error      { return &Error{404, w + " not found"} }

// Service wires the oracle.
type Service struct {
	DB      *db.DB
	Secrets *secrets.Service
	Log     *slog.Logger
	Now     func() time.Time
	HTTP    *http.Client
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	kind := "user"
	if strings.HasPrefix(actor, "token:") {
		kind = "api_token"
	} else if strings.HasPrefix(actor, "system") {
		kind = "system"
	}
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kind, Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- metric sources (Prometheus-compatible query API) ----

// Source is a Prometheus or VictoriaMetrics endpoint.
type Source struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	URL        string     `json:"url"`
	TokenRef   string     `json:"token_ref,omitempty"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastPullAt *time.Time `json:"last_pull_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

// CreateSource registers a source.
func (s *Service) CreateSource(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Source) (*Source, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Kind == "" {
		in.Kind = "prometheus"
	}
	if in.Name == "" || (in.Kind != "prometheus" && in.Kind != "victoriametrics") {
		return nil, bad("name is required and kind must be prometheus or victoriametrics")
	}
	u, err := url.Parse(in.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, bad("url must be an http(s) URL")
	}
	if in.TokenRef != "" && !secrets.ValidRef(in.TokenRef) {
		return nil, bad("token_ref must be a secret reference")
	}
	in.ID = ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mt_sources (id, tenant_id, cell_id, name, kind, url, token_ref, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		in.ID, tenantID, cellID, in.Name, in.Kind, strings.TrimRight(in.URL, "/"), in.TokenRef, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a source with that name exists"}
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "metrics.source_created", "metric_source:"+in.ID, map[string]any{"name": in.Name, "kind": in.Kind, "url": in.URL}); err != nil {
		return nil, err
	}
	return s.getSource(ctx, tx, in.ID)
}

func (s *Service) getSource(ctx context.Context, tx pgx.Tx, id string) (*Source, error) {
	if !ids.Valid(id) {
		return nil, notFound("source")
	}
	x := &Source{}
	err := tx.QueryRow(ctx, `SELECT id, name, kind, url, token_ref, created_by, created_at, last_pull_at, last_error FROM mt_sources WHERE id=$1`, id).
		Scan(&x.ID, &x.Name, &x.Kind, &x.URL, &x.TokenRef, &x.CreatedBy, &x.CreatedAt, &x.LastPullAt, &x.LastError)
	if err == pgx.ErrNoRows {
		return nil, notFound("source")
	}
	return x, err
}

// Sources lists sources.
func (s *Service) Sources(ctx context.Context, tx pgx.Tx) ([]Source, error) {
	rows, err := tx.Query(ctx, `SELECT id, name, kind, url, token_ref, created_by, created_at, last_pull_at, last_error FROM mt_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Source, error) {
		var x Source
		return x, r.Scan(&x.ID, &x.Name, &x.Kind, &x.URL, &x.TokenRef, &x.CreatedBy, &x.CreatedAt, &x.LastPullAt, &x.LastError)
	})
}

// metricsHTTP refuses cloud metadata and link-local addresses: the source URL is supplied by
// an organization while the request leaves from the control plane.
var metricsHTTP = (&netguard.Policy{}).Client(30 * time.Second)

func (s *Service) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return metricsHTTP
}

// queryRange runs a PromQL range query that must return exactly one series.
func (s *Service) queryRange(ctx context.Context, tenantID string, src *Source, query string, start, end time.Time, step int) ([]Point, error) {
	q := url.Values{"query": {query}, "start": {strconv.FormatInt(start.Unix(), 10)}, "end": {strconv.FormatInt(end.Unix(), 10)}, "step": {strconv.Itoa(step)}}
	req, err := http.NewRequestWithContext(ctx, "GET", src.URL+"/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if src.TokenRef != "" {
		tok, err := s.Secrets.Resolve(ctx, tenantID, src.TokenRef)
		if err != nil {
			return nil, fmt.Errorf("token could not be resolved")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	var out struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Values [][2]any `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("unexpected response (status %d)", resp.StatusCode)
	}
	if out.Status != "success" {
		return nil, fmt.Errorf("query failed: %s", out.Error)
	}
	if out.Data.ResultType != "matrix" || len(out.Data.Result) != 1 {
		return nil, fmt.Errorf("query must return exactly one series (got %d); aggregate it, for example with sum()", len(out.Data.Result))
	}
	pts := []Point{}
	for _, v := range out.Data.Result[0].Values {
		ts, ok := v[0].(float64)
		vs, ok2 := v[1].(string)
		if !ok || !ok2 {
			continue
		}
		f, err := strconv.ParseFloat(vs, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			continue
		}
		pts = append(pts, Point{T: time.Unix(int64(ts), int64((ts-math.Floor(ts))*1e9)).UTC(), V: f})
	}
	return pts, nil
}

// PullResult says what a pull fetched.
type PullResult struct {
	Series  int               `json:"series"`
	Samples int               `json:"samples"`
	Errors  map[string]string `json:"errors"`
}

// Pull fetches new samples for every series that has a query on this source (up to 30 days
// back on the first pull).
func (s *Service) Pull(ctx context.Context, tx pgx.Tx, tenantID, sourceID string) (*PullResult, error) {
	src, err := s.getSource(ctx, tx, sourceID)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT s.id, s.name, s.query, s.step_seconds, (SELECT max(ts) FROM mt_samples m WHERE m.series_id=s.id) FROM mt_series s WHERE s.source_id=$1 AND s.query<>''`, sourceID)
	if err != nil {
		return nil, err
	}
	type ser struct {
		id, name, query string
		step            int
		last            *time.Time
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ser, error) {
		var x ser
		return x, r.Scan(&x.id, &x.name, &x.query, &x.step, &x.last)
	})
	if err != nil {
		return nil, err
	}
	res := &PullResult{Errors: map[string]string{}}
	end := s.now()
	for _, x := range list {
		start := end.Add(-30 * 24 * time.Hour)
		if x.last != nil && x.last.After(start) {
			start = x.last.Add(time.Second)
		}
		if n := end.Sub(start) / (time.Duration(x.step) * time.Second); n > 11000 {
			start = end.Add(-11000 * time.Duration(x.step) * time.Second) // Prometheus caps points per series
		}
		pts, err := s.queryRange(ctx, tenantID, src, x.query, start, end, x.step)
		if err != nil {
			res.Errors[x.name] = err.Error()
			continue
		}
		n, err := s.insert(ctx, tx, tenantID, x.id, pts)
		if err != nil {
			return nil, err
		}
		res.Series++
		res.Samples += n
	}
	msg := ""
	for k, v := range res.Errors {
		msg = k + ": " + v
		break
	}
	if _, err := tx.Exec(ctx, `UPDATE mt_sources SET last_pull_at=now(), last_error=$2 WHERE id=$1`, sourceID, msg); err != nil {
		return nil, err
	}
	return res, nil
}

// ---- series ----

// Series is a named metric.
type Series struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Unit          string     `json:"unit"`
	HigherIsWorse *bool      `json:"higher_is_worse"`
	SourceID      *string    `json:"source_id,omitempty"`
	Query         string     `json:"query,omitempty"`
	StepSeconds   int        `json:"step_seconds"`
	ServiceID     *string    `json:"service_id,omitempty"`
	EntityID      *string    `json:"entity_id,omitempty"`
	Samples       int        `json:"samples"`
	LastValue     *float64   `json:"last_value,omitempty"`
	LastAt        *time.Time `json:"last_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// CreateSeries registers a series (pushed, or pulled with a PromQL query).
func (s *Service) CreateSeries(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Series) (*Series, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 {
		return nil, bad("name is required")
	}
	if in.StepSeconds == 0 {
		in.StepSeconds = 3600
	}
	if in.StepSeconds < 15 || in.StepSeconds > 86400 {
		return nil, bad("step_seconds must be 15 to 86400")
	}
	if (in.Query != "") != (in.SourceID != nil) {
		return nil, bad("a pulled series needs both source_id and query")
	}
	if in.SourceID != nil {
		if _, err := s.getSource(ctx, tx, *in.SourceID); err != nil {
			return nil, bad("source not found")
		}
	}
	hw := in.HigherIsWorse == nil || *in.HigherIsWorse
	in.ID = ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mt_series (id, tenant_id, cell_id, name, unit, higher_is_worse, source_id, query, step_seconds, service_id, entity_id, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		in.ID, tenantID, cellID, in.Name, in.Unit, hw, in.SourceID, in.Query, in.StepSeconds, in.ServiceID, in.EntityID, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a series with that name exists"}
		}
		if strings.Contains(err.Error(), "foreign key") {
			return nil, bad("service not found")
		}
		return nil, err
	}
	return s.GetSeries(ctx, tx, in.ID)
}

const seriesCols = `s.id, s.name, s.unit, s.higher_is_worse, s.source_id, s.query, s.step_seconds, s.service_id, s.entity_id, s.created_at,
	(SELECT count(*) FROM mt_samples m WHERE m.series_id=s.id), l.value, l.ts`
const seriesFrom = ` FROM mt_series s LEFT JOIN LATERAL (SELECT value, ts FROM mt_samples m WHERE m.series_id=s.id ORDER BY ts DESC LIMIT 1) l ON true`

func scanSeries(r pgx.Row) (*Series, error) {
	x := &Series{}
	var hw bool
	err := r.Scan(&x.ID, &x.Name, &x.Unit, &hw, &x.SourceID, &x.Query, &x.StepSeconds, &x.ServiceID, &x.EntityID, &x.CreatedAt, &x.Samples, &x.LastValue, &x.LastAt)
	x.HigherIsWorse = &hw
	return x, err
}

// GetSeries returns one series.
func (s *Service) GetSeries(ctx context.Context, tx pgx.Tx, id string) (*Series, error) {
	if !ids.Valid(id) {
		return nil, notFound("series")
	}
	x, err := scanSeries(tx.QueryRow(ctx, `SELECT `+seriesCols+seriesFrom+` WHERE s.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("series")
	}
	return x, err
}

// ListSeries lists series.
func (s *Service) ListSeries(ctx context.Context, tx pgx.Tx) ([]Series, error) {
	rows, err := tx.Query(ctx, `SELECT `+seriesCols+seriesFrom+` ORDER BY s.name LIMIT 2000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Series{}
	for rows.Next() {
		x, err := scanSeries(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Service) insert(ctx context.Context, tx pgx.Tx, tenantID, seriesID string, pts []Point) (int, error) {
	n := 0
	for start := 0; start < len(pts); start += 5000 {
		end := min(start+5000, len(pts))
		ts := make([]time.Time, 0, end-start)
		vs := make([]float64, 0, end-start)
		for _, p := range pts[start:end] {
			ts = append(ts, p.T)
			vs = append(vs, p.V)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO mt_samples (tenant_id, series_id, ts, value) SELECT $1, $2, t, v FROM unnest($3::timestamptz[], $4::float8[]) AS u(t, v)
			ON CONFLICT (series_id, ts) DO UPDATE SET value=EXCLUDED.value`, tenantID, seriesID, ts, vs)
		if err != nil {
			return n, err
		}
		n += int(tag.RowsAffected())
	}
	return n, nil
}

// PushSamples stores samples for a series.
func (s *Service) PushSamples(ctx context.Context, tx pgx.Tx, tenantID, seriesID string, pts []Point) (int, error) {
	if _, err := s.GetSeries(ctx, tx, seriesID); err != nil {
		return 0, err
	}
	if len(pts) == 0 || len(pts) > 50000 {
		return 0, bad("send 1 to 50000 samples")
	}
	for _, p := range pts {
		if p.T.IsZero() || math.IsNaN(p.V) || math.IsInf(p.V, 0) {
			return 0, bad("every sample needs a time and a finite value")
		}
	}
	return s.insert(ctx, tx, tenantID, seriesID, pts)
}

// Samples returns samples in a window, oldest first. Of more than 100,000 it returns the newest.
func (s *Service) Samples(ctx context.Context, tx pgx.Tx, seriesID string, from, to time.Time) ([]Point, error) {
	rows, err := tx.Query(ctx, `SELECT ts, value FROM (SELECT ts, value FROM mt_samples WHERE series_id=$1 AND ts >= $2 AND ts <= $3 ORDER BY ts DESC LIMIT 100000) s ORDER BY ts`, seriesID, from, to)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Point, error) {
		var p Point
		return p, r.Scan(&p.T, &p.V)
	})
}

// ---- regression detection (CAP-NEX-024) ----

// Regression is the result of comparing recent behaviour with a baseline.
type Regression struct {
	SeriesID    string   `json:"series_id"`
	Series      string   `json:"series"`
	Shift       *Shift   `json:"shift,omitempty"`
	Verdict     string   `json:"verdict"` // regression | improvement | no_change | insufficient_data
	Method      string   `json:"method"`
	Limitations []string `json:"limitations"`
}

// DetectRegression compares the last recent window with the preceding baseline window.
func (s *Service) DetectRegression(ctx context.Context, tx pgx.Tx, seriesID string, baseline, recent time.Duration) (*Regression, error) {
	ser, err := s.GetSeries(ctx, tx, seriesID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	pts, err := s.Samples(ctx, tx, seriesID, now.Add(-recent-baseline), now)
	if err != nil {
		return nil, err
	}
	var b, r []float64
	cut := now.Add(-recent)
	for _, p := range pts {
		if p.T.Before(cut) {
			b = append(b, p.V)
		} else {
			r = append(r, p.V)
		}
	}
	out := &Regression{SeriesID: ser.ID, Series: ser.Name, Method: "welch-t-1: Welch's t-test, |t| > 3.3 and change of at least 10%",
		Limitations: []string{"assumes the baseline window was normal", "does not account for seasonality such as weekday traffic"}}
	sh, err := CompareWindows(b, r)
	if err != nil {
		out.Verdict = "insufficient_data"
		out.Limitations = append(out.Limitations, err.Error())
		return out, nil
	}
	out.Shift = sh
	worse := (sh.ChangePct > 0) == *ser.HigherIsWorse
	switch {
	case !sh.Significant || math.Abs(sh.ChangePct) < 10:
		out.Verdict = "no_change"
	case worse:
		out.Verdict = "regression"
	default:
		out.Verdict = "improvement"
	}
	return out, nil
}

// percentile returns the p-th percentile (0-100) of values.
func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	i := int(math.Ceil(p/100*float64(len(c)))) - 1
	return c[max(0, min(i, len(c)-1))]
}
