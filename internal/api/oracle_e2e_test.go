package api_test

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// fakePrometheus answers /api/v1/query_range like Prometheus: one series for "sum(...)"
// queries, two for anything else.
func fakePrometheus(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" || r.Header.Get("Authorization") != "Bearer prom-token" {
			w.WriteHeader(401)
			return
		}
		start, _ := strconv.ParseFloat(r.URL.Query().Get("start"), 64)
		end, _ := strconv.ParseFloat(r.URL.Query().Get("end"), 64)
		step, _ := strconv.ParseFloat(r.URL.Query().Get("step"), 64)
		var vals [][2]any
		for ts := start; ts <= end; ts += step {
			vals = append(vals, [2]any{ts, fmt.Sprintf("%.2f", 50+(ts-start)/86400)})
		}
		res := []map[string]any{{"metric": map[string]string{}, "values": vals}}
		if r.URL.Query().Get("query") == "node_filesystem_avail_bytes" {
			res = append(res, res[0])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": res}})
	}))
}

// TestCapacityOracle covers metric pulls from a Prometheus-compatible API, pushed samples,
// capacity exhaustion forecasts with ranges, rightsizing, regression detection, cost
// forecasts from actuals, deployment risk from recorded outcomes, and forecast backtesting.
func TestCapacityOracle(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	now := time.Now().UTC().Truncate(time.Hour)
	hourly := func(n int, f func(i int) float64) []map[string]any {
		out := make([]map[string]any, n)
		for i := range out {
			out[i] = map[string]any{"t": now.Add(-time.Duration(n-1-i) * time.Hour).Format(time.RFC3339), "v": f(i)}
		}
		return out
	}

	// Pull from Prometheus.
	prom := fakePrometheus(t)
	defer prom.Close()
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "prom", "value": "prom-token"}, 201)
	src := m(e.do("POST", o+"/metrics/sources", tok, map[string]any{"name": "prom", "kind": "prometheus", "url": prom.URL, "token_ref": "local:prom"}, 201)["source"])["id"].(string)
	e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "x", "query": "up"}, 400)
	pulled := m(e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "disk-used-gb", "unit": "GB", "source_id": src, "query": "sum(node_filesystem_size_bytes - node_filesystem_avail_bytes)", "step_seconds": 3600}, 201)["series"])
	e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "disk-bad", "source_id": src, "query": "node_filesystem_avail_bytes"}, 201)
	pr := e.do("POST", o+"/metrics/sources/"+src+"/pull", tok, nil, 200)
	if pr["series"].(float64) != 1 || pr["samples"].(float64) < 700 || m(pr["errors"])["disk-bad"] == nil {
		t.Fatalf("pull: %v", pr)
	}
	if again := e.do("POST", o+"/metrics/sources/"+src+"/pull", tok, nil, 200); again["samples"].(float64) > 2 {
		t.Fatalf("second pull should only fetch new points: %v", again)
	}
	if s := m(e.do("GET", o+"/metrics/series/"+pulled["id"].(string), tok, nil, 200)["series"]); s["samples"].(float64) < 700 {
		t.Fatalf("series: %v", s)
	}

	// Pushed: database connections climbing 2 per day toward max_connections 200.
	conn := m(e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "orders-db-connections", "unit": "connections"}, 201)["series"])["id"].(string)
	e.do("POST", o+"/metrics/series/"+conn+"/samples", tok, map[string]any{"samples": []map[string]any{{"t": now.Format(time.RFC3339), "v": math.Inf(1)}}}, 400)
	e.do("POST", o+"/metrics/series/"+conn+"/samples", tok, map[string]any{"samples": hourly(30*24, func(i int) float64 { return 100 + 2*float64(i)/24 + float64(i%5) })}, 200)
	item := m(e.do("POST", o+"/capacity", tok, map[string]any{"name": "orders-db connections", "series_id": conn, "limit": 200, "threshold_pct": 90}, 201)["item"])
	a := m(item["assessment"])
	// At ~160 now, +2/day: 180 (90%) is ~10 days away.
	at, _ := time.Parse(time.RFC3339, a["threshold_at"].(string))
	if a["status"] != "warning" || math.Abs(at.Sub(now).Hours()/24-10) > 2 || a["threshold_earliest"] == nil || a["model"] == nil || math.Abs(a["growth_per_day"].(float64)-2) > 0.3 {
		t.Fatalf("assessment: %v", a)
	}
	// Over-provisioned: a cache using 10 of 100 GB.
	cache := m(e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "cache-mem-gb", "unit": "GB"}, 201)["series"])["id"].(string)
	e.do("POST", o+"/metrics/series/"+cache+"/samples", tok, map[string]any{"samples": hourly(14*24, func(i int) float64 { return 10 + float64(i%3)*0.1 })}, 200)
	e.do("POST", o+"/capacity", tok, map[string]any{"name": "cache memory", "series_id": cache, "limit": 100, "monthly_cost": 300}, 201)
	empty := m(e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "new-volume"}, 201)["series"])["id"].(string)
	e.do("POST", o+"/capacity", tok, map[string]any{"name": "new volume", "series_id": empty, "limit": 10}, 201)
	e.do("POST", o+"/capacity", tok, map[string]any{"name": "bad", "series_id": empty, "limit": -1}, 400)
	items := list(e.do("GET", o+"/capacity", tok, nil, 200)["items"])
	states := map[string]string{}
	for _, it := range items {
		states[m(it)["name"].(string)] = m(m(it)["assessment"])["status"].(string)
	}
	if states["cache memory"] != "ok" || states["new volume"] != "insufficient_data" || states["orders-db connections"] != "warning" {
		t.Fatalf("states: %v", states)
	}
	rs := list(e.do("GET", o+"/capacity/rightsizing", tok, nil, 200)["items"])
	if len(rs) != 1 || m(rs[0])["name"] != "cache memory" || m(rs[0])["suggested_limit"].(float64) > 20 || m(rs[0])["estimated_monthly_saving"].(float64) < 200 {
		t.Fatalf("rightsizing: %v", rs)
	}

	// Regression: p95 latency jumped from ~120 ms to ~180 ms in the last day.
	lat := m(e.do("POST", o+"/metrics/series", tok, map[string]any{"name": "checkout-p95-ms", "unit": "ms"}, 201)["series"])["id"].(string)
	e.do("POST", o+"/metrics/series/"+lat+"/samples", tok, map[string]any{"samples": hourly(8*24, func(i int) float64 {
		if i >= 7*24 {
			return 180 + float64(i%4)
		}
		return 120 + float64(i%6)
	})}, 200)
	if rg := e.do("GET", o+"/metrics/series/"+lat+"/regression", tok, nil, 200); rg["verdict"] != "regression" || m(rg["shift"])["change_pct"].(float64) < 40 {
		t.Fatalf("regression: %v", rg)
	}
	if rg := e.do("GET", o+"/metrics/series/"+cache+"/regression", tok, nil, 200); rg["verdict"] != "no_change" {
		t.Fatalf("flat series: %v", rg)
	}

	// Cost forecast from 60 days of daily actuals growing 1 EUR per day.
	var recs []map[string]any
	for d := 60; d >= 1; d-- {
		day := now.Truncate(24*time.Hour).AddDate(0, 0, -d)
		recs = append(recs, map[string]any{"key": fmt.Sprintf("d%d", d), "period_start": day.Format(time.RFC3339), "period_end": day.Add(24*time.Hour - time.Second).Format(time.RFC3339), "amount": 100 + float64(60-d) + float64(d%3)*2})
	}
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "cloud-bill", "kind": "actual", "currency": "EUR", "granularity": "day", "records": recs}, 201)
	cf := list(e.do("GET", o+"/forecasts/cost?months=2", tok, nil, 200)["items"])
	if len(cf) != 1 {
		t.Fatalf("cost forecast: %v", cf)
	}
	c0 := m(cf[0])
	mo := list(c0["months"])
	m1 := m(mo[0])
	if c0["currency"] != "EUR" || len(mo) != 2 || m1["low"].(float64) >= m1["expected"].(float64) || m1["high"].(float64) <= m1["expected"].(float64) || m1["expected"].(float64) < 30*150 {
		t.Fatalf("cost forecast: %v", c0)
	}

	// Deployment risk from recorded outcomes: 12 deployments of checkout, 6 failed.
	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "checkout", "title": "Checkout", "tier": 1}, 201)["service"])["id"].(string)
	quiet := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "search", "title": "Search", "tier": 2}, 201)["service"])["id"].(string)
	var orgID string
	_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(e.ctx, `SELECT id::text FROM organizations WHERE slug='acme'`).Scan(&orgID); err != nil {
			return err
		}
		for i := 0; i < 32; i++ {
			s, status := svc, "succeeded"
			if i >= 12 {
				s = quiet // 20 deployments of search, all fine
			} else if i%2 == 0 {
				status = "failed"
			}
			rel := ids.New()
			if _, err := tx.Exec(e.ctx, `INSERT INTO dl_releases (id, tenant_id, cell_id, service_id, version, status, created_by) VALUES ($1,$2,'cell-test',$3,$4,'approved','test')`, rel, orgID, s, fmt.Sprintf("1.%d", i)); err != nil {
				return err
			}
			if _, err := tx.Exec(e.ctx, `INSERT INTO dl_deployments (id, tenant_id, cell_id, service_id, release_id, stage, strategy, status, started_by, finished_at) VALUES ($1,$2,'cell-test',$3,$4,'production','rolling',$5,'test',now())`, ids.New(), orgID, s, rel, status); err != nil {
				return err
			}
		}
		return nil
	})
	risk := e.do("GET", o+"/forecasts/deployment-risk?service_id="+svc+"&stage=production", tok, nil, 200)
	if risk["level"] != "high" || m(risk["service"])["total"].(float64) != 12 || len(list(risk["evidence"])) != 6 || risk["comparison"] != "fails more often than the rest of the organization" {
		t.Fatalf("risk: %v", risk)
	}
	if r := e.do("GET", o+"/forecasts/deployment-risk?service_id="+quiet+"&stage=production", tok, nil, 200); r["level"] != "low" {
		t.Fatalf("quiet service: %v", r)
	}

	// Forecasts are made on a schedule too, so a series nobody looks at still builds a record.
	counted := func() (n int) {
		_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(e.ctx, `SELECT count(*) FROM or_forecasts`).Scan(&n)
		})
		return n
	}
	want := counted() // made above because the pages were opened
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error { _, err := tx.Exec(e.ctx, `DELETE FROM or_forecasts`); return err }); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Oracle.Record(e.ctx); err != nil {
		t.Fatal(err)
	}
	after := counted()
	if err := e.srv.Oracle.Record(e.ctx); err != nil || want == 0 || after != want || counted() != after {
		t.Fatalf("scheduled forecasts: want %d, got %d, then %d (%v)", want, after, counted(), err)
	}

	// Backtesting: move time forward past the recorded forecasts and score them.
	e.do("POST", o+"/metrics/series/"+conn+"/samples", tok, map[string]any{"samples": []map[string]any{{"t": now.Add(7 * 24 * time.Hour).Format(time.RFC3339), "v": 174}}}, 200)
	e.srv.Oracle.Now = func() time.Time { return now.Add(7*24*time.Hour + time.Hour) }
	n, err := e.srv.Oracle.Tick(e.ctx)
	e.srv.Oracle.Now = nil
	if err != nil || n < 1 {
		t.Fatalf("evaluate: %d %v", n, err)
	}
	cal := list(e.do("GET", o+"/forecasts/calibration", tok, nil, 200)["items"])
	found := false
	for _, c := range cal {
		if m(c)["kind"] == "series" && m(c)["evaluated"].(float64) >= 1 && m(c)["verdict"] == "not enough evaluated forecasts yet" {
			found = true
		}
	}
	if !found {
		t.Fatalf("calibration: %v", cal)
	}
	// The forecast itself shows how the earlier one turned out; an unscored one says nothing.
	scored, unscored := 0, 0
	for _, c := range list(e.do("GET", o+"/capacity", tok, nil, 200)["items"]) {
		if tr := m(m(c)["assessment"])["track_record"]; tr == nil {
			unscored++
		} else if r := m(tr); m(c)["series_id"] == conn && r["scored"].(float64) >= 1 && r["last_actual"].(float64) == 174 && r["mape"] != nil && r["inside_range_pct"] != nil {
			scored++
		}
	}
	if scored == 0 || unscored == 0 {
		t.Fatalf("track records: %d scored, %d without", scored, unscored)
	}
}
