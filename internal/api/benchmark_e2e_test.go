package api_test

import (
	"strings"
	"testing"
)

// TestBenchmarks runs worker-host and PostgreSQL benchmarks end to end: conditions, verdicts
// against comparable runs, the reproducible report, run-to-run comparison and the guards
// (caps, read-only database workloads, production confirmation) (CAP-NEX-031/032, CAP-REL-003).
func TestBenchmarks(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"

	wl := e.do("GET", o+"/benchmarks/workloads", tok, nil, 200)["providers"].(map[string]any)
	for _, p := range []string{"host", "postgresql", "kafka", "k6", "ssh"} {
		if len(wl[p].([]any)) == 0 {
			t.Fatalf("no workloads for %s: %v", p, wl)
		}
	}

	runAndWait := func(bid string) map[string]any {
		t.Helper()
		id := e.do("POST", o+"/benchmarks/"+bid+"/runs", tok, nil, 202)["run"].(map[string]any)["id"].(string)
		var run map[string]any
		e.drive(func() bool {
			run = e.do("GET", o+"/benchmarks/runs/"+id, tok, nil, 200)["run"].(map[string]any)
			return run["status"] != "queued"
		})
		return run
	}

	// Worker host CPU: four identical runs build a baseline, then a verdict.
	cpu := e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "worker-cpu", "request": map[string]any{"workload": "cpu_sha256", "duration_s": 1, "concurrency": 2}}, 201)["benchmark"].(map[string]any)
	if cpu["kind"] != "cpu" || cpu["provider"] != "host" {
		t.Fatalf("benchmark: %v", cpu)
	}
	cid := cpu["id"].(string)
	verdicts := []string{}
	var last map[string]any
	for i := 0; i < 4; i++ {
		last = runAndWait(cid)
		if last["status"] != "succeeded" {
			t.Fatalf("run failed: %v", last["error"])
		}
		verdicts = append(verdicts, last["comparison"].(map[string]any)["verdict"].(string))
	}
	if verdicts[0] != "first_run" || verdicts[1] != "insufficient_baseline" || verdicts[2] != "insufficient_baseline" {
		t.Fatalf("verdicts: %v", verdicts)
	}
	if v := verdicts[3]; v != "no_change" && v != "improvement" && v != "regression" {
		t.Fatalf("a verdict after three comparable runs: %v", verdicts)
	}
	res := last["result"].(map[string]any)
	cond := res["conditions"].(map[string]any)
	if res["metrics"].(map[string]any)["mb_per_s"].(float64) <= 0 || cond["host"].(map[string]any)["cpus"].(float64) < 1 || cond["workload"] != "cpu_sha256" {
		t.Fatalf("result: %v", res)
	}

	// A second run cannot be queued while one is.
	e.do("POST", o+"/benchmarks/"+cid+"/runs", tok, nil, 202)
	e.do("POST", o+"/benchmarks/"+cid+"/runs", tok, nil, 409)
	e.drive(func() bool {
		b := e.do("GET", o+"/benchmarks/"+cid, tok, nil, 200)["benchmark"].(map[string]any)
		return b["runs"].([]any)[0].(map[string]any)["status"] != "queued"
	})

	// The report states the conditions and how to reproduce.
	resp := string(e.rawText("GET", o+"/benchmarks/runs/"+last["id"].(string)+"/report", tok))
	for _, want := range []string{"# Benchmark report: worker-cpu", "## Conditions", "Load generator", "## Comparison with earlier runs", "## Reproduce", "cpu_sha256"} {
		if !strings.Contains(resp, want) {
			t.Fatalf("report lacks %q:\n%s", want, resp)
		}
	}

	// PostgreSQL: SELECT 1 round trips against the target database.
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "bench-pg", "value": pass}, 201)["ref"].(string)
	pg := e.do("POST", o+"/connections", tok, map[string]any{"name": "bench-pg", "provider": "postgresql", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable"}}, 201)["connection"].(map[string]any)["id"].(string)
	sel := e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "pg-select1", "connection_id": pg, "request": map[string]any{"workload": "select1", "duration_s": 1, "concurrency": 4}}, 201)["benchmark"].(map[string]any)["id"].(string)
	pr := runAndWait(sel)
	if pr["status"] != "succeeded" {
		t.Fatalf("pg run: %v", pr["error"])
	}
	pres := pr["result"].(map[string]any)
	if pres["operations"].(float64) < 10 || !strings.HasPrefix(pres["conditions"].(map[string]any)["target_version"].(string), "PostgreSQL") || pres["latency_ms"].(map[string]any)["p95"].(float64) <= 0 {
		t.Fatalf("pg result: %v", pres)
	}

	// Database workloads are read only: a write fails before any load is generated.
	wr := e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "pg-write", "connection_id": pg, "request": map[string]any{"workload": "query", "duration_s": 1,
		"params": map[string]any{"sql": "CREATE TABLE bench_should_not_exist(id int)"}}}, 201)["benchmark"].(map[string]any)["id"].(string)
	if r := runAndWait(wr); r["status"] != "failed" || !strings.Contains(r["error"].(string), "read-only") {
		t.Fatalf("write workload: %v %v", r["status"], r["error"])
	}

	// Different workloads on different targets are side by side but not comparable.
	cmp := e.do("GET", o+"/benchmarks/compare?a="+last["id"].(string)+"&b="+pr["id"].(string), tok, nil, 200)
	if cmp["comparable"] != false || !strings.HasPrefix(cmp["statement"].(string), "not comparable") {
		t.Fatalf("compare: %v", cmp)
	}

	// Guards.
	e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "too-long", "request": map[string]any{"workload": "cpu_sha256", "duration_s": 999}}, 400)
	e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "gpu", "request": map[string]any{"workload": "gpu_burn"}}, 400)
	e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "worker-cpu", "request": map[string]any{"workload": "cpu_sha256"}}, 409)
	prod := e.do("POST", o+"/connections", tok, map[string]any{"name": "bench-pg-prod", "provider": "postgresql", "secret_ref": ref, "tier": "production",
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable"}}, 201)["connection"].(map[string]any)["id"].(string)
	pb := e.do("POST", o+"/benchmarks", tok, map[string]any{"name": "pg-prod", "connection_id": prod, "request": map[string]any{"workload": "select1", "duration_s": 1}}, 201)["benchmark"].(map[string]any)["id"].(string)
	e.do("POST", o+"/benchmarks/"+pb+"/runs", tok, nil, 403)
	e.do("POST", o+"/benchmarks/"+pb+"/runs", tok, map[string]any{"confirm_production": true}, 202)
	e.do("POST", o+"/members", tok, map[string]any{"email": "bench-viewer@example.test", "display_name": "Viewer", "role": "viewer", "password": "viewer-long-password"}, 201)
	viewer := e.login("bench-viewer@example.test", "viewer-long-password")
	e.do("GET", o+"/benchmarks", viewer, nil, 200)
	e.do("POST", o+"/benchmarks", viewer, map[string]any{"name": "nope", "request": map[string]any{"workload": "cpu_sha256"}}, 403)
	e.drive(func() bool {
		b := e.do("GET", o+"/benchmarks/"+pb, tok, nil, 200)["benchmark"].(map[string]any)
		return b["runs"].([]any)[0].(map[string]any)["status"] != "queued"
	})
	e.do("DELETE", o+"/benchmarks/"+pb, tok, nil, 204)
	e.do("GET", o+"/benchmarks/"+pb, tok, nil, 404)
}
