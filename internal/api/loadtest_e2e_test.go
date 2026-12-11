package api_test

// End-to-end test of load testing (CAP-INT-097, CAP-CQS-016): a k6 load test run as a change by
// the worker against a real HTTP service, and real k6 summaries uploaded to code quality,
// compared with their baseline and enforced by the quality gate.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const k6Script = `import http from 'k6/http';
export const options = { vus: 2, duration: '2s', thresholds: { http_req_duration: ['p(95)<' + __ENV.P95], http_req_failed: ['rate<0.01'] } };
export default function () { http.get(__ENV.URL); }
`

func TestLoadTests(t *testing.T) {
	k6 := os.Getenv("AETHER_K6_BIN")
	if k6 == "" {
		k6 = "k6"
	}
	if _, err := exec.LookPath(k6); err != nil {
		t.Skip("SKIPPED: k6 binary not installed (AETHER_K6_BIN)")
	}
	var delay atomic.Int64
	var hits atomic.Int64
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(time.Duration(delay.Load()))
		w.Write([]byte("ok"))
	}))
	defer svc.Close()

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }

	// A load test is a change: exact plan, run by the worker, verified afterwards.
	cn := e.do("POST", o+"/connections", tok, map[string]any{"name": "shop-api-load", "provider": "k6", "discover": true,
		"config": map[string]any{"base_url": svc.URL, "allow_http": true, "max_rps": 20, "max_duration_s": 10}}, 201)
	connID := m(cn["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+connID, tok, nil, 200)["connection"])["status"] == "connected"
	})
	e.do("POST", o+"/changes", tok, map[string]any{"connection_id": connID, "operation": "k6.load_test", "params": map[string]any{"rate": 500, "duration_s": 2}}, 201)
	before := hits.Load()
	ch := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": connID, "operation": "k6.load_test",
		"params": map[string]any{"path": "/health", "rate": 10, "duration_s": 2, "p95_ms": 300}}, 201)
	done := e.waitTerminal(tok, "acme", ch["id"].(string))
	if done["status"] != "succeeded" || hits.Load()-before < 15 {
		t.Fatalf("load test change: %v (%d requests) %s", done["status"], hits.Load()-before, toJSON(done["verification"]))
	}
	if facts := toJSON(m(done["plan"])["facts"]); !strings.Contains(facts, `"total_requests":20`) {
		t.Fatalf("plan facts: %s", facts)
	}

	// Real k6 summaries uploaded from CI.
	dir := t.TempDir()
	script := filepath.Join(dir, "t.js")
	_ = os.WriteFile(script, []byte(k6Script), 0o600)
	summary := func(p95 string) []byte {
		out := filepath.Join(dir, "s.json")
		cmd := exec.Command(k6, "run", "--quiet", "--no-usage-report", "--summary-export", out, script)
		cmd.Env = append(os.Environ(), "URL="+svc.URL, "P95="+p95, "K6_NO_USAGE_REPORT=true")
		if b, err := cmd.CombinedOutput(); err != nil && !strings.Contains(err.Error(), "99") {
			t.Fatalf("k6: %v %s", err, b)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	repo := "https://github.com/acme/shop-api"
	sha1, sha2, sha3 := strings.Repeat("c1", 20), strings.Repeat("d2", 20), strings.Repeat("e3", 20)
	q := func(sha string) string {
		return o + "/quality/load-tests?repo=" + repo + "&commit=" + sha + "&name=checkout"
	}

	delay.Store(int64(5 * time.Millisecond))
	l1 := m(e.raw("POST", q(sha1), tok, summary("1000"), nil, 201)["load_test"])
	if l1["thresholds_ok"] != true || l1["requests"].(float64) < 10 || l1["baseline_id"] != nil || l1["evidence_id"] == nil {
		t.Fatalf("first run: %v", l1)
	}
	e.raw("POST", q(sha1), tok, []byte(`{"not":"k6"}`), nil, 400)

	gate := map[string]any{"block_severity": "none", "require_load_test": true, "max_p95_regression_pct": 50}
	e.do("PUT", o+"/quality/gate", tok, gate, 200)
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha3, tok, nil, 200); ev["passed"] != false || !strings.Contains(toJSON(ev), "no load test result") {
		t.Fatalf("missing load test must fail the gate: %s", toJSON(ev))
	}

	// The service gets slower: thresholds hold, but p95 regresses past the gate's limit.
	delay.Store(int64(40 * time.Millisecond))
	l2 := m(e.raw("POST", q(sha2), tok, summary("1000"), nil, 201)["load_test"])
	if l2["baseline_id"] != l1["id"] || l2["p95_change_pct"].(float64) < 100 {
		t.Fatalf("regression not measured: %v", l2)
	}
	ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha2, tok, nil, 200)
	if ev["passed"] != false || !strings.Contains(toJSON(ev), "p95 of checkout changed") {
		t.Fatalf("regression must fail the gate: %s", toJSON(ev))
	}
	// Crossed thresholds also fail it.
	l3 := m(e.raw("POST", q(sha3), tok, summary("10"), nil, 201)["load_test"])
	if l3["thresholds_ok"] != false || !strings.Contains(toJSON(l3["failed_thresholds"]), "http_req_duration") {
		t.Fatalf("crossed thresholds: %v", l3)
	}
	if items := e.do("GET", o+"/quality/load-tests?repo="+repo, tok, nil, 200)["items"].([]any); len(items) != 3 {
		t.Fatalf("history: %d", len(items))
	}
}
