package api_test

// Deployment verification from outside the cluster end to end (CAP-DEL-012): a worker
// probes the deployed service over HTTP; a passing verification completes the step, a
// failing one fails the deployment and rolls it back automatically, a report-only
// verification changes nothing, and one the worker may not run (egress refused) records an
// error without inventing a verdict.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

func TestDeploymentVerification(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			fmt.Fprint(w, `{"status":"ok","version":"1.0.0"}`)
		case "/checkout":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer app.Close()

	e.do("POST", o+"/members", tok, map[string]any{"email": "appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	atok := e.login("appr@example.test", "approver-long-password")
	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "shop-web", "title": "Shop web", "tier": 1}, 201)["service"])["id"].(string)
	pid := m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "shop-web-ci", "service_id": svc, "repo": "https://github.com/acme/shop-web", "provider": "generic"}, 201)["pipeline"])["id"].(string)
	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"production"}}, 200)
	release := func(n int) string {
		run := m(e.do("POST", o+"/pipelines/"+pid+"/runs", tok, map[string]any{"external_id": fmt.Sprint(n), "commit_sha": strings.Repeat(fmt.Sprint(n), 40), "ref": "main", "status": "succeeded"}, 200)["run"])["id"].(string)
		e.raw("POST", o+"/pipeline-runs/"+run+"/test-reports?name=unit", tok, []byte(passingJUnit), nil, 201)
		a := m(e.do("POST", o+"/artifacts", tok, map[string]any{"name": "registry.example/shop-web", "digest": fmt.Sprintf("sha256:%064x", 100+n)}, 201)["artifact"])["id"].(string)
		e.do("POST", o+"/artifacts/"+a+"/sbom", tok, map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{}}, 201)
		e.do("POST", o+"/artifacts/"+a+"/signatures", tok, nil, 201)
		e.do("POST", o+"/pipeline-runs/"+run+"/artifacts", tok, map[string]any{"artifact_id": a}, 200)
		r := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": fmt.Sprintf("1.%d.0", n), "run_id": run}, 201)["release"])["id"].(string)
		e.do("POST", o+"/releases/"+r+"/approve", atok, nil, 200)
		return r
	}
	health := map[string]any{"name": "health", "url": app.URL + "/healthz", "body_contains": `"status":"ok"`, "max_latency_ms": 5000}
	checkout := map[string]any{"name": "checkout", "url": app.URL + "/checkout"}
	waitDone := func(dep, vid string) map[string]any {
		var v map[string]any
		e.drive(func() bool {
			v = m(e.do("GET", o+"/deployments/"+dep+"/verifications/"+vid, tok, nil, 200)["verification"])
			return v["status"] != "running"
		})
		return v
	}

	// ---- validation ----
	d1 := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": release(1), "stage": "production"}, 201)["deployment"])
	if d1["status"] != "in_progress" {
		t.Fatalf("deployment did not start: %v", d1)
	}
	dep1 := d1["id"].(string)
	vpath := o + "/deployments/" + dep1 + "/verifications"
	for _, bad := range []map[string]any{
		{"probes": []any{}},
		{"probes": []any{map[string]any{"name": "x", "url": "ftp://example.test/"}}},
		{"probes": []any{map[string]any{"name": "x", "url": "https://user:pw@example.test/"}}},
		{"probes": []any{map[string]any{"name": "x", "url": app.URL, "min_tls_days": 10}}},
		{"probes": []any{map[string]any{"name": "x", "url": app.URL, "method": "POST"}}},
		{"probes": []any{health, health}},
	} {
		e.do("POST", vpath, tok, bad, 400)
	}
	e.do("POST", vpath, atok, map[string]any{"probes": []any{health}}, 403)

	// ---- report only: results recorded, the step is untouched ----
	v := m(e.do("POST", vpath, tok, map[string]any{"probes": []any{health, checkout}}, 202)["verification"])
	v = waitDone(dep1, v["id"].(string))
	res := m(v["results"])
	if v["status"] != "failed" || v["outcome"] != "not_advanced" || res["passed"] != false || v["evidence_id"] == nil {
		t.Fatalf("report-only verification: %v", v)
	}
	if h := m(list(res["probes"])[0]); h["passed"] != true || h["samples"].(float64) != 3 || h["p50_ms"].(float64) <= 0 {
		t.Fatalf("health probe: %v", h)
	}
	if c := m(list(res["probes"])[1]); c["passed"] != false || !strings.Contains(fmt.Sprint(c["errors"]), "status 503") {
		t.Fatalf("checkout probe: %v", c)
	}
	if d := m(e.do("GET", o+"/deployments/"+dep1, tok, nil, 200)["deployment"]); d["status"] != "in_progress" || d["step_index"].(float64) != 0 {
		t.Fatalf("a report-only verification changed the deployment: %v", d)
	}

	// ---- egress refused: an error, never a verdict ----
	a, _ := netguard.ParsePrefixes("10.255.255.0/24")
	netguard.Install(&netguard.Policy{Allow: a})
	v = m(e.do("POST", vpath, tok, map[string]any{"probes": []any{health}, "advance": true}, 202)["verification"])
	e.do("POST", vpath, tok, map[string]any{"probes": []any{health}, "advance": true}, 409) // one deciding verification per step
	v = waitDone(dep1, v["id"].(string))
	netguard.Install(nil)
	if v["status"] != "error" || !strings.Contains(fmt.Sprint(v["error"]), "egress") || v["outcome"] != "not_advanced" {
		t.Fatalf("refused verification: %v", v)
	}
	if d := m(e.do("GET", o+"/deployments/"+dep1, tok, nil, 200)["deployment"]); d["status"] != "in_progress" {
		t.Fatalf("an egress refusal decided the deployment: %v", d)
	}

	// ---- a passing verification completes the deployment ----
	v = m(e.do("POST", vpath, tok, map[string]any{"probes": []any{health}, "advance": true}, 202)["verification"])
	v = waitDone(dep1, v["id"].(string))
	d := m(e.do("GET", o+"/deployments/"+dep1, tok, nil, 200)["deployment"])
	if v["status"] != "passed" || v["outcome"] != "advanced" || d["status"] != "succeeded" || m(list(d["steps"])[0])["verification_id"] != v["id"] {
		t.Fatalf("passing verification: %v / %v", v, d)
	}
	e.do("POST", vpath, tok, map[string]any{"probes": []any{health}}, 409) // finished deployments are not verified

	// ---- a failing verification fails the canary and rolls back to 1.1.0 ----
	d2 := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": release(2), "stage": "production", "strategy": "canary", "canary_steps": []int{10, 100}}, 201)["deployment"])
	dep2 := d2["id"].(string)
	v = m(e.do("POST", o+"/deployments/"+dep2+"/verifications", tok, map[string]any{"probes": []any{health, checkout}, "advance": true}, 202)["verification"])
	v = waitDone(dep2, v["id"].(string))
	d = m(e.do("GET", o+"/deployments/"+dep2, tok, nil, 200)["deployment"])
	if v["status"] != "failed" || v["outcome"] != "failed" || d["status"] != "failed" || !strings.Contains(d["reason"].(string), "checkout failed") {
		t.Fatalf("failing verification: %v / %v", v, d)
	}
	deps := list(e.do("GET", o+"/deployments?service_id="+svc+"&stage=production", tok, nil, 200)["items"])
	rb := m(deps[0])
	if rb["rollback_of"] != dep2 || rb["version"] != "1.1.0" || rb["status"] != "in_progress" {
		t.Fatalf("no automatic rollback: %v", rb)
	}
	if vs := list(e.do("GET", o+"/deployments/"+dep1+"/verifications", tok, nil, 200)["items"]); len(vs) != 3 {
		t.Fatalf("verifications of the first deployment: %d", len(vs))
	}
	e.do("GET", o+"/deployments/"+dep2+"/verifications/"+list(e.do("GET", vpath, tok, nil, 200)["items"])[0].(map[string]any)["id"].(string), tok, nil, 404)
	if lastAuditSeqAction(e, tok, "deployment.verification_failed") == 0 || lastAuditSeqAction(e, tok, "deployment.verification_error") == 0 {
		t.Fatal("verification audit entries missing")
	}
}
