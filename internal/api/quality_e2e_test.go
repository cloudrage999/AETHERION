package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func sarifDoc(tool, rules, results string) []byte {
	return []byte(fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":%q,"version":"1.0","rules":[%s]}},"results":[%s]}]}`, tool, rules, results))
}

func sarifResult(rule, level, file string, line int) string {
	return fmt.Sprintf(`{"ruleId":%q,"level":%q,"message":{"text":"%s found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q},"region":{"startLine":%d}}}]}`, rule, level, rule, file, line)
}

// TestQuality covers scan uploads from several tools, new-vs-baseline findings, suppressions
// (including the stricter rules for secrets), coverage, the organization quality gate and the
// delivery "quality" gate that blocks a deployment until findings are fixed or suppressed.
func TestQuality(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	repo := "https://github.com/acme/shop-api"
	sha1, sha2 := strings.Repeat("a1", 20), strings.Repeat("b2", 20)
	q := func(sha string) string { return "repo=" + repo + "&commit=" + sha }

	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "developer-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	dtok := e.login("dev@example.test", "developer-long-password")
	atok := e.login("appr@example.test", "approver-long-password")

	// Baseline scan on commit 1.
	semgrep1 := sarifDoc("Semgrep OSS", `{"id":"eval"},{"id":"sqli"}`, sarifResult("eval", "error", "app/views.py", 10)+","+sarifResult("sqli", "warning", "app/db.py", 20))
	s1 := m(e.raw("POST", o+"/quality/scans?"+q(sha1)+"&format=sarif", dtok, semgrep1, nil, 201)["scan"])
	if s1["findings"].(float64) != 2 || s1["new_findings"].(float64) != 2 || s1["tool"] != "semgrep oss" || s1["evidence_id"] == nil {
		t.Fatalf("scan 1: %v", s1)
	}
	e.raw("POST", o+"/quality/scans?"+q(sha1)+"&format=nope", dtok, semgrep1, nil, 400)
	e.raw("POST", o+"/quality/scans?repo="+repo+"&commit=xyz", dtok, semgrep1, nil, 400)
	e.raw("POST", o+"/quality/scans?"+q(sha1), dtok, []byte("{not json"), nil, 400)

	// Commit 2: eval moved lines (same fingerprint), sqli fixed, a new hard-coded secret appears.
	semgrep2 := sarifDoc("Semgrep OSS", `{"id":"eval"}`, sarifResult("eval", "error", "app/views.py", 55))
	s2 := m(e.raw("POST", o+"/quality/scans?"+q(sha2), dtok, semgrep2, nil, 201)["scan"])
	if s2["findings"].(float64) != 1 || s2["new_findings"].(float64) != 0 || s2["baseline_id"] != s1["id"] {
		t.Fatalf("scan 2 should reuse the baseline: %v", s2)
	}
	leaks := sarifDoc("gitleaks", `{"id":"aws-access-token"}`, sarifResult("aws-access-token", "error", "config/prod.env", 3))
	e.raw("POST", o+"/quality/scans?"+q(sha2)+"&category=secrets", dtok, leaks, nil, 201)
	tidy := "src/parser.cpp:88:5: warning: use nullptr [modernize-use-nullptr]\n"
	e.raw("POST", o+"/quality/scans?"+q(sha2)+"&format=clang-tidy", dtok, []byte(tidy), nil, 201)
	asan := "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2\n    #0 0x2 in Parse src/parser.cpp:91\nSUMMARY: AddressSanitizer: heap-use-after-free src/parser.cpp:91 in Parse\n"
	e.raw("POST", o+"/quality/scans?"+q(sha2)+"&format=sanitizer", dtok, []byte(asan), nil, 201)

	if n := len(list(e.do("GET", o+"/quality/scans?repo="+repo, tok, nil, 200)["items"])); n != 5 {
		t.Fatalf("scans: %d", n)
	}
	all := list(e.do("GET", o+"/quality/findings?"+q(sha2), tok, nil, 200)["items"])
	if len(all) != 4 {
		t.Fatalf("latest findings for commit 2: %v", all)
	}
	var secretFP string
	for _, f := range all {
		if m(f)["category"] == "secrets" {
			secretFP = m(f)["fingerprint"].(string)
			if strings.Contains(fmt.Sprint(f), "AKIA") {
				t.Fatal("secret value leaked")
			}
		}
	}
	if secretFP == "" {
		t.Fatalf("no secret finding: %v", all)
	}
	if n := len(list(e.do("GET", o+"/quality/findings?"+q(sha2)+"&new=true", tok, nil, 200)["items"])); n != 3 {
		t.Fatalf("new findings: %d", n)
	}
	if n := len(list(e.do("GET", o+"/quality/findings?scan_id="+s1["id"].(string)+"&severity=high", tok, nil, 200)["items"])); n != 1 {
		t.Fatalf("high findings in scan 1: %d", n)
	}

	// No gate yet: evaluation reports not configured.
	if ev := e.do("GET", o+"/quality/evaluate?"+q(sha2), tok, nil, 200); ev["configured"] != false {
		t.Fatalf("evaluate unconfigured: %v", ev)
	}
	// Developers cannot change the gate or suppress; approvers can.
	gate := map[string]any{"block_severity": "high", "block_categories": []string{"sast", "secrets", "runtime"}, "block_secrets": true, "max_new_findings": 5, "min_coverage": 70, "required_categories": []string{"sast", "secrets"}}
	e.do("PUT", o+"/quality/gate", dtok, gate, 403)
	e.do("PUT", o+"/quality/gate", atok, map[string]any{"block_severity": "severe"}, 400)
	e.do("PUT", o+"/quality/gate", atok, map[string]any{"block_severity": "high", "block_categories": []string{"bogus"}}, 400)
	if g := m(e.do("PUT", o+"/quality/gate", atok, gate, 200)["gate"]); g["configured"] != true {
		t.Fatalf("gate: %v", g)
	}
	ev := e.do("GET", o+"/quality/evaluate?"+q(sha2), tok, nil, 200)
	status := func(ev map[string]any, n string) string {
		for _, c := range list(ev["checks"]) {
			if m(c)["name"] == n {
				return m(c)["status"].(string)
			}
		}
		return ""
	}
	if ev["passed"] != false || status(ev, "severity") != "fail" || status(ev, "secrets") != "fail" || status(ev, "coverage") != "fail" || status(ev, "required_scans") != "pass" {
		t.Fatalf("evaluate: %v", ev)
	}

	// Coverage: Go profile at 50% fails, Cobertura at 82% passes.
	goprof := "mode: set\nshop/a.go:1.1,2.1 3 1\nshop/a.go:3.1,4.1 3 0\n"
	c := m(e.raw("POST", o+"/quality/coverage?"+q(sha2), dtok, []byte(goprof), nil, 201)["coverage"])
	if c["percent"].(float64) != 50 {
		t.Fatalf("coverage: %v", c)
	}
	time.Sleep(10 * time.Millisecond)
	cob := `<?xml version="1.0"?><coverage line-rate="0.82" lines-covered="82" lines-valid="100"></coverage>`
	e.raw("POST", o+"/quality/coverage?"+q(sha2), dtok, []byte(cob), nil, 201)
	e.raw("POST", o+"/quality/coverage?"+q(sha2), dtok, []byte("garbage"), nil, 400)
	if tr := list(e.do("GET", o+"/quality/coverage?repo="+repo, tok, nil, 200)["items"]); len(tr) != 2 {
		t.Fatalf("coverage trend: %v", tr)
	}

	// Suppressions: reason and expiry rules, secrets only by fingerprint and for 30 days.
	far := time.Now().Add(90 * 24 * time.Hour).Format(time.RFC3339)
	soon := time.Now().Add(7 * 24 * time.Hour).Format(time.RFC3339)
	e.do("POST", o+"/quality/suppressions", dtok, map[string]any{"repo": repo, "rule_id": "eval", "reason": "templated eval is sandboxed"}, 403)
	e.do("POST", o+"/quality/suppressions", atok, map[string]any{"repo": repo, "rule_id": "eval", "reason": "short"}, 400)
	e.do("POST", o+"/quality/suppressions", atok, map[string]any{"repo": repo, "rule_id": "aws-access-token", "reason": "rotated already, test key"}, 400)
	e.do("POST", o+"/quality/suppressions", atok, map[string]any{"repo": repo, "fingerprint": secretFP, "reason": "rotated already, test key", "expires_at": far}, 400)
	e.do("POST", o+"/quality/suppressions", atok, map[string]any{"repo": repo, "fingerprint": secretFP, "reason": "rotated already, revoked in IAM", "expires_at": soon}, 201)
	evalSup := m(e.do("POST", o+"/quality/suppressions", atok, map[string]any{"repo": repo, "rule_id": "eval", "path_prefix": "app/", "reason": "templated eval runs in a sandbox"}, 201)["suppression"])
	if evalSup["expires_at"] == nil {
		t.Fatal("a suppression without an expiry must default to one")
	}
	if n := len(list(e.do("GET", o+"/quality/suppressions?repo="+repo, tok, nil, 200)["items"])); n != 2 {
		t.Fatalf("suppressions: %d", n)
	}
	sup := list(e.do("GET", o+"/quality/findings?"+q(sha2)+"&status=suppressed", tok, nil, 200)["items"])
	if len(sup) != 2 {
		t.Fatalf("suppressed findings: %v", sup)
	}

	// Still failing: the runtime use-after-free is high severity.
	ev = e.do("GET", o+"/quality/evaluate?"+q(sha2), tok, nil, 200)
	if ev["passed"] != false || status(ev, "severity") != "fail" || status(ev, "secrets") != "pass" || status(ev, "coverage") != "pass" {
		t.Fatalf("evaluate after suppressions: %v", ev)
	}

	// Delivery: the deployment of commit 2 is blocked by the quality gate.
	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "shop-api", "title": "Shop API", "tier": 2}, 201)["service"])["id"].(string)
	pid := m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "shop-ci", "service_id": svc, "repo": repo, "provider": "generic"}, 201)["pipeline"])["id"].(string)
	run := m(e.do("POST", o+"/pipelines/"+pid+"/runs", tok, map[string]any{"external_id": "77", "commit_sha": sha2, "status": "succeeded"}, 200)["run"])["id"].(string)
	art := m(e.do("POST", o+"/artifacts", tok, map[string]any{"name": "registry.example/shop-api", "digest": "sha256:" + strings.Repeat("c", 64)}, 201)["artifact"])["id"].(string)
	rel := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": "1.0.0", "run_id": run, "artifact_ids": []string{art}}, 201)["release"])["id"].(string)
	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"staging"}}, 200)
	qgate := func() map[string]any {
		for _, g := range list(e.do("GET", o+"/deployments/gates?release_id="+rel+"&stage=staging", tok, nil, 200)["gates"]) {
			if m(g)["name"] == "quality" {
				return m(g)
			}
		}
		t.Fatal("no quality gate")
		return nil
	}
	if g := qgate(); g["status"] != "fail" || !strings.Contains(g["detail"].(string), "severity") {
		t.Fatalf("quality gate should block: %v", g)
	}

	// The fix lands: a clean sanitizer run on the same commit replaces the previous one.
	e.raw("POST", o+"/quality/scans?run_id="+run+"&format=sanitizer", dtok, []byte("all tests passed\n"), nil, 201)
	if g := qgate(); g["status"] != "pass" {
		t.Fatalf("quality gate should pass: %v", g)
	}

	// Revoking the eval suppression brings the finding back.
	e.do("DELETE", o+"/quality/suppressions/"+evalSup["id"].(string), atok, nil, 200)
	if g := qgate(); g["status"] != "fail" {
		t.Fatalf("revoked suppression should block again: %v", g)
	}
	if lastAuditSeqAction(e, tok, "quality.suppression_revoked") == 0 {
		t.Fatal("revocation not audited")
	}
}
