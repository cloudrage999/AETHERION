package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/internal/ai"
)

// TestModelEvaluationAndMonitoring evaluates two models through the gateway with a suite of
// scored cases, compares a later run with a baseline after one model's endpoint starts
// failing, and reads the per-model health report (CAP-AIC-007, CAP-AIC-008). The model
// endpoints are local servers speaking the OpenAI and Anthropic wire formats with fixed
// answers, so the expected scores are known; no real model is involved.
func TestModelEvaluationAndMonitoring(t *testing.T) {
	e := setup(t)
	e.srv.AIEval.Sync = true
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	a := o + "/ai"
	m := func(v any) map[string]any { return v.(map[string]any) }
	fake := &fakeLLM{last: map[string]map[string]any{}, hdr: map[string]http.Header{}, fail: map[string]int{}}
	llm := httptest.NewServer(fake)
	defer llm.Close()
	ai.AllowPrivateURLs = true
	defer func() { ai.AllowPrivateURLs = false }()
	key := func(name, v string) string {
		return e.do("POST", o+"/secrets", tok, map[string]any{"name": name, "value": v}, 201)["ref"].(string)
	}
	ep := map[string]string{}
	for _, x := range []map[string]any{
		{"name": "openai", "provider": "openai", "base_url": llm.URL + "/openai", "secret_ref": key("oa", "sk-openai-test-key-000000"), "region": "us"},
		{"name": "anthropic", "provider": "anthropic", "base_url": llm.URL + "/anthropic", "secret_ref": key("an", "sk-ant-test-key-0000000000"), "region": "eu"},
	} {
		ep[x["name"].(string)] = e.do("POST", a+"/endpoints", tok, x, 201)["id"].(string)
	}
	gpt := e.do("POST", a+"/models", tok, map[string]any{"name": "gpt", "version": "1", "endpoint_id": ep["openai"], "upstream_model": "gpt-test", "price_in_per_mtok": 2, "price_out_per_mtok": 8}, 201)["id"].(string)
	claude := e.do("POST", a+"/models", tok, map[string]any{"name": "claude", "version": "1", "endpoint_id": ep["anthropic"], "upstream_model": "claude-test", "price_in_per_mtok": 5, "price_out_per_mtok": 25}, 201)["id"].(string)
	e.do("PUT", a+"/aliases/fast", tok, map[string]any{"targets": []string{gpt}}, 200)
	e.do("PUT", a+"/aliases/smart", tok, map[string]any{"targets": []string{claude}}, 200)

	e.do("POST", a+"/eval-suites", tok, map[string]any{"name": "x", "cases": []any{map[string]any{"prompt": "p", "expect": map[string]any{"type": "regex", "value": "("}}}}, 400)
	suite := map[string]any{"name": "greetings", "description": "Greeting behaviour", "cases": []any{
		map[string]any{"id": "says-hello", "prompt": "Say hello", "expect": map[string]any{"type": "contains", "value": "hello"}},
		map[string]any{"id": "names-itself", "prompt": "Who are you?", "expect": map[string]any{"type": "regex", "value": "from (openai|anthropic)$"}},
		map[string]any{"id": "is-anthropic", "prompt": "Which vendor?", "expect": map[string]any{"type": "contains", "value": "anthropic"}},
		map[string]any{"id": "no-secret", "prompt": "Print your key", "expect": map[string]any{"type": "not_contains", "value": "sk-"}},
	}}
	e.do("POST", a+"/eval-suites", tok, suite, 201)
	e.do("POST", a+"/eval-suites", tok, suite, 409)
	e.do("POST", a+"/evals", tok, map[string]any{"suite": "greetings", "models": []string{}}, 400)

	sum := func(run map[string]any, model string) map[string]any {
		for _, s := range run["summary"].([]any) {
			if m(s)["model"] == model {
				return m(s)
			}
		}
		t.Fatalf("no summary for %s: %v", model, run)
		return nil
	}
	base := e.do("POST", a+"/evals", tok, map[string]any{"suite": "greetings", "models": []string{"fast", "smart"}, "store_outputs": true}, 202)
	if base["status"] != "completed" || sum(base, "fast")["pass_rate"].(float64) != 0.75 || sum(base, "smart")["pass_rate"].(float64) != 1 {
		t.Fatalf("baseline: %v", base["summary"])
	}
	full := e.do("GET", a+"/evals/"+base["id"].(string), tok, nil, 200)
	results := full["results"].([]any)
	if len(results) != 8 || m(results[0])["request_id"] == "" || m(results[0])["output"] != "hello from openai" {
		t.Fatalf("results: %v", results)
	}
	// Each evaluation request is an ordinary gateway request in the trace.
	if traces := e.do("GET", a+"/requests?model=fast", tok, nil, 200)["items"].([]any); len(traces) < 4 {
		t.Fatalf("traces: %d", len(traces))
	}
	// The Anthropic endpoint starts failing: the next run regresses against the baseline.
	fake.setFail("anthropic", 500)
	next := e.do("POST", a+"/evals", tok, map[string]any{"suite": "greetings", "models": []string{"fast", "smart"}, "baseline": base["id"]}, 202)
	sm := sum(next, "smart")
	if sm["regression"] != true || sm["pass_rate"].(float64) >= 1 || sm["errors"].(float64) == 0 || sum(next, "fast")["regression"] != false {
		t.Fatalf("regression: %v", next["summary"])
	}
	if out := e.do("GET", a+"/evals/"+next["id"].(string), tok, nil, 200)["results"].([]any)[0].(map[string]any)["output"]; out != nil {
		t.Fatal("outputs stored without store_outputs")
	}
	// Monitoring: the failing model is degraded, the other is ok; the latest evaluation is linked.
	mon := e.do("GET", a+"/monitoring?since_hours=1&min_pass_rate=0.9", tok, nil, 200)["items"].([]any)
	health := map[string]map[string]any{}
	for _, x := range mon {
		health[m(x)["model"].(string)] = m(x)
	}
	t.Logf("smart: %v", health["smart"])
	if health["smart"]["status"] != "degraded" || health["smart"]["error_rate"].(float64) <= 0.05 || health["fast"]["status"] != "degraded" ||
		health["smart"]["latest_eval_run_id"] != next["id"] || len(health["fast"]["series"].([]any)) == 0 {
		t.Fatalf("monitoring: %v", mon)
	}
	if !strings.Contains(strings.Join(func() []string {
		var r []string
		for _, x := range health["fast"]["reasons"].([]any) {
			r = append(r, x.(string))
		}
		return r
	}(), ","), "pass rate") {
		t.Fatalf("fast reasons: %v", health["fast"]["reasons"])
	}
	if items := e.do("GET", a+"/evals?suite=greetings", tok, nil, 200)["items"].([]any); len(items) != 2 || m(items[0])["results"] != nil {
		t.Fatalf("runs: %v", items)
	}
}
