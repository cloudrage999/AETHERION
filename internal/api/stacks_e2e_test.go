package api_test

import (
	"fmt"
	"strings"
	"testing"
)

// TestStackRecommendation covers stack profiles and recommendations (CAP-S2P-005): the profile
// list, rule-based ranking with every point explained, team experience outweighing workload fit,
// validation, and the winner's repository-init spec feeding a repository preview.
func TestStackRecommendation(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	if n := len(e.do("GET", o+"/stack-profiles", tok, nil, 200)["items"].([]any)); n != 4 {
		t.Fatalf("profiles: %d", n)
	}
	rec := func(body map[string]any) (string, map[string]any) {
		t.Helper()
		r := e.do("POST", o+"/stack-recommendations", tok, body, 200)
		top := r["ranked"].([]any)[0].(map[string]any)
		return top["profile"].(map[string]any)["id"].(string), r
	}
	if id, r := rec(map[string]any{"workload": "api", "latency": "low", "throughput": "high", "small_footprint": true}); id != "go-service" {
		t.Fatalf("low-latency API: %s %v", id, r)
	}
	if id, _ := rec(map[string]any{"workload": "ml"}); id != "python-service" {
		t.Fatalf("ML: %s", id)
	}
	id, r := rec(map[string]any{"workload": "api", "team_languages": []string{"TypeScript"}})
	if id != "node-service" {
		t.Fatalf("team experience outweighs workload fit: %s %v", id, r)
	}
	top := r["ranked"].([]any)[0].(map[string]any)
	sum := 0
	for _, x := range top["reasons"].([]any) {
		sum += int(x.(map[string]any)["points"].(float64))
	}
	if sum != int(top["score"].(float64)) || !strings.Contains(fmt.Sprint(top["reasons"]), "the team already works in node") {
		t.Fatalf("every point is explained: %v", top)
	}
	e.do("POST", o+"/stack-recommendations", tok, map[string]any{"workload": "blockchain"}, 400)
	e.do("POST", o+"/stack-recommendations", tok, map[string]any{"workload": "api", "latency": "instant"}, 400)

	// The winner's spec feeds repository initialization.
	spec := r["repository_init"].(map[string]any)
	spec["repository"] = "team/bff"
	p := e.do("POST", o+"/repository-inits/preview", tok, spec, 200)
	if !strings.Contains(fmt.Sprint(p["paths"]), "test/health.test.js") {
		t.Fatalf("preview from the recommendation: %v", p["paths"])
	}
}
