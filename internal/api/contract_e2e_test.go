package api_test

// End-to-end test of API contract testing (CAP-CQS-014): AETHERION's own OpenAPI contract is
// uploaded to code quality, a compatible and a breaking revision are compared with it, the quality
// gate enforces compatibility, and the running server is verified against its own contract with
// real GET requests.

import (
	"context"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/pkg/contract"
)

func TestContracts(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	paths := root["paths"].(map[string]any)

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	repo := "https://github.com/acme/aetherion"
	sha1, sha2, sha3 := strings.Repeat("a1", 20), strings.Repeat("b2", 20), strings.Repeat("c3", 20)
	q := func(sha string) string {
		return o + "/quality/contracts?repo=" + repo + "&commit=" + sha + "&name=public-api"
	}

	c1 := m(e.raw("POST", q(sha1), tok, raw, nil, 201)["contract"])
	if c1["compatible"] != true || c1["baseline_id"] != nil || c1["format"] != "openapi-3" || c1["operations"].(float64) < 500 || c1["evidence_id"] == nil {
		t.Fatalf("first contract: %v", c1)
	}
	e.raw("POST", q(sha1), tok, []byte(`{"not":"openapi"}`), nil, 400)

	// A compatible revision: one new operation.
	paths["/orgs/{org}/quality/contracts-preview"] = map[string]any{"get": map[string]any{"operationId": "previewContracts", "responses": map[string]any{"200": map[string]any{"description": "ok"}}}}
	next, _ := yaml.Marshal(root)
	c2 := m(e.raw("POST", q(sha2), tok, next, nil, 201)["contract"])
	if c2["compatible"] != true || c2["baseline_id"] != c1["id"] || c2["nonbreaking_count"].(float64) != 1 {
		t.Fatalf("compatible revision: %v", c2)
	}

	// A breaking revision: an operation consumers use is removed.
	delete(paths, "/orgs/{org}/quality/gate")
	broken, _ := yaml.Marshal(root)
	c3 := m(e.raw("POST", q(sha3), tok, broken, nil, 201)["contract"])
	if c3["compatible"] != false || c3["baseline_id"] != c2["id"] || c3["breaking_count"].(float64) < 2 {
		t.Fatalf("breaking revision: %v", c3)
	}
	full := m(e.do("GET", o+"/quality/contracts/"+c3["id"].(string), tok, nil, 200)["contract"])
	if !strings.Contains(toJSON(full["report"]), `"operation_removed"`) || !strings.Contains(toJSON(full["report"]), "GET /orgs/{}/quality/gate") {
		t.Fatalf("report: %s", toJSON(full["report"]))
	}

	// The gate: a breaking contract fails, a compatible one passes, a missing one fails.
	e.do("PUT", o+"/quality/gate", tok, map[string]any{"block_severity": "none", "require_compatible_contracts": true}, 200)
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha3, tok, nil, 200); ev["passed"] != false || !strings.Contains(toJSON(ev), "breaking change") {
		t.Fatalf("breaking contract must fail the gate: %s", toJSON(ev))
	}
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha2, tok, nil, 200); ev["passed"] != true {
		t.Fatalf("compatible contract must pass the gate: %s", toJSON(ev))
	}
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+strings.Repeat("d4", 20), tok, nil, 200); ev["passed"] != false || !strings.Contains(toJSON(ev), "no API contract") {
		t.Fatalf("missing contract must fail the gate: %s", toJSON(ev))
	}
	if items := e.do("GET", o+"/quality/contracts?repo="+repo, tok, nil, 200)["items"].([]any); len(items) != 3 {
		t.Fatalf("history: %d", len(items))
	}

	// Provider verification: the running server answers as its own contract documents.
	spec, err := contract.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	checks, err := contract.Verify(context.Background(), spec, contract.VerifyOptions{BaseURL: e.ts.URL + "/api/v1", Header: map[string]string{"Authorization": "Bearer " + tok},
		PathValues: map[string]string{"org": "acme"},
		Only:       []string{"GET /orgs/{}/quality/gate", "GET /orgs/{}/quality/contracts", "GET /orgs/{}/quality/evaluate", "GET /orgs/{}/quality/load-tests", "GET /orgs/{}/connections", "GET /orgs/{}/changes", "GET /me"}})
	if err != nil {
		t.Fatal(err)
	}
	verified := 0
	for _, c := range checks {
		if c.Skipped == "" {
			verified++
		}
		if !c.OK && c.Skipped == "" {
			t.Errorf("%s: %d %v", c.Operation, c.Status, c.Violations)
		}
	}
	if verified < 4 {
		t.Fatalf("verified %d operation(s): %+v", verified, checks)
	}
	t.Logf("verified %d operation(s) of the running server against its contract", verified)
}
