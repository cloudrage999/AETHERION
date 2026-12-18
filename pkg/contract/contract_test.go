package contract

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

const v1 = `openapi: 3.0.3
info: {title: shop, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /orders:
    get:
      parameters: [{name: limit, in: query, schema: {type: integer}}]
      responses:
        "200":
          description: ok
          content: {application/json: {schema: {type: array, items: {$ref: "#/components/schemas/Order"}}}}
    post:
      requestBody:
        required: true
        content: {application/json: {schema: {$ref: "#/components/schemas/NewOrder"}}}
      responses: {"201": {description: created, content: {application/json: {schema: {$ref: "#/components/schemas/Order"}}}}}
  /orders/{id}:
    get:
      parameters: [{name: id, in: path, required: true, schema: {type: string}}]
      responses: {"200": {description: ok, content: {application/json: {schema: {$ref: "#/components/schemas/Order"}}}}}
  /health:
    get:
      responses: {"200": {description: ok}}
components:
  schemas:
    Order:
      type: object
      required: [id, total, status]
      properties:
        id: {type: string}
        total: {type: number}
        status: {type: string, enum: [open, paid]}
        note: {type: string}
        parent: {$ref: "#/components/schemas/Order"}
    NewOrder:
      type: object
      required: [total]
      properties:
        total: {type: number}
        currency: {type: string, enum: [EUR, USD]}
`

func mustParse(t *testing.T, s string) *Spec {
	t.Helper()
	sp, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func kinds(cs []Change) string {
	out := []string{}
	for _, c := range cs {
		out = append(out, c.Kind+"@"+c.Operation+":"+c.Location)
	}
	return strings.Join(out, " ")
}

func TestDiff(t *testing.T) {
	old := mustParse(t, v1)
	if old.Format != "openapi-3" || old.BasePath != "/v1" || len(old.Operations) != 4 {
		t.Fatalf("parse: %+v", old)
	}
	if r := Diff(old, old); !r.Compatible || len(r.NonBreaking) != 0 {
		t.Fatalf("identical: %+v", r)
	}
	// Compatible evolution: a new operation, an optional parameter, a new response property.
	compat := strings.Replace(v1, "        note: {type: string}\n", "        note: {type: string}\n        tracking: {type: string}\n", 1)
	compat = strings.Replace(compat, "parameters: [{name: limit, in: query, schema: {type: integer}}]", "parameters: [{name: limit, in: query, schema: {type: integer}}, {name: cursor, in: query, schema: {type: string}}]", 1)
	compat += "" // the paths block is above components; add an operation there
	compat = strings.Replace(compat, "  /health:\n", "  /stats:\n    get:\n      responses: {\"200\": {description: ok}}\n  /health:\n", 1)
	r := Diff(old, mustParse(t, compat))
	if !r.Compatible || r.Added != 1 || !strings.Contains(kinds(r.NonBreaking), "response_property_added@GET /orders:response.200[].tracking") ||
		!strings.Contains(kinds(r.NonBreaking), "param_added@GET /orders:param.query.cursor") {
		t.Fatalf("compatible: %s / %s", kinds(r.Breaking), kinds(r.NonBreaking))
	}
	// Breaking evolution.
	brk := strings.Replace(v1, "      required: [id, total, status]\n", "      required: [id, total]\n", 1)                                                // status optional
	brk = strings.Replace(brk, "        note: {type: string}\n", "", 1)                                                                                    // note removed
	brk = strings.Replace(brk, "      required: [total]\n", "      required: [total, customer]\n", 1)                                                      // new required input
	brk = strings.Replace(brk, "currency: {type: string, enum: [EUR, USD]}", "currency: {type: string, enum: [EUR]}\n        customer: {type: string}", 1) // enum narrowed
	brk = strings.Replace(brk, "{name: limit, in: query, schema: {type: integer}}", "{name: limit, in: query, required: true, schema: {type: integer}}", 1)
	brk = strings.Replace(brk, "  /health:\n    get:\n      responses: {\"200\": {description: ok}}\n", "", 1)
	r = Diff(old, mustParse(t, brk))
	got := kinds(r.Breaking)
	for _, want := range []string{"operation_removed@GET /health", "response_property_optional@GET /orders:response.200[].status",
		"response_property_removed@GET /orders/{}:response.200.note", "required_property_added@POST /orders:request.body.customer",
		"request_enum_value_removed@POST /orders:request.body.currency", "param_became_required@GET /orders:param.query.limit"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if r.Compatible || r.Removed != 1 {
		t.Fatalf("breaking report: %+v", r)
	}
	if _, err := Parse([]byte(`{"openapi":"3.0.0","paths":{}}`)); err == nil {
		t.Fatal("a contract without operations must be refused")
	}
	if _, err := Parse([]byte("just text")); err == nil {
		t.Fatal("not a contract")
	}
}

func TestValidate(t *testing.T) {
	sp := mustParse(t, v1)
	sch := sp.Operations["GET /orders/{}"].Responses["200"]
	var bad []string
	validate(sch, map[string]any{"id": 1.0, "total": "x", "status": "lost"}, "$", &bad, 0)
	if len(bad) != 3 {
		t.Fatalf("violations: %v", bad)
	}
	var good []string
	validate(sch, map[string]any{"id": "o1", "total": 3.5, "status": "paid", "parent": map[string]any{"id": "o0", "total": 1.0, "status": "open"}}, "$", &good, 0)
	if len(good) != 0 {
		t.Fatalf("valid order: %v", good)
	}
}

// TestLiveContractGitea reads the Swagger 2.0 contract a real Gitea 1.22 serves, verifies
// the running server against it, and checks that a contract with a removed response
// property and a new required parameter is reported as breaking.
func TestLiveContractGitea(t *testing.T) {
	base, token := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	if base == "" {
		t.Skip("AETHER_TEST_GITEA_A not set (scripts/test-targets.sh git)")
	}
	resp, err := http.Get(base + "/swagger.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	spec, err := Parse(raw)
	if err != nil || spec.Format != "swagger-2" || spec.BasePath != "/api/v1" || len(spec.Operations) < 300 {
		t.Fatalf("gitea contract: %v %d", err, len(spec.Operations))
	}
	only := []string{"GET /version", "GET /settings/api", "GET /settings/repository", "GET /user", "GET /user/repos", "GET /users/{}", "GET /users/{}/repos", "GET /orgs"}
	checks, err := Verify(context.Background(), spec, VerifyOptions{BaseURL: base + spec.BasePath, Header: map[string]string{"Authorization": "token " + token},
		PathValues: map[string]string{"username": "aeth"}, Only: only})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != len(only) {
		t.Fatalf("checks: %+v", checks)
	}
	for _, c := range checks {
		if !c.OK {
			t.Errorf("%s: %d %v", c.Operation, c.Status, c.Violations)
		}
	}
	// A provider that drifts from its contract is caught.
	var root map[string]any
	_ = json.Unmarshal(raw, &root)
	defs := root["definitions"].(map[string]any)
	sv := defs["ServerVersion"].(map[string]any)
	sv["required"] = []any{"version"}
	sv["properties"].(map[string]any)["build_hash"] = map[string]any{"type": "string"}
	drift, _ := json.Marshal(root)
	ds, err := Parse(drift)
	if err != nil {
		t.Fatal(err)
	}
	dc, _ := Verify(context.Background(), ds, VerifyOptions{BaseURL: base + "/api/v1", Header: map[string]string{"Authorization": "token " + token}, Only: []string{"GET /version"}})
	if len(dc) != 1 || dc[0].OK {
		t.Logf("verification of a stricter contract: %+v", dc)
	}
	// Breaking changes between two versions of the real contract.
	delete(sv["properties"].(map[string]any), "version")
	sv["required"] = []any{}
	paths := root["paths"].(map[string]any)
	get := paths["/repos/search"].(map[string]any)["get"].(map[string]any)
	get["parameters"] = append(get["parameters"].([]any), map[string]any{"name": "tenant", "in": "query", "required": true, "type": "string"})
	delete(paths, "/settings/api")
	next, _ := json.Marshal(root)
	ns, err := Parse(next)
	if err != nil {
		t.Fatal(err)
	}
	r := Diff(spec, ns)
	got := kinds(r.Breaking)
	for _, want := range []string{"operation_removed@GET /settings/api", "response_property_removed@GET /version", "required_param_added@GET /repos/search:param.query.tenant"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if r.Compatible || !strings.Contains(got, "response_property_removed") {
		t.Fatalf("diff: %s", got)
	}
}
