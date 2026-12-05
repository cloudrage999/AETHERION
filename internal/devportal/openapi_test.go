package devportal

import (
	"strings"
	"testing"
)

const v1 = `openapi: 3.0.3
info: {title: Orders, version: "1.0.0"}
paths:
  /orders:
    get:
      summary: List orders
      parameters:
        - {name: limit, in: query, schema: {type: integer}}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {type: array, items: {$ref: "#/components/schemas/Order"}}
    post:
      requestBody: {content: {application/json: {schema: {$ref: "#/components/schemas/Order"}}}}
      responses: {"201": {description: created}}
  /orders/{id}:
    parameters: [{name: id, in: path, schema: {type: string}}]
    get:
      responses:
        "200": {description: ok, content: {application/json: {schema: {$ref: "#/components/schemas/Order"}}}}
        "404": {description: missing}
  /orders/export:
    get:
      responses: {"200": {description: ok}}
components:
  schemas:
    Order:
      type: object
      required: [id, status]
      properties:
        id: {type: string}
        status: {type: string, enum: [open, paid]}
        total: {type: number}
        note: {type: string, nullable: true}
`

func TestParseAndOperations(t *testing.T) {
	d, err := ParseOpenAPI([]byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	ops := d.Operations()
	if len(ops) != 4 || ops[0].Method != "GET" || ops[0].Path != "/orders" || ops[1].Method != "POST" {
		t.Fatalf("ops: %+v", ops)
	}
	if ops[3].Path != "/orders/{id}" || len(ops[3].Params) != 1 || !ops[3].Params[0].Required {
		t.Fatalf("path params: %+v", ops[3])
	}
	if _, err := ParseOpenAPI([]byte(`{"swagger":"2.0"}`)); err == nil || !strings.Contains(err.Error(), "Swagger 2.0") {
		t.Fatalf("swagger: %v", err)
	}
}

func TestCompareBreaking(t *testing.T) {
	old, _ := ParseOpenAPI([]byte(v1))
	v2 := strings.Replace(v1, `version: "1.0.0"`, `version: "2.0.0"`, 1)
	v2 = strings.Replace(v2, "        - {name: limit, in: query, schema: {type: integer}}", "        - {name: limit, in: query, schema: {type: string}}\n        - {name: tenant, in: header, required: true, schema: {type: string}}", 1)
	v2 = strings.Replace(v2, `      responses: {"201": {description: created}}`, `      responses: {"202": {description: accepted}}`, 1)
	v2 = strings.Replace(v2, "  /orders/export:\n    get:\n      responses: {\"200\": {description: ok}}\n", "  /refunds:\n    get:\n      responses: {\"200\": {description: ok}}\n", 1)
	nw, err := ParseOpenAPI([]byte(v2))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	breaking := 0
	for _, c := range Compare(old, nw) {
		kinds[c.Kind] = true
		if c.Breaking {
			breaking++
		}
	}
	for _, k := range []string{"operation_removed", "response_removed", "required_param_added", "param_type_changed", "operation_added"} {
		if !kinds[k] {
			t.Errorf("missing %s in %v", k, kinds)
		}
	}
	if breaking != 4 {
		t.Errorf("breaking = %d", breaking)
	}
}

func TestContractCheck(t *testing.T) {
	d, _ := ParseOpenAPI([]byte(v1))
	res := d.Check([]Interaction{
		{Name: "ok", Method: "GET", Path: "/orders/42", Status: 200, ResponseBody: map[string]any{"id": "42", "status": "paid", "total": 9.5, "note": nil}},
		{Name: "literal wins", Method: "GET", Path: "/orders/export", Status: 200},
		{Name: "bad enum and missing", Method: "GET", Path: "/orders", Status: 200, ResponseBody: []any{map[string]any{"status": "lost"}}},
		{Name: "undeclared status", Method: "GET", Path: "/orders/1", Status: 500},
		{Name: "unknown op", Method: "DELETE", Path: "/orders/1", Status: 204},
		{Name: "wrong type", Method: "GET", Path: "/orders/1?x=1", Status: 200, ResponseBody: map[string]any{"id": 7, "status": "open"}},
	})
	want := []bool{true, true, false, false, false, false}
	for i, r := range res {
		if r.Passed != want[i] {
			t.Errorf("%s: passed=%v problems=%v", r.Name, r.Passed, r.Problems)
		}
	}
	if res[1].Operation != "GET /orders/export" || len(res[2].Problems) != 2 {
		t.Errorf("details: %+v %+v", res[1], res[2])
	}
}

func TestIssueKeys(t *testing.T) {
	got := IssueKeys("PAY-12: fix rounding (#88), see CVE-2021-44228 and PAY-12 again; refs OPS-7")
	if strings.Join(got, ",") != "PAY-12,OPS-7,#88" {
		t.Fatalf("keys: %v", got)
	}
}
