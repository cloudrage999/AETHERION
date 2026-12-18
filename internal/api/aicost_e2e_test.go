package api_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestAICostAnalysis covers GPU and AI workload cost analysis (CAP-FIN-012): GPU lines found in
// imported cloud cost by explainable rules, other currencies excluded, gateway spend per model
// with the cost of failed requests, and customer-hosted endpoints compared per million tokens
// with the cheapest external model, including an idle endpoint. Gateway requests are seeded in
// the database; GPU cost comes through the FOCUS import.
func TestAICostAnalysis(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	orgID := mustOrgID(e, tok, "acme")
	e.do("POST", o+"/projects", tok, map[string]any{"slug": "ml", "name": "ML"}, 201)

	now := time.Now().UTC()
	d0 := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	start, end := d0.AddDate(0, 0, -1).Format(time.RFC3339), d0.Format(time.RFC3339)
	line := func(cost, cur, service, category, resourceName, tags string) string {
		q := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
		return strings.Join([]string{cost, cost, cur, start, end, "Usage", q(service + " " + resourceName), "AWS", "AWS", "acct", "Prod", "eu-west-1",
			q("arn:" + resourceName), q(resourceName), q(service), q(category), "sku-" + resourceName, q(tags)}, ",") + "\n"
	}
	focus := "BilledCost,EffectiveCost,BillingCurrency,ChargePeriodStart,ChargePeriodEnd,ChargeCategory,ChargeDescription,ProviderName,ServiceProviderName,SubAccountId,SubAccountName,RegionId,ResourceId,ResourceName,ServiceName,ServiceCategory,SkuId,Tags\n" +
		line("20", "EUR", "Amazon EC2", "Compute", "vllm-p5.48xlarge-1", `{"project":"ml","ai_endpoint":"vllm-a"}`) +
		line("7", "EUR", "Amazon SageMaker", "Compute", "notebook", `{}`) +
		line("3", "EUR", "Vertex AI", "AI and Machine Learning", "pipeline", `{}`) +
		line("4", "EUR", "Compute Engine", "Compute", "spare-node", `{"gpu":"true","ai_endpoint":"vllm-idle"}`) +
		line("10", "EUR", "Amazon EC2", "Compute", "web-m5.large", `{"project":"ml"}`) +
		line("9", "USD", "Amazon EC2", "Compute", "g5.xlarge-us", `{}`)
	req, _ := http.NewRequest("POST", e.ts.URL+o+"/costs/import?format=focus&source=cloud", bytes.NewBufferString(focus))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "text/csv")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || !strings.Contains(string(b), `"accepted":6`) {
		t.Fatalf("import: %d %s", resp.StatusCode, b)
	}

	// Gateway endpoints, one priced external model and requests.
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		for i, q := range []string{
			`INSERT INTO ai_endpoints (id, tenant_id, cell_id, name, provider, base_url, deployment_kind, max_classification, created_by) VALUES
			  ('11111111-1111-4111-8111-111111111111', $1, 'local', 'ext-api', 'openai_compatible', 'https://api.example.test', 'external_api', 'internal', 'test'),
			  ('22222222-2222-4222-8222-222222222222', $1, 'local', 'vllm-a', 'vllm', 'http://vllm-a:8000', 'customer_hosted', 'restricted', 'test'),
			  ('33333333-3333-4333-8333-333333333333', $1, 'local', 'vllm-idle', 'vllm', 'http://vllm-idle:8000', 'customer_hosted', 'restricted', 'test')`,
			`INSERT INTO ai_models (id, tenant_id, cell_id, name, version, endpoint_id, upstream_model, price_in_per_mtok, price_out_per_mtok, created_by) VALUES
			  ('44444444-4444-4444-8444-444444444444', $1, 'local', 'chat', '1', '11111111-1111-4111-8111-111111111111', 'chat-large', 1, 4, 'test')`,
			`INSERT INTO ai_requests (id, tenant_id, cell_id, principal, alias, endpoint_id, classification, status, input_tokens, output_tokens, cost, created_at) VALUES
			  (gen_random_uuid(), $1, 'local', 'user:a', 'local-llm', '22222222-2222-4222-8222-222222222222', 'internal', 'succeeded', 2000000, 1000000, 0, $2),
			  (gen_random_uuid(), $1, 'local', 'user:a', 'chat', '11111111-1111-4111-8111-111111111111', 'internal', 'succeeded', 1000000, 1250000, 6, $2),
			  (gen_random_uuid(), $1, 'local', 'user:b', 'chat', '11111111-1111-4111-8111-111111111111', 'internal', 'failed', 500000, 0, 0.5, $2)`,
		} {
			args := []any{orgID}
			if i == 2 {
				args = append(args, d0.Add(-12*time.Hour))
			}
			if _, err := tx.Exec(e.ctx, q, args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	q := o + "/costs/ai-analysis?from=" + d0.AddDate(0, 0, -2).Format("2006-01-02") + "&to=" + d0.AddDate(0, 0, 1).Format("2006-01-02")
	e.do("GET", q, tok, nil, 400) // a currency is required
	e.do("GET", q+"&currency=eur", tok, nil, 400)
	a := e.do("GET", q+"&currency=EUR", tok, nil, 200)
	if a["gpu_total"].(float64) != 34 {
		t.Fatalf("GPU total (p5 20 + SageMaker 7 + Vertex 3 + tagged 4; m5 and USD excluded): %v", a)
	}
	rules := map[string]float64{}
	for _, x := range a["gpu_by_rule"].([]any) {
		m := x.(map[string]any)
		rules[m["key"].(string)] = m["amount"].(float64)
	}
	if rules["GPU instance family"] != 20 || rules["managed AI service"] != 7 || rules["FOCUS service category AI and Machine Learning"] != 3 || rules["label gpu=true"] != 4 {
		t.Fatalf("rules: %v", rules)
	}
	if p := a["gpu_by_project"].([]any)[0].(map[string]any); p["key"] != "ml" || p["amount"].(float64) != 20 {
		t.Fatalf("by project: %v", a["gpu_by_project"])
	}
	if oc := a["other_currencies"].(map[string]any); oc["USD"].(float64) != 1 {
		t.Fatalf("other currencies: %v", oc)
	}
	var chat map[string]any
	for _, x := range a["gateway_by_model"].([]any) {
		if m := x.(map[string]any); m["alias"] == "chat" {
			chat = m
		}
	}
	if chat == nil || chat["cost"].(float64) != 6.5 || chat["failed_cost"].(float64) != 0.5 || chat["requests"].(float64) != 2 {
		t.Fatalf("gateway: %v", a["gateway_by_model"])
	}
	hosted := map[string]map[string]any{}
	for _, x := range a["self_hosted"].([]any) {
		m := x.(map[string]any)
		hosted[m["endpoint"].(string)] = m
	}
	if v := hosted["vllm-a"]; v["gpu_cost"].(float64) != 20 || v["external_would_cost"].(float64) != 6 || !strings.Contains(v["verdict"].(string), "not compared") {
		t.Fatalf("without a stated price currency the comparison is withheld: %v", v)
	}
	if v := hosted["vllm-idle"]; !strings.HasPrefix(v["verdict"].(string), "idle") {
		t.Fatalf("idle endpoint: %v", v)
	}
	a = e.do("GET", q+"&currency=EUR&ai_prices_in_currency=true", tok, nil, 200)
	for _, x := range a["self_hosted"].([]any) {
		m := x.(map[string]any)
		if m["endpoint"] == "vllm-a" {
			if m["cheapest_external"] != "chat@1" || m["verdict"] != "external is cheaper by 14.00 EUR at this volume" || m["cost_per_mtok"].(float64) != 6.666667 {
				t.Fatalf("comparison: %v", m)
			}
		}
	}
}
