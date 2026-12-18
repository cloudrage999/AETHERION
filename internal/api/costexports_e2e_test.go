package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestCostExports covers cloud cost exports in FOCUS 1.x layout and OpenCost allocation
// responses (CAP-INT-101) imported through the cost pipeline: stable keys so re-imports update,
// split lines summed, credits reported instead of imported, effective versus billed cost,
// attribution from resource IDs (matched to discovered entities) and tags, unknown tag
// projects kept as labels, and OpenCost windows, labels and idle costs. The FOCUS and OpenCost
// inputs are hand-written fixtures in the published layouts, not exports from a live account.
func TestCostExports(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	e.do("POST", o+"/projects", tok, map[string]any{"slug": "payments", "name": "Payments"}, 201)
	ent := e.do("GET", o+"/entities?type=k8s.deployment&limit=1", tok, nil, 200)["items"].([]any)[0].(map[string]any)
	ref, entName := ent["provider_ref"].(string), ent["name"].(string)

	now := time.Now().UTC()
	d0 := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if now.Day() < 3 {
		d0 = time.Date(now.Year(), now.Month(), 2, 0, 0, 0, 0, time.UTC)
	}
	start, end := d0.AddDate(0, 0, -1).Format(time.RFC3339), d0.Format(time.RFC3339)
	post := func(query, ctype, body string, want int) map[string]any {
		t.Helper()
		req, _ := http.NewRequest("POST", e.ts.URL+o+"/costs/import?"+query, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", ctype)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("import %s: %d %s", query, resp.StatusCode, b)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	n := func(m map[string]any, k string) int { return int(m[k].(float64)) }

	// ---- FOCUS ----
	head := "BilledCost,EffectiveCost,BillingCurrency,ChargePeriodStart,ChargePeriodEnd,ChargeCategory,ChargeDescription,ProviderName,ServiceProviderName,SubAccountId,SubAccountName,RegionId,ResourceId,ResourceName,ServiceName,ServiceCategory,SkuId,Tags\n"
	line := func(billed, effective, provider, resource, service, sku, category, tags string) string {
		q := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
		return strings.Join([]string{billed, effective, "EUR", start, end, category, q(service + " usage"), provider, provider, "acct-1", "Production",
			"eu-west-1", q(resource), "res", service, "Compute", sku, q(tags)}, ",") + "\n"
	}
	focus := head +
		line("10.50", "10.50", "AWS", ref, "Amazon EC2", "sku-1", "Usage", `{}`) +
		line("2.25", "2.25", "AWS", ref, "Amazon EC2", "sku-1", "Usage", `{}`) + // same identity: summed
		line("40", "30", "Microsoft", "/subscriptions/x/vm1", "Virtual Machines", "sku-2", "Usage", `{"project":"payments","team":"checkout","cost-center":"cc-7"}`) +
		line("5", "5", "Google Cloud", "projects/p/instances/i", "Compute Engine", "sku-3", "Usage", `{"project":"not-ours"}`) +
		line("-4", "-4", "AWS", "", "Amazon EC2", "sku-4", "Credit", `{}`) +
		line("abc", "abc", "AWS", "", "Amazon EC2", "sku-5", "Usage", `{}`)

	post("source=focus&format=focus&cost_column=list", "text/csv", focus, 400)
	post("source=focus&format=focus", "text/csv", "Cost,Currency\n1,EUR\n", 400) // not FOCUS
	r := post("source=cloud-focus&format=focus", "text/csv", focus, 201)
	if n(r, "accepted") != 3 || n(r, "rejected") != 2 {
		t.Fatalf("focus import: %v", r)
	}
	if !strings.Contains(fmt.Sprint(r["errors"]), "credit or refund") {
		t.Fatalf("credits must be reported: %v", r["errors"])
	}
	again := post("source=cloud-focus&format=focus", "text/csv", focus, 201)
	if n(again, "accepted") != 0 || n(again, "updated") != 3 {
		t.Fatalf("re-importing the same export updates, never duplicates: %v", again)
	}
	report := func(group string) map[string]float64 {
		out := map[string]float64{}
		for _, x := range e.do("GET", o+"/costs/report?group_by="+group+"&from="+d0.AddDate(0, 0, -2).Format("2006-01-02")+"&to="+d0.AddDate(0, 0, 1).Format("2006-01-02"), tok, nil, 200)["items"].([]any) {
			m := x.(map[string]any)
			out[m["key"].(string)] += m["actual"].(float64)
		}
		return out
	}
	byProject := report("project")
	if byProject["payments"] != 30 || byProject["(unattributed)"] != 17.75 {
		t.Fatalf("effective cost by project: %v", byProject)
	}
	if byEntity := report("entity"); byEntity[entName] != 12.75 {
		t.Fatalf("resource IDs must match discovered entities: %v", byEntity)
	}
	if byTeam := report("team"); byTeam["checkout"] != 30 {
		t.Fatalf("team tag: %v", byTeam)
	}
	post("source=cloud-focus-billed&format=focus&cost_column=billed", "text/csv", focus, 201)
	if bySource := report("source"); bySource["cloud-focus-billed"] != 57.75 || bySource["cloud-focus"] != 47.75 {
		t.Fatalf("billed versus effective cost: %v", bySource)
	}

	// ---- OpenCost ----
	win := func(a, b string) string { return `"start":"` + a + `","end":"` + b + `"` }
	oc := `{"code":200,"data":[{
	  "payments/api": {"name":"payments/api","properties":{"cluster":"prod-eu","namespace":"payments","controller":"api","controllerKind":"deployment",
	     "labels":{"app":"api","project":"payments"},"namespaceLabels":{"team":"checkout"}},` + win(start, end) + `,"totalCost":1.5},
	  "__idle__": {"name":"__idle__","properties":{"cluster":"prod-eu"},` + win(start, end) + `,"totalCost":0.7},
	  "bad": {"name":"bad","properties":{"cluster":"prod-eu"},` + win(start, end) + `,"totalCost":-1}
	}]}`
	post("source=opencost&format=opencost", "application/json", `{"code":500,"data":[]}`, 400)
	noCur := post("source=opencost&format=opencost", "application/json", oc, 201)
	if n(noCur, "accepted") != 0 {
		t.Fatalf("OpenCost has no currency; the import must name one: %v", noCur)
	}
	ocr := post("source=opencost&format=opencost&currency=EUR", "application/json", oc, 201)
	if n(ocr, "accepted") != 2 || n(ocr, "rejected") != 1 {
		t.Fatalf("opencost import: %v", ocr)
	}
	if bySource := report("source"); bySource["opencost"] != 2.2 {
		t.Fatalf("opencost total: %v", bySource)
	}
	if byTeam := report("team"); byTeam["checkout"] != 30+40+1.5 {
		t.Fatalf("namespace labels attribute OpenCost allocations: %v", byTeam)
	}
}
