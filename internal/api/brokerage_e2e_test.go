package api_test

// Resource brokerage end to end (CAP-BRK-001..007, 009..011): an offering catalog with
// internal, customer-account, contracted and provider-API offerings; comparison with
// eligibility, TCO, exit cost and explainable scores; and acquisition workflows that are
// honest about who acts. AETHERION never buys anything: provider-API purchasing is refused.

import (
	"fmt"
	"strings"
	"testing"
)

func TestBrokerage(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	b := o + "/brokerage"
	member := func(email, role string) string {
		e.do("POST", o+"/members", tok, map[string]any{"email": email, "display_name": role, "role": role, "password": "long-enough-password"}, 201)
		return e.login(email, "long-enough-password")
	}
	dev := member("dev-brk@example.test", "developer")
	appr := member("appr-brk@example.test", "approver")
	appr2 := member("appr2-brk@example.test", "approver")
	viewer := member("viewer-brk@example.test", "viewer")
	expect := func(r map[string]any, s string) {
		t.Helper()
		if !strings.Contains(fmt.Sprint(r), s) {
			t.Fatalf("expected %q in %v", s, r)
		}
	}

	// An internal resource to broker.
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	rid := e.do("POST", o+"/resources", tok, map[string]any{"connection_id": sim, "name": "Shared GPU pool", "kind": "platform", "owner_party": "Platform team",
		"owner_contact": "platform@acme.example", "rights": map[string]any{"ip": "Acme", "data": "Acme", "infrastructure": "Acme"}}, 201)["id"].(string)
	proj := e.do("POST", o+"/projects", tok, map[string]any{"slug": "ml", "name": "ML"}, 201)["id"].(string)

	// ---- catalog (BRK-001..004) ----
	sla := func(f float64) *float64 { return &f }
	e.do("PUT", b+"/offerings", dev, map[string]any{"name": "x"}, 403)
	e.do("PUT", b+"/offerings", tok, map[string]any{"name": "x", "provider_name": "p", "category": "compute", "source": "internal", "unit": "hour"}, 400)
	e.do("PUT", b+"/offerings", tok, map[string]any{"name": "x", "provider_name": "p", "category": "nope", "source": "contract", "unit": "hour"}, 400)
	internal := e.do("PUT", b+"/offerings", tok, map[string]any{"name": "Internal GPU", "provider_name": "Platform team", "category": "gpu", "source": "internal",
		"resource_id": rid, "unit": "hour", "price": 1.2, "regions": []string{"eu-west"}, "residency": []string{"EU"}, "sla_percent": 99.5,
		"benchmark_name": "resnet50 img/s", "benchmark_score": 900, "encryption_at_rest": true, "export_formats": []string{"oci"}, "open_standards": true}, 200)
	if internal["billing_model"] != "internal_chargeback" || internal["price_source"] != "internal" {
		t.Fatalf("internal defaults: %v", internal)
	}
	n := e.do("POST", b+"/offerings/import", tok, map[string]any{"offerings": []map[string]any{
		{"name": "Cloud GPU A", "provider_name": "CloudCo", "category": "gpu", "source": "customer_account", "unit": "hour", "price": 2.5,
			"regions": []string{"eu-west", "us-east"}, "residency": []string{"eu"}, "sla_percent": sla(99.9), "benchmark_name": "resnet50 img/s", "benchmark_score": 1400,
			"certifications": []string{"ISO27001", "SOC2"}, "encryption_at_rest": true, "customer_managed_keys": true, "egress_per_gb": 0.09,
			"price_source": "imported", "source_url": "https://cloudco.example/pricing"},
		{"name": "Colo GPU rack", "provider_name": "RackHost", "category": "gpu", "source": "contract", "unit": "month", "price": 1500,
			"regions": []string{"eu-west"}, "residency": []string{"eu"}, "sla_percent": 99.95, "benchmark_name": "resnet50 img/s", "benchmark_score": 2000,
			"dedicated": true, "min_term_months": 12, "commitment_months": 12, "billing_model": "committed", "price_source": "contract", "encryption_at_rest": true},
		{"name": "US GPU", "provider_name": "Yankee", "category": "gpu", "source": "provider_api", "unit": "hour", "price": 0.8, "regions": []string{"us-east"},
			"residency": []string{"us"}, "price_as_of": "2025-01-01T00:00:00Z"},
	}}, 200)
	if n["imported"].(float64) != 4-1 {
		t.Fatalf("import: %v", n)
	}
	list := e.do("GET", b+"/offerings?category=gpu", viewer, nil, 200)["items"].([]any)
	if len(list) != 4 {
		t.Fatalf("offerings: %d", len(list))
	}
	ids := map[string]string{}
	for _, it := range list {
		m := it.(map[string]any)
		ids[m["name"].(string)] = m["id"].(string)
	}
	// Upsert by name keeps the id.
	again := e.do("PUT", b+"/offerings", tok, map[string]any{"name": "US GPU", "provider_name": "Yankee", "category": "gpu", "source": "provider_api", "unit": "hour",
		"price": 0.75, "regions": []string{"us-east"}, "residency": []string{"us"}, "price_as_of": "2025-01-01T00:00:00Z"}, 200)
	if again["id"] != ids["US GPU"] || again["price"].(float64) != 0.75 {
		t.Fatalf("upsert: %v", again)
	}

	// ---- comparison (BRK-005..007) ----
	cmp := e.do("POST", b+"/compare", viewer, map[string]any{"category": "gpu", "quantity": 2, "residency": "eu", "min_sla": 99.5, "encryption_at_rest": true,
		"horizon_months": 24, "exit_data_gb": 1000}, 200)
	expect(cmp, "nothing here is a purchase")
	rows := cmp["rows"].([]any)
	byName := map[string]map[string]any{}
	for _, r := range rows {
		m := r.(map[string]any)
		byName[m["offering"].(map[string]any)["name"].(string)] = m
	}
	if byName["US GPU"]["eligible"] != false {
		t.Fatalf("US GPU must be ineligible: %v", byName["US GPU"])
	}
	expect(byName["US GPU"], "residency")
	expect(byName["US GPU"], "days old")
	for _, nm := range []string{"Internal GPU", "Cloud GPU A", "Colo GPU rack"} {
		r := byName[nm]
		if r["eligible"] != true || r["rank"] == nil || len(r["explanation"].([]any)) == 0 {
			t.Fatalf("%s: %v", nm, r)
		}
	}
	// 2 x 2.5/h x 730h = 3650/month; exit 1000 GB x 0.09 = 90.
	if m := byName["Cloud GPU A"]; m["monthly_estimate"].(float64) != 3650 || m["exit_cost"].(float64) != 90 {
		t.Fatalf("cloud costs: %v", m)
	}
	if cmp["recommended"] == nil {
		t.Fatal("no recommendation")
	}
	// Weights change the outcome toward price.
	cheap := e.do("POST", b+"/compare", viewer, map[string]any{"category": "gpu", "residency": "eu", "weights": map[string]any{"price": 1}}, 200)
	if cheap["recommended"] != ids["Internal GPU"] {
		t.Fatalf("price-weighted recommendation: %v", cheap["recommended"])
	}
	e.do("POST", b+"/compare", viewer, map[string]any{"category": "nope"}, 400)

	// ---- settings ----
	e.do("PUT", b+"/settings", dev, map[string]any{"second_approval_over": 100, "stale_price_days": 30}, 403)
	e.do("PUT", b+"/settings", tok, map[string]any{"second_approval_over": 2000, "stale_price_days": 0}, 400)
	if st := e.do("PUT", b+"/settings", tok, map[string]any{"second_approval_over": 2000, "stale_price_days": 30}, 200); st["second_approval_over"].(float64) != 2000 {
		t.Fatalf("settings: %v", st)
	}

	// ---- acquisition (BRK-009..011) ----
	expect(e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["US GPU"], "justification": "cheap"}, 409), "not available in this installation")
	e.do("POST", b+"/requests", viewer, map[string]any{"offering_id": ids["Cloud GPU A"], "justification": "x"}, 403)
	e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Cloud GPU A"]}, 400)

	// Internal: becomes a resource allocation request.
	e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Internal GPU"], "justification": "training"}, 400)
	in := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Internal GPU"], "project_id": proj, "justification": "training"}, 201)
	if in["method"] != "internal_allocation" || in["allocation_id"] == nil || in["automatic"] != false || in["allocation_status"] != "requested" {
		t.Fatalf("internal request: %v", in)
	}
	expect(in, "nothing is bought")
	e.do("POST", b+"/requests/"+in["id"].(string)+"/approve", appr, nil, 409)

	// Customer account, under the threshold: one approval, then the team records what it did.
	ca := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Cloud GPU A"], "quantity": 1, "hours_per_month": 200, "justification": "experiments"}, 201)
	caID := ca["id"].(string)
	if ca["required_approvals"].(float64) != 1 || ca["status"] != "submitted" || ca["who_acts"] != "approvers" {
		t.Fatalf("customer account request: %v", ca)
	}
	e.do("POST", b+"/requests/"+caID+"/approve", dev, nil, 403) // developers cannot approve
	e.do("POST", b+"/requests/"+caID+"/fulfil", tok, map[string]any{"external_reference": "i-1", "evidence": "x", "account_reference": "acct"}, 409)
	ca = e.do("POST", b+"/requests/"+caID+"/approve", appr, map[string]any{"note": "ok"}, 200)
	if ca["status"] != "awaiting_fulfilment" || ca["who_acts"] != "your team" {
		t.Fatalf("approved customer account: %v", ca)
	}
	e.do("POST", b+"/requests/"+caID+"/approve", appr2, nil, 409)
	e.do("POST", b+"/requests/"+caID+"/fulfil", tok, map[string]any{"external_reference": "i-1", "evidence": "console screenshot"}, 400)
	ca = e.do("POST", b+"/requests/"+caID+"/fulfil", tok, map[string]any{"external_reference": "i-0abc", "account_reference": "acct-123",
		"evidence": "instance visible in our account console", "resource_id": rid}, 200)
	if ca["status"] != "fulfilled" || ca["resource_id"] != rid || len(ca["history"].([]any)) < 3 || len(ca["approvals"].([]any)) != 1 {
		t.Fatalf("fulfilled: %v", ca)
	}
	e.do("POST", b+"/requests/"+caID+"/cancel", dev, nil, 409)

	// Contract, over the threshold: two different approvers, then PO, then delivery.
	ct := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Colo GPU rack"], "quantity": 2, "justification": "dedicated training"}, 201)
	ctID := ct["id"].(string)
	if ct["required_approvals"].(float64) != 2 || ct["estimated_monthly"].(float64) != 3000 {
		t.Fatalf("contract request: %v", ct)
	}
	ct = e.do("POST", b+"/requests/"+ctID+"/approve", appr, nil, 200)
	if ct["status"] != "submitted" {
		t.Fatalf("one approval must not be enough: %v", ct)
	}
	expect(e.do("POST", b+"/requests/"+ctID+"/approve", appr, nil, 409), "already decided")
	ct = e.do("POST", b+"/requests/"+ctID+"/approve", appr2, nil, 200)
	if ct["status"] != "approved" || ct["who_acts"] != "your procurement team" {
		t.Fatalf("contract approved: %v", ct)
	}
	e.do("POST", b+"/requests/"+ctID+"/order", tok, map[string]any{"po_number": "PO-1"}, 400)
	ct = e.do("POST", b+"/requests/"+ctID+"/order", tok, map[string]any{"po_number": "PO-1", "vendor_reference": "RH-77"}, 200)
	if ct["status"] != "ordered" || ct["po_number"] != "PO-1" {
		t.Fatalf("ordered: %v", ct)
	}
	ct = e.do("POST", b+"/requests/"+ctID+"/fulfil", tok, map[string]any{"external_reference": "rack-9", "evidence": "delivery note DN-5"}, 200)
	if ct["status"] != "fulfilled" {
		t.Fatalf("delivered: %v", ct)
	}

	// Rejection and cancellation.
	rj := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Cloud GPU A"], "hours_per_month": 10, "justification": "maybe"}, 201)
	rj = e.do("POST", b+"/requests/"+rj["id"].(string)+"/reject", appr, map[string]any{"note": "use the internal pool"}, 200)
	if rj["status"] != "rejected" {
		t.Fatalf("rejected: %v", rj)
	}
	cc := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Cloud GPU A"], "hours_per_month": 10, "justification": "later"}, 201)
	if cc = e.do("POST", b+"/requests/"+cc["id"].(string)+"/cancel", dev, map[string]any{"reason": "not needed"}, 200); cc["status"] != "cancelled" {
		t.Fatalf("cancelled: %v", cc)
	}
	if got := e.do("GET", b+"/requests?status=fulfilled", viewer, nil, 200)["items"].([]any); len(got) != 2 {
		t.Fatalf("fulfilled list: %d", len(got))
	}

	// Retiring an offering stops new requests but keeps it for history.
	e.do("POST", b+"/offerings/"+ids["Colo GPU rack"]+"/retire", tok, nil, 200)
	expect(e.do("POST", b+"/requests", dev, map[string]any{"offering_id": ids["Colo GPU rack"], "justification": "more"}, 409), "retired")
	if l := e.do("GET", b+"/offerings?category=gpu", viewer, nil, 200)["items"].([]any); len(l) != 3 {
		t.Fatalf("active offerings after retire: %d", len(l))
	}
}
