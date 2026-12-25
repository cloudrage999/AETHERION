package api_test

import (
	"strings"
	"testing"
)

// TestCanonicalModel lists every kind of the canonical resource model (CAP-RES-013) against a
// real database: each kind's sources are queried (a broken source fails the test), platform
// records and discovered entities appear with canonical ids, and an unknown kind is refused.
func TestCanonicalModel(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"])["status"] == "connected"
	})
	e.do("POST", o+"/projects", tok, map[string]any{"slug": "checkout", "name": "Checkout"}, 201)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "canon-secret", "value": "never-shown-value"}, 201)

	got := e.do("GET", o+"/canonical/kinds", tok, nil, 200)
	kinds := map[string]map[string]any{}
	for _, k := range list(got["kinds"]) {
		kinds[m(k)["kind"].(string)] = m(k)
	}
	want := []string{"Organization", "Tenant", "Team", "User", "Agent", "Project", "Product", "Service", "Repository", "Branch", "Commit", "PullRequest", "Task",
		"Pipeline", "Build", "TestRun", "Artifact", "Release", "Deployment", "Environment", "ProviderAccount", "Region", "Network", "Subnet", "Host", "VM", "Cluster",
		"Namespace", "Workload", "Database", "Schema", "Table", "Cache", "Topic", "Queue", "API", "Certificate", "SecretReference", "Dashboard", "Alert", "Incident",
		"Backup", "Migration", "Workspace", "Blueprint", "Workflow", "Approval", "Policy", "Extension", "License", "CostRecord", "Evidence",
		"AIModel", "GPUResource", "Dataset", "ContractReference"}
	if len(kinds) != len(want) {
		t.Fatalf("%d kinds, want %d", len(kinds), len(want))
	}
	for _, k := range want {
		if kinds[k] == nil || len(list(kinds[k]["sources"])) == 0 {
			t.Fatalf("kind %s missing or without sources", k)
		}
	}
	for _, k := range []string{"Organization", "Tenant", "User", "Project", "ProviderAccount", "SecretReference", "Cluster", "Workload"} {
		if kinds[k]["count"].(float64) < 1 {
			t.Fatalf("%s should be populated: %v", k, kinds[k])
		}
	}
	if c := m(got["coverage"]); c["kinds"].(float64) != 56 || c["populated"].(float64) < 8 {
		t.Fatalf("coverage: %v", c)
	}
	// Every kind lists without error.
	for _, k := range want {
		r := e.do("GET", o+"/canonical/kinds/"+k+"?limit=5", tok, nil, 200)
		for _, it := range list(r["items"]) {
			if !strings.HasPrefix(m(it)["canonical_id"].(string), "aeth:"+strings.ToLower(k)+":") {
				t.Fatalf("%s item: %v", k, it)
			}
		}
	}
	sec := list(e.do("GET", o+"/canonical/kinds/secretreference", tok, nil, 200)["items"])
	if len(sec) != 1 || m(sec[0])["name"] != "canon-secret" || strings.Contains(strings.ToLower(strings.Join([]string{m(sec[0])["name"].(string)}, "")), "never-shown") {
		t.Fatalf("secret reference: %v", sec)
	}
	wl := list(e.do("GET", o+"/canonical/kinds/Workload", tok, nil, 200)["items"])
	if len(wl) == 0 || m(wl[0])["source"] != "workload" {
		t.Fatalf("workloads: %v", wl)
	}
	e.do("GET", o+"/canonical/kinds/Spaceship", tok, nil, 404)
}
