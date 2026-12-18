package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

func grafanaAPI(t *testing.T, base, method, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, base+path, bytes.NewReader(b))
	req.SetBasicAuth("admin", "aeth-test-pw")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestMonitoringMigration moves a folder with a dashboard and an alert rule between two real
// Grafana 11.3 servers through the API. A data source missing on the target blocks
// verification until it is created there; contact points are reported, never copied; an
// edit on the source needs another pass; cutover takes a second person (CAP-MIG-029).
func TestMonitoringMigration(t *testing.T) {
	a, b := os.Getenv("AETHER_TEST_GRAFANA"), os.Getenv("AETHER_TEST_GRAFANA2")
	if a == "" || b == "" {
		t.Skip("Grafana servers not configured (scripts/test-targets.sh observability, grafana2)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	id := fmt.Sprint(time.Now().UnixNano() % 1e8)
	ds, folder := "mds"+id, "mfold"+id
	must := func(code int, out map[string]any) {
		t.Helper()
		if code >= 300 {
			t.Fatalf("grafana: %d %v", code, out)
		}
	}
	must(grafanaAPI(t, a, "POST", "/api/datasources", map[string]any{"name": "td-" + ds, "uid": ds, "type": "grafana-testdata-datasource", "access": "proxy"}))
	must(grafanaAPI(t, a, "POST", "/api/folders", map[string]any{"uid": folder, "title": "Checkout " + id}))
	dash := map[string]any{"uid": "mdash" + id, "title": "Checkout " + id, "panels": []any{map[string]any{"id": 1, "type": "stat", "title": "orders",
		"datasource": map[string]any{"type": "grafana-testdata-datasource", "uid": ds}}}}
	must(grafanaAPI(t, a, "POST", "/api/dashboards/db", map[string]any{"dashboard": dash, "folderUid": folder}))
	must(grafanaAPI(t, a, "POST", "/api/v1/provisioning/alert-rules", map[string]any{"uid": "mrule" + id, "title": "Orders stalled " + id, "folderUID": folder,
		"ruleGroup": "checkout", "condition": "B", "for": "10m", "noDataState": "Alerting", "execErrState": "Error",
		"data": []any{map[string]any{"refId": "A", "datasourceUid": ds, "relativeTimeRange": map[string]any{"from": 600, "to": 0}, "model": map[string]any{"refId": "A"}},
			map[string]any{"refId": "B", "datasourceUid": "__expr__", "model": map[string]any{"refId": "B", "type": "threshold", "expression": "A",
				"conditions": []any{map[string]any{"evaluator": map[string]any{"type": "lt", "params": []any{1}}}}}}}}))

	conn := func(name, url string) string {
		ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-pw", "value": "aeth-test-pw"}, 201)["ref"].(string)
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "grafana", "secret_ref": ref,
			"config": map[string]any{"url": url, "user": "admin", "allow_http": true}}, 201)["connection"])["id"].(string)
	}
	old, nw := conn("grafana-old", a), conn("grafana-new", b)
	base := map[string]any{"name": "move checkout monitoring", "source_connection_id": old, "target_connection_id": nw, "repositories": []string{folder}}
	e.do("POST", o+"/monitoring-migrations", tok, merge(base, map[string]any{"target_prefix": "x"}), 400)
	path := o + "/monitoring-migrations/" + e.do("POST", o+"/monitoring-migrations", tok, base, 201)["id"].(string)

	wait := func(st string) map[string]any {
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", path, tok, nil, 200)
			s := cur["status"].(string)
			return s == st || s == "failed"
		})
		if cur["status"] != st {
			t.Fatalf("want %s: %v", st, cur)
		}
		return cur
	}
	e.do("POST", path+"/sync", tok, nil, 202)
	c := m(m(wait("synced")["sync_result"])["counts"])
	if c["copied"] != float64(3) || c["missing_on_target"] != float64(1) {
		t.Fatalf("first sync: %v", c)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	v := m(wait("synced")["verification"])
	if v["ok"] != false || m(v["counts"])["missing_on_target"] != float64(1) || m(v["counts"])["match"] != float64(3) {
		t.Fatalf("verification without the data source: %v", v)
	}
	// The data source is created on the target with its own settings; verification passes.
	must(grafanaAPI(t, b, "POST", "/api/datasources", map[string]any{"name": "td-" + ds, "uid": ds, "type": "grafana-testdata-datasource", "access": "proxy"}))
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")

	// An edit on the source needs another pass before cutover.
	_, cur := grafanaAPI(t, a, "GET", "/api/dashboards/uid/mdash"+id, nil)
	d := m(cur["dashboard"])
	d["description"] = "owned by checkout"
	must(grafanaAPI(t, a, "POST", "/api/dashboards/db", map[string]any{"dashboard": d, "folderUid": folder, "overwrite": true}))
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("synced")
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "switch"}, 409)
	e.do("POST", path+"/sync", tok, nil, 202)
	if c := m(m(wait("synced")["sync_result"])["counts"]); c["copied"] != float64(1) || c["unchanged"] != float64(2) {
		t.Fatalf("second sync: %v", c)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "on-call uses the new Grafana"}, 200)
	e.do("POST", o+"/members", tok, map[string]any{"email": "ines@example.test", "display_name": "Ines", "role": "approver", "password": "ines-long-password"}, 201)
	ines := e.login("ines@example.test", "ines-long-password")
	done := e.do("POST", path+"/cutover/decision", ines, map[string]any{"approve": true}, 200)
	if done["status"] != "cut_over" || done["evidence_id"] == nil || done["kind"] != "grafana" {
		t.Fatalf("cutover: %v", done)
	}
	// The rule is live and editable on the target.
	code, rule := grafanaAPI(t, b, "GET", "/api/v1/provisioning/alert-rules/mrule"+id, nil)
	if code != 200 || rule["title"] != "Orders stalled "+id || (rule["provenance"] != nil && rule["provenance"] != "") {
		t.Fatalf("target rule: %d %v", code, rule)
	}
}
