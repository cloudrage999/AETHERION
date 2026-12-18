package grafana

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// SeedGrafana creates a folder, a dashboard and an alert rule that use a testdata data source
// with the given uid; it returns the folder uid.
func seedGrafana(t *testing.T, cn provider.Connection, id, dsUID string, withDS bool) string {
	t.Helper()
	c, err := client(cn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if withDS {
		if code, err := c.Do(ctx, "POST", "/api/datasources", map[string]any{"name": "testdata-" + dsUID, "uid": dsUID, "type": "grafana-testdata-datasource", "access": "proxy"}, nil); err != nil || code >= 300 && code != 409 {
			t.Fatalf("data source: %d %v", code, err)
		}
	}
	folder := "fold" + id
	if code, err := c.Do(ctx, "POST", "/api/folders", map[string]any{"uid": folder, "title": "Payments " + id}, nil); err != nil || code >= 300 {
		t.Fatalf("folder: %d %v", code, err)
	}
	dash := map[string]any{"uid": "dash" + id, "title": "Checkout latency " + id, "panels": []any{map[string]any{"id": 1, "type": "timeseries", "title": "p99",
		"datasource": map[string]any{"type": "grafana-testdata-datasource", "uid": dsUID}, "targets": []any{map[string]any{"refId": "A", "scenarioId": "random_walk"}}}}}
	if code, err := c.Do(ctx, "POST", "/api/dashboards/db", map[string]any{"dashboard": dash, "folderUid": folder}, nil); err != nil || code >= 300 {
		t.Fatalf("dashboard: %d %v", code, err)
	}
	rule := map[string]any{"uid": "rule" + id, "title": "Checkout errors " + id, "folderUID": folder, "ruleGroup": "payments", "condition": "B", "for": "5m",
		"noDataState": "NoData", "execErrState": "Error", "labels": map[string]any{"team": "payments"}, "annotations": map[string]any{"summary": "errors are high"},
		"data": []any{
			map[string]any{"refId": "A", "datasourceUid": dsUID, "relativeTimeRange": map[string]any{"from": 600, "to": 0}, "model": map[string]any{"refId": "A", "scenarioId": "random_walk"}},
			map[string]any{"refId": "B", "datasourceUid": "__expr__", "model": map[string]any{"refId": "B", "type": "threshold", "expression": "A",
				"conditions": []any{map[string]any{"evaluator": map[string]any{"type": "gt", "params": []any{100}}}}}}}}
	if code, b, err := c.Raw(ctx, "POST", "/api/v1/provisioning/alert-rules", rule, "application/json"); err != nil || code >= 300 {
		t.Fatalf("rule: %d %s %v", code, b, err)
	}
	return folder
}

// TestLiveGrafanaMigration copies a folder, a dashboard and an alert rule between two real
// Grafana 11.3 servers, reports a missing data source, and copies only what changed on a
// second pass (CAP-MIG-029).
func TestLiveGrafanaMigration(t *testing.T) {
	a := providertest.Env(t, "AETHER_TEST_GRAFANA", "scripts/test-targets.sh observability")
	b := providertest.Env(t, "AETHER_TEST_GRAFANA2", "scripts/test-targets.sh grafana2")
	src := provider.Connection{Config: map[string]any{"url": a, "user": "admin", "allow_http": true}, Secret: "aeth-test-pw"}
	dst := provider.Connection{Config: map[string]any{"url": b, "user": "admin", "allow_http": true}, Secret: "aeth-test-pw"}
	ctx := context.Background()
	id := fmt.Sprint(time.Now().UnixNano() % 1e8)
	ds := "td" + id
	folder := seedGrafana(t, src, id, ds, true)

	inv, err := Content(ctx, src, []string{folder})
	if err != nil || len(inv.Items) != 3 || fmt.Sprint(inv.DataSources) != "["+ds+"]" {
		t.Fatalf("inventory: %+v %v", inv, err)
	}
	if miss, err := MissingDataSources(ctx, dst, inv.DataSources); err != nil || len(miss) != 1 {
		t.Fatalf("missing data sources: %v %v", miss, err)
	}
	c, _ := client(dst)
	if code, err := c.Do(ctx, "POST", "/api/datasources", map[string]any{"name": "testdata-" + ds, "uid": ds, "type": "grafana-testdata-datasource", "access": "proxy"}, nil); err != nil || code >= 300 {
		t.Fatalf("target data source: %d %v", code, err)
	}
	res, err := Copy(ctx, inv, dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Status != "copied" {
			t.Fatalf("first copy: %+v", res)
		}
	}
	after, err := Content(ctx, dst, []string{folder})
	if err != nil || len(after.Items) != 3 {
		t.Fatalf("target inventory: %+v %v", after, err)
	}
	for i := range inv.Items {
		if inv.Items[i].Hash != after.Items[i].Hash {
			t.Fatalf("%s %s differs after copy", inv.Items[i].Kind, inv.Items[i].UID)
		}
	}
	// Change the dashboard on the source: only it is copied again.
	sc, _ := client(src)
	d, _ := get(ctx, sc, "dash"+id)
	d.Dashboard["description"] = "edited"
	if code, err := sc.Do(ctx, "POST", "/api/dashboards/db", map[string]any{"dashboard": d.Dashboard, "folderUid": folder, "overwrite": true}, nil); err != nil || code >= 300 {
		t.Fatalf("edit: %d %v", code, err)
	}
	inv, _ = Content(ctx, src, []string{folder})
	res, err = Copy(ctx, inv, dst)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range res {
		if r.Status == "copied" {
			n++
			if r.Kind != "dashboard" {
				t.Fatalf("only the dashboard changed: %+v", res)
			}
		}
	}
	if n != 1 {
		t.Fatalf("second copy: %+v", res)
	}
}
