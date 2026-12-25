package api_test

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestLineage covers data lineage (CAP-DAT-012, CAP-MIG-011): a real PostgreSQL migration
// contributes table and column edges from its mapping, with encryption in transit measured on
// both sessions (TLS on the source, none on the target, which the assessment warns about);
// OpenLineage events from external pipelines join the same dataset names, including column
// lineage, failures and redelivery; graph queries walk upstream and downstream to a depth; and a
// completed transfer (seeded) contributes an edge with its measured encryption.
func TestLineage(t *testing.T) {
	e := setup(t)
	host, user, pass, _ := targetDSN()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	var ssl string
	if admin.QueryRow(ctx, "SHOW ssl").Scan(&ssl) != nil || ssl != "on" {
		t.Fatal("the target PostgreSQL must have TLS on: this test measures encryption in transit (CI turns it on before the tests)")
	}
	mk := func(db, ddl string) {
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
		if _, err := admin.Exec(ctx, "CREATE DATABASE "+db); err != nil {
			t.Fatal(err)
		}
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, db))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		if _, err := c.Exec(ctx, ddl); err != nil {
			t.Fatal(err)
		}
	}
	mk("aeth_e2e_lin_src", `CREATE SCHEMA app; CREATE TABLE app.customers(id int PRIMARY KEY, email text NOT NULL, region text);
		INSERT INTO app.customers SELECT g, 'u'||g||'@x.io', 'eu' FROM generate_series(1,20) g;`)
	mk("aeth_e2e_lin_dst", `CREATE SCHEMA crm; CREATE TABLE crm.customers(id int PRIMARY KEY, email text NOT NULL, region text);`)

	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := func(name, db, ssl string) string {
		return e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "secret_ref": ref,
			"config": map[string]any{"host": host, "user": user, "database": db, "sslmode": ssl, "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	}
	src, dst := conn("legacy", "aeth_e2e_lin_src", "require"), conn("crm", "aeth_e2e_lin_dst", "disable")
	mid := e.do("POST", o+"/migrations", tok, map[string]any{"name": "crm-move", "source_connection_id": src, "target_connection_id": dst,
		"source_schema": "app", "target_schema": "crm"}, 201)["migration"].(map[string]any)["id"].(string)
	mp := o + "/migrations/" + mid
	e.do("POST", mp+"/assess", tok, nil, 202)
	var m map[string]any
	e.drive(func() bool {
		m = e.do("GET", mp, tok, nil, 200)
		return m["migration"].(map[string]any)["status"] == "assessed"
	})
	a := m["migration"].(map[string]any)["assessment"].(map[string]any)
	if !strings.Contains(fmt.Sprint(a["warnings"]), "target connection is not encrypted in transit") || strings.Contains(fmt.Sprint(a["warnings"]), "source connection is not encrypted") {
		t.Fatalf("assessment must warn about the unencrypted target only: %v", a["warnings"])
	}
	e.do("PUT", mp+"/mapping", tok, map[string]any{"tables": []any{map[string]any{"source": "customers", "target": "customers", "key": "id", "columns": []map[string]any{
		{"source": "id", "target": "id"}, {"source": "email", "target": "email", "transform": "lower"}, {"source": "region", "target": "region"}}}}}, 200)

	pg := "postgres://" + host + ":5432"
	srcTable, dstTable := "aeth_e2e_lin_src.app.customers", "aeth_e2e_lin_dst.crm.customers"
	graph := func(ns, name, dir string, depth int, want int) map[string]any {
		t.Helper()
		return e.do("GET", o+"/lineage/graph?namespace="+url.QueryEscape(ns)+"&name="+url.QueryEscape(name)+"&direction="+dir+fmt.Sprintf("&depth=%d", depth), tok, nil, want)
	}
	g := graph(pg, srcTable, "downstream", 3, 200)
	edges := g["edges"].([]any)
	if len(edges) != 1 {
		t.Fatalf("migration edge: %v", g)
	}
	me := edges[0].(map[string]any)
	tr := me["transport"].(map[string]any)
	if me["source"] != "migration" || me["to"] != pg+"|"+dstTable || tr["source_configured"] != "required, server not verified" || tr["target_configured"] != "disabled" {
		t.Fatalf("migration edge: %v", me)
	}
	if sm := tr["source_measured"].(map[string]any); sm["encrypted"] != true || !strings.HasPrefix(fmt.Sprint(sm["protocol"]), "TLS") {
		t.Fatalf("source TLS must be measured: %v", tr)
	}
	if tm := tr["target_measured"].(map[string]any); tm["encrypted"] != false {
		t.Fatalf("target must be measured unencrypted: %v", tr)
	}
	if !strings.Contains(fmt.Sprint(me["columns"]), "transform:lower") {
		t.Fatalf("column lineage from the mapping: %v", me["columns"])
	}

	// External pipelines report OpenLineage events on the same names.
	now := time.Now().UTC().Add(-time.Minute)
	event := func(typ, run, job string, at time.Time, in, out []map[string]any) map[string]any {
		return map[string]any{"eventType": typ, "eventTime": at.Format(time.RFC3339Nano), "run": map[string]any{"runId": run},
			"job": map[string]any{"namespace": "airflow", "name": job}, "inputs": in, "outputs": out, "producer": "https://example.test/airflow"}
	}
	ds := func(ns, name string, facets map[string]any) map[string]any {
		return map[string]any{"namespace": ns, "name": name, "facets": facets}
	}
	export := ds("s3://warehouse", "exports/customers.parquet", map[string]any{
		"schema": map[string]any{"fields": []any{map[string]any{"name": "email_domain"}}},
		"columnLineage": map[string]any{"fields": map[string]any{"email_domain": map[string]any{
			"inputFields":               []any{map[string]any{"namespace": pg, "name": dstTable, "field": "email"}},
			"transformationDescription": "split_part(email, '@', 2)"}}}})
	e.do("POST", o+"/lineage/events", tok, event("COMPLETE", "r1", "export_customers", now, []map[string]any{ds(pg, dstTable, nil)}, []map[string]any{export}), 200)
	if again := e.do("POST", o+"/lineage/events", tok, event("COMPLETE", "r1", "export_customers", now, []map[string]any{ds(pg, dstTable, nil)}, []map[string]any{export}), 200); again["duplicate"] != true {
		t.Fatalf("redelivery: %v", again)
	}
	e.do("POST", o+"/lineage/events", tok, event("COMPLETE", "r2", "ltv_model", now, []map[string]any{ds("s3://warehouse", "exports/customers.parquet", nil)},
		[]map[string]any{ds("bigquery", "analytics.customer_ltv", nil)}), 200)
	e.do("POST", o+"/lineage/events", tok, event("START", "r3", "ltv_model", now.Add(time.Second), nil, nil), 200)
	e.do("POST", o+"/lineage/events", tok, event("DONE", "r4", "x", now, nil, nil), 400)
	e.do("POST", o+"/lineage/events", tok, event("COMPLETE", "r4", "", now, nil, nil), 400)
	e.do("POST", o+"/lineage/events", tok, event("COMPLETE", "r5", "x", now.Add(48*time.Hour), nil, nil), 400)

	// Walk the chain: migration -> export -> model.
	if n := len(graph(pg, srcTable, "downstream", 3, 200)["edges"].([]any)); n != 3 {
		t.Fatalf("downstream through all three jobs: %d", n)
	}
	if n := len(graph(pg, srcTable, "downstream", 2, 200)["edges"].([]any)); n != 2 {
		t.Fatalf("depth limits the walk: %d", n)
	}
	up := graph("bigquery", "analytics.customer_ltv", "upstream", 5, 200)
	if !strings.Contains(fmt.Sprint(up["nodes"]), srcTable) || len(up["edges"].([]any)) != 3 {
		t.Fatalf("upstream reaches the migration source: %v", up)
	}
	mid2 := graph("s3://warehouse", "exports/customers.parquet", "both", 1, 200)
	if len(mid2["edges"].([]any)) != 2 || !strings.Contains(fmt.Sprint(mid2["edges"]), "split_part") {
		t.Fatalf("both directions with column lineage: %v", mid2)
	}

	// A failed run marks the job's edges.
	e.do("POST", o+"/lineage/events", tok, event("FAIL", "r6", "ltv_model", now.Add(2*time.Second), nil, nil), 200)
	if !strings.Contains(fmt.Sprint(graph("bigquery", "analytics.customer_ltv", "upstream", 1, 200)["edges"]), "state:FAIL") {
		t.Fatal("failed runs are visible on the edge")
	}

	// A completed transfer contributes an edge with its measured encryption.
	orgID := mustOrgID(e, tok, "acme")
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `INSERT INTO transfers (id, tenant_id, cell_id, source_connection_id, source_path, target_connection_id, target_path, status,
			source_encrypted, target_encrypted, requested_by, completed_at) VALUES (gen_random_uuid(), $1, 'local', $2, 'dumps/customers.csv', $3, 'archive/customers.csv',
			'succeeded', true, false, 'test', now())`, orgID, dst, src)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	te := graph(pg, "dumps/customers.csv", "downstream", 1, 200)["edges"].([]any)[0].(map[string]any)
	if te["source"] != "transfer" || fmt.Sprint(te["transport"]) != "map[source_measured:map[encrypted:true] target_measured:map[encrypted:false]]" {
		t.Fatalf("transfer edge: %v", te)
	}

	graph("nowhere", "nothing", "both", 3, 404)
	graph(pg, srcTable, "sideways", 3, 400)
	if ds := fmt.Sprint(e.do("GET", o+"/lineage/datasets?q=customer_ltv", tok, nil, 200)["datasets"]); !strings.Contains(ds, "bigquery|analytics.customer_ltv") {
		t.Fatalf("datasets: %s", ds)
	}
	if lastAuditSeqAction(e, tok, "lineage.event") == 0 {
		t.Fatal("completed and failed runs are audited")
	}
}
