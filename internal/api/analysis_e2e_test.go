package api_test

// End-to-end test of data analysis with DuckDB in the build sandbox (CAP-INT-089, CAP-DAT-013,
// CAP-DAT-014): files in eight formats on real S3-compatible object storage are read by a
// worker, loaded into DuckDB in a no-network Docker sandbox, profiled and joined by one query.
// Queries that try to read host files, write files or run more than one statement fail.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/s3"
)

func TestDataAnalysis(t *testing.T) {
	s3ep, dock, image := os.Getenv("AETHER_TEST_S3"), os.Getenv("AETHER_TEST_DOCKER_HOST"), os.Getenv("AETHER_TEST_ANALYTICS_IMAGE")
	if s3ep == "" || dock == "" || image == "" {
		t.Skip("SKIPPED: needs scripts/test-targets.sh (S3) and analytics, and AETHER_TEST_DOCKER_HOST")
	}
	ctx := context.Background()
	// Binary fixtures are written by the analytics image's own pyarrow and openpyxl.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	gen := `import pyarrow as pa, pyarrow.parquet as pq, pyarrow.ipc as ipc, openpyxl
pq.write_table(pa.table({"order_id": [1, 2, 3, 4], "paid": [10.5, 20.0, 0.0, 7.25]}), "/f/payments.parquet")
t = pa.table({"order_id": [1, 1, 2, 4], "kind": ["view", "buy", "buy", "buy"]})
with ipc.new_file("/f/events.arrow", t.schema) as w:
    w.write_table(t)
wb = openpyxl.Workbook(); ws = wb.active; ws.title = "targets"
ws.append(["region", "target"]); ws.append(["eu", 25]); ws.append(["us", 10])
wb.save("/f/targets.xlsx")
`
	if out, err := exec.Command("docker", "run", "--rm", "--network", "none", "-v", dir+":/f", image, "python3", "-c", gen).CombinedOutput(); err != nil {
		t.Fatalf("fixtures: %v %s", err, out)
	}
	files := map[string][]byte{
		"orders.csv":      []byte("order_id,customer_id,region,total\n1,10,eu,10.5\n2,11,us,20\n3,10,eu,\n4,12,eu,7.25\n"),
		"stock.tsv":       []byte("sku\tqty\nX\t5\nY\t0\n"),
		"regions.json":    []byte(`[{"region":"eu","name":"Europe"},{"region":"us","name":"United States"}]`),
		"customers.jsonl": []byte("{\"customer_id\":10,\"name\":\"Ada\"}\n{\"customer_id\":11,\"name\":\"Bo\"}\n"),
		"lines.xml":       []byte(`<lines><line order="1"><sku>X</sku><qty>2</qty></line><line order="2"><sku>Y</sku><qty>1</qty></line><line order="4"><sku>X</sku><qty>3</qty></line></lines>`),
	}
	for _, n := range []string{"payments.parquet", "events.arrow", "targets.xlsx"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		files[n] = b
	}
	s3Secret := `{"access_key":"` + os.Getenv("AETHER_TEST_S3_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_S3_SECRET") + `"}`
	pc := provider.Connection{ID: "lake", Config: map[string]any{"endpoint": s3ep}, Secret: s3Secret}
	bucket := "aeth-lake-" + time.Now().UTC().Format("150405")
	sp := s3.New()
	if _, err := sp.Apply(ctx, pc, provider.ChangeRequest{Operation: "s3.create_bucket", Params: map[string]any{"bucket": bucket}}); err != nil {
		t.Fatal(err)
	}
	sess, err := sp.OpenFiles(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	for n, b := range files {
		w, err := sess.Create(ctx, bucket+"/sales/"+n, 0, int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	sess.Close()

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "lake", "value": s3Secret}, 201)["ref"].(string)
	lake := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "lake", "provider": "s3", "secret_ref": ref,
		"config": map[string]any{"endpoint": s3ep}}, 201)["connection"])["id"].(string)
	builder := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "build-host", "provider": "docker",
		"config": map[string]any{"host": dock, "allow_local_socket": true}}, 201)["connection"])["id"].(string)
	in := func(name, file, format string) map[string]any {
		return map[string]any{"name": name, "path": bucket + "/sales/" + file, "format": format}
	}
	inputs := []any{in("orders", "orders.csv", "csv"), in("stock", "stock.tsv", "tsv"), in("regions", "regions.json", "json"),
		in("customers", "customers.jsonl", "jsonl"), in("payments", "payments.parquet", "parquet"), in("events", "events.arrow", "arrow"),
		merge(in("targets", "targets.xlsx", "xlsx"), map[string]any{"sheet": "targets"}), merge(in("lines", "lines.xml", "xml"), map[string]any{"record": "line"})}
	base := map[string]any{"source_connection_id": lake, "builder_connection_id": builder, "image": image, "inputs": inputs}

	e.do("POST", o+"/analyses", tok, merge(base, map[string]any{"sql": "SELECT 1", "inputs": []any{in("Bad-Name", "orders.csv", "csv")}}), 400)
	e.do("POST", o+"/analyses", tok, merge(base, map[string]any{"sql": "SELECT 1", "inputs": []any{in("o", "orders.csv", "docx")}}), 400)
	e.do("POST", o+"/analyses", tok, merge(base, map[string]any{"sql": "SELECT 1", "source_connection_id": builder}), 400)
	e.do("POST", o+"/analyses", tok, merge(base, map[string]any{"sql": "SELECT 1", "inputs": []any{in("o", "../etc/passwd", "csv")}}), 400)

	run := func(extra map[string]any) map[string]any {
		a := m(e.do("POST", o+"/analyses", tok, merge(base, extra), 202)["analysis"])
		var cur map[string]any
		e.drive(func() bool {
			cur = m(e.do("GET", o+"/analyses/"+a["id"].(string), tok, nil, 200)["analysis"])
			return cur["status"] != "running"
		})
		return cur
	}
	q := `WITH paid AS (SELECT o.region, sum(p.paid) AS paid, count(DISTINCT o.order_id) AS orders FROM orders o JOIN payments p USING (order_id) GROUP BY 1),
		bought AS (SELECT o.region, count(*) AS buys FROM events e JOIN orders o USING (order_id) WHERE e.kind = 'buy' GROUP BY 1),
		units AS (SELECT o.region, sum(CAST(l.qty AS INTEGER)) AS units FROM lines l JOIN orders o ON o.order_id = CAST(l."order" AS INTEGER) GROUP BY 1)
		SELECT r.name, paid.paid, paid.orders, bought.buys, units.units, t.target, paid.paid >= t.target AS met,
			(SELECT count(*) FROM customers) AS customers, (SELECT sum(qty) FROM stock) AS stock
		FROM regions r JOIN paid USING (region) JOIN bought USING (region) JOIN units USING (region) JOIN targets t USING (region) ORDER BY r.name`
	a := run(map[string]any{"sql": q})
	if a["status"] != "succeeded" || m(a["sandbox"])["network"] != "none" || a["evidence_id"] == nil {
		t.Fatalf("analysis: %s", toJSON(a))
	}
	res := m(a["result"])
	rows := res["rows"].([]any)
	if toJSON(rows) != `[["Europe",17.75,3,2,5,25,false,2,5],["United States",20,1,1,1,10,true,2,5]]` {
		t.Fatalf("rows: %s", toJSON(rows))
	}
	profiles := map[string]map[string]any{}
	for _, p := range res["inputs"].([]any) {
		profiles[m(p)["name"].(string)] = m(p)
	}
	if len(profiles) != 8 || profiles["orders"]["rows"] != float64(4) || profiles["lines"]["rows"] != float64(3) || profiles["targets"]["rows"] != float64(2) {
		t.Fatalf("profiles: %s", toJSON(profiles))
	}
	for _, c := range profiles["orders"]["columns"].([]any) {
		if m(c)["name"] == "total" && (m(c)["nulls"] != float64(1) || m(c)["type"] != "DOUBLE") {
			t.Fatalf("orders.total profile: %s", toJSON(c))
		}
	}
	t.Logf("analysis: %v bytes in, %s, %vms", a["input_bytes"], res["engine"], res["elapsed_ms"])

	small := merge(base, map[string]any{"inputs": []any{in("orders", "orders.csv", "csv")}})
	for sql, want := range map[string]string{
		"SELECT * FROM read_csv('/etc/passwd')":             "disabled through configuration",
		"SELECT * FROM read_csv('/work/src/manifest.json')": "disabled through configuration",
		"COPY orders TO '/work/out/stolen.csv'":             "only read-only queries",
		"SELECT 1; DROP TABLE orders":                       "exactly one statement",
		"SELECT * FROM orders WHERE no_such_column = 1":     "no_such_column",
	} {
		f := run(merge(small, map[string]any{"sql": sql}))
		if f["status"] != "failed" || !strings.Contains(f["error"].(string), want) {
			t.Fatalf("%s: %s", sql, toJSON(f))
		}
	}
	miss := run(merge(base, map[string]any{"sql": "SELECT 1", "inputs": []any{in("gone", "missing.csv", "csv")}}))
	if miss["status"] != "failed" || !strings.Contains(miss["error"].(string), "cannot read") {
		t.Fatalf("missing input: %s", toJSON(miss))
	}
	if strings.Contains(toJSON(e.do("GET", o+"/analyses", tok, nil, 200)), os.Getenv("AETHER_TEST_S3_SECRET")) {
		t.Fatal("the S3 secret leaked")
	}
}
