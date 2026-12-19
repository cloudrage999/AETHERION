package api_test

// Dataset management end to end (CAP-AIC-010): a PostgreSQL table dataset and an S3 file
// dataset, versions fingerprinted by workers, unchanged and changed versions, version
// comparison, classification rules and restricted visibility, evidence for each version.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/s3"
)

func TestDatasets(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	host, user, pass, _ := targetDSN()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS aeth_e2e_ds WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE aeth_e2e_ds"); err != nil {
		t.Fatal(err)
	}
	src, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/aeth_e2e_ds?sslmode=disable", user, pass, host))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close(ctx)
	if _, err := src.Exec(ctx, `CREATE SCHEMA ml; CREATE TABLE ml.samples (id int PRIMARY KEY, label text, features float8[], seen timestamptz);
		INSERT INTO ml.samples SELECT g, CASE WHEN g % 2 = 0 THEN 'cat' ELSE 'dog' END, ARRAY[g/10.0, g/7.0], '2024-01-01'::timestamptz + g * interval '1 hour' FROM generate_series(1, 200) g`); err != nil {
		t.Fatal(err)
	}

	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "ops@example.test", "display_name": "Ops", "role": "operator", "password": "operator-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "view@example.test", "display_name": "Viewer", "role": "viewer", "password": "viewer-long-password"}, 201)
	ops := e.login("ops@example.test", "operator-long-password")
	viewer := e.login("view@example.test", "viewer-long-password")
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	pg := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "ml-db", "provider": "postgresql", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": "aeth_e2e_ds", "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)

	tbl := map[string]any{"name": "pets", "description": "Labelled pet samples", "connection_id": pg, "kind": "table",
		"source": map[string]any{"database": "aeth_e2e_ds", "schema": "ml", "table": "samples"}, "classification": "internal", "license": "CC-BY-4.0", "retention_days": 30}
	e.do("POST", o+"/datasets", viewer, tbl, 403)
	e.do("POST", o+"/datasets", ops, merge(tbl, map[string]any{"contains_pii": true}), 400) // PII needs confidential or restricted
	e.do("POST", o+"/datasets", ops, merge(tbl, map[string]any{"source": map[string]any{"database": "aeth_e2e_ds", "schema": "ml", "table": "Bad Name"}}), 400)
	ds := m(e.do("POST", o+"/datasets", ops, tbl, 201)["dataset"])
	id := ds["id"].(string)
	e.do("POST", o+"/datasets", ops, tbl, 409)

	snap := func(as, note string) map[string]any {
		t.Helper()
		v := m(e.do("POST", o+"/datasets/"+id+"/versions", as, map[string]any{"note": note}, 202)["version"])
		var got map[string]any
		e.drive(func() bool {
			for _, x := range e.do("GET", o+"/datasets/"+id, as, nil, 200)["dataset"].(map[string]any)["versions"].([]any) {
				if m(x)["id"] == v["id"] && m(x)["status"] != "pending" {
					got = m(x)
					return true
				}
			}
			return false
		})
		if got["status"] != "ready" {
			t.Fatalf("version: %v", got)
		}
		return got
	}
	v1 := snap(ops, "initial")
	if v1["version"].(float64) != 1 || v1["rows"].(float64) != 200 || len(v1["digest"].(string)) != 64 || v1["evidence_id"] == nil || v1["expires_at"] == nil {
		t.Fatalf("v1: %v", v1)
	}
	e.do("POST", o+"/datasets/"+id+"/versions", viewer, nil, 403)
	v2 := snap(tok, "no change")
	if v2["digest"] != v1["digest"] || v2["unchanged_from"].(float64) != 1 {
		t.Fatalf("v2 should equal v1: %v", v2)
	}
	if _, err := src.Exec(ctx, `UPDATE ml.samples SET label='fox' WHERE id=5; ALTER TABLE ml.samples ADD COLUMN weight numeric`); err != nil {
		t.Fatal(err)
	}
	v3 := snap(ops, "relabel")
	if v3["digest"] == v1["digest"] || v3["unchanged_from"] != nil {
		t.Fatalf("v3 should differ: %v", v3)
	}
	diff := m(e.do("GET", o+"/datasets/"+id+"/compare?from=1&to=3", viewer, nil, 200)["diff"])
	if diff["identical"] != false || m(diff["columns"])["weight"] != "added numeric" || diff["rows_delta"].(float64) != 0 {
		t.Fatalf("diff: %v", diff)
	}
	if d := m(e.do("GET", o+"/datasets/"+id+"/compare?from=1&to=2", viewer, nil, 200)["diff"]); d["identical"] != true {
		t.Fatalf("same digest: %v", d)
	}

	// Restricted datasets are visible to their owner and admins only.
	e.do("POST", o+"/datasets", ops, merge(tbl, map[string]any{"name": "pets-pii", "classification": "restricted", "contains_pii": true}), 201)
	names := func(as string) string {
		var out []string
		for _, x := range e.do("GET", o+"/datasets", as, nil, 200)["items"].([]any) {
			out = append(out, m(x)["name"].(string))
		}
		return strings.Join(out, ",")
	}
	if names(viewer) != "pets" || names(ops) != "pets,pets-pii" || names(tok) != "pets,pets-pii" {
		t.Fatalf("visibility: viewer=%s ops=%s admin=%s", names(viewer), names(ops), names(tok))
	}

	// A file dataset on S3: every object is read and hashed.
	s3ep := os.Getenv("AETHER_TEST_S3")
	if s3ep == "" {
		t.Log("skipping the file dataset: AETHER_TEST_S3 not set")
		return
	}
	s3Secret := `{"access_key":"` + os.Getenv("AETHER_TEST_S3_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_S3_SECRET") + `"}`
	pc := provider.Connection{ID: "lake", Config: map[string]any{"endpoint": s3ep}, Secret: s3Secret}
	bucket := "aeth-ds-" + time.Now().UTC().Format("150405")
	sp := s3.New()
	if _, err := sp.Apply(ctx, pc, provider.ChangeRequest{Operation: "s3.create_bucket", Params: map[string]any{"bucket": bucket}}); err != nil {
		t.Fatal(err)
	}
	put := func(name, body string) {
		t.Helper()
		sess, err := sp.OpenFiles(ctx, pc)
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		w, err := sess.Create(ctx, bucket+"/images/"+name, 0, int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	put("a.txt", "alpha")
	put("sub/b.txt", "bravo")
	sref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "lake", "value": s3Secret}, 201)["ref"].(string)
	lake := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "lake", "provider": "s3", "secret_ref": sref, "config": map[string]any{"endpoint": s3ep}}, 201)["connection"])["id"].(string)
	e.do("POST", o+"/datasets", ops, map[string]any{"name": "imgs", "connection_id": lake, "kind": "table", "source": map[string]any{"database": "x", "schema": "y", "table": "z"}}, 400)
	e.do("POST", o+"/datasets", ops, map[string]any{"name": "imgs", "connection_id": lake, "kind": "files", "source": map[string]any{"path": bucket + "/../x"}}, 400)
	id = m(e.do("POST", o+"/datasets", ops, map[string]any{"name": "imgs", "connection_id": lake, "kind": "files", "source": map[string]any{"path": bucket + "/images"}}, 201)["dataset"])["id"].(string)
	f1 := snap(ops, "")
	if f1["files"].(float64) != 2 || f1["bytes"].(float64) != 10 {
		t.Fatalf("file version: %v", f1)
	}
	put("sub/b.txt", "BRAVO")
	put("c.txt", "charlie")
	f2 := snap(ops, "")
	fd := m(e.do("GET", o+"/datasets/"+id+"/compare?from=1&to=2", ops, nil, 200)["diff"])
	if fmt.Sprint(fd["added"]) != "[c.txt]" || fmt.Sprint(fd["changed"]) != "[sub/b.txt]" || fd["removed"] != nil || f2["digest"] == f1["digest"] {
		t.Fatalf("file diff: %v", fd)
	}
	if strings.Contains(toJSON(e.do("GET", o+"/datasets/"+id, ops, nil, 200)), os.Getenv("AETHER_TEST_S3_SECRET")) {
		t.Fatal("the S3 secret leaked")
	}
}
