package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveVectorCollections creates, verifies, discovers, queries and drops pgvector
// collections on a server with the extension (scripts/test-targets.sh pgvector).
func TestLiveVectorCollections(t *testing.T) {
	addr := providertest.Env(t, "AETHER_TEST_PGVECTOR", "scripts/test-targets.sh pgvector")
	h, port, _ := strings.Cut(addr, ":")
	var pn int
	fmt.Sscan(port, &pn)
	pass := providertest.Env(t, "AETHER_TEST_PGVECTOR_PASSWORD", "")
	conn := provider.Connection{ID: "vec", Config: map[string]any{"host": h, "port": pn, "user": "postgres", "database": "postgres", "sslmode": "disable", "discover_all_databases": false}, Secret: pass}
	p := New()
	ctx := context.Background()
	db, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, addr))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustExec(`DROP SCHEMA IF EXISTS rag CASCADE; DROP EXTENSION IF EXISTS vector; CREATE SCHEMA rag; CREATE TABLE rag.plain (id int)`)
	params := map[string]any{"database": "postgres", "schema": "rag", "name": "docs", "dimensions": 3, "metric": "cosine", "index": "hnsw"}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range params {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	providertest.Refused(t, p, conn, "postgres.create_vector_collection", with("dimensions", 0))
	providertest.Refused(t, p, conn, "postgres.create_vector_collection", with("metric", "dot"))
	providertest.Refused(t, p, conn, "postgres.create_vector_collection", with("schema", "missing"))
	providertest.Refused(t, p, conn, "postgres.create_vector_collection", with("name", "plain"))
	providertest.Refused(t, p, conn, "postgres.drop_vector_collection", map[string]any{"database": "postgres", "schema": "rag", "name": "plain"})

	pl, v := providertest.Cycle(t, p, conn, "postgres.create_vector_collection", params, provider.Verified)
	if !strings.Contains(strings.Join(pl.Statements, ";"), "CREATE EXTENSION IF NOT EXISTS vector") || len(v.Checks) != 4 {
		t.Fatalf("plan %v / verify %+v", pl.Statements, v.Checks)
	}
	if again := providertest.Plan(t, p, conn, "postgres.create_vector_collection", params); !again.Noop {
		t.Fatal("second create must be a no-op")
	}
	providertest.Refused(t, p, conn, "postgres.create_vector_collection", with("dimensions", 4))

	// Load, then query by cosine distance through the HNSW index.
	mustExec(`INSERT INTO rag.docs (id, content, embedding) SELECT 'd'||g, 'doc '||g, ('['||cos(g)||','||sin(g)||','||(g % 7)/7.0||']')::vector FROM generate_series(1, 2000) g`)
	mustExec(`INSERT INTO rag.docs (id, content, metadata, embedding) VALUES ('north', 'points north', '{"lang":"en"}', '[0,1,0]'), ('east', 'points east', '{"lang":"en"}', '[1,0,0]')`)
	var nearest string
	if err := db.QueryRow(ctx, `SELECT id FROM rag.docs WHERE metadata @> '{"lang":"en"}' ORDER BY embedding <=> '[0.1,0.9,0]' LIMIT 1`).Scan(&nearest); err != nil || nearest != "north" {
		t.Fatalf("nearest: %s %v", nearest, err)
	}
	tx, _ := db.Begin(ctx)
	_, _ = tx.Exec(ctx, "SET LOCAL enable_seqscan=off")
	var planText strings.Builder
	rows, err := tx.Query(ctx, `EXPLAIN SELECT id FROM rag.docs ORDER BY embedding <=> '[0.1,0.9,0]' LIMIT 5`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var l string
		_ = rows.Scan(&l)
		planText.WriteString(l + "\n")
	}
	rows.Close()
	_ = tx.Rollback(ctx)
	if !strings.Contains(planText.String(), "docs_embedding_idx") {
		t.Fatalf("the HNSW index is not used:\n%s", planText.String())
	}

	// An IVFFlat L2 collection next to it.
	ivf := with("name", "chunks", "dimensions", 8, "metric", "l2", "index", "ivfflat", "lists", 4)
	if pl, _ := providertest.Cycle(t, p, conn, "postgres.create_vector_collection", ivf, provider.Verified); len(pl.Warnings) == 0 || strings.Contains(strings.Join(pl.Statements, ";"), "CREATE EXTENSION") {
		t.Fatalf("ivfflat plan: %+v", pl)
	}

	obs, _ := providertest.Discover(t, p, conn)
	found := map[string]map[string]any{}
	for _, e := range obs.Entities {
		if e.Type == "postgres.vector_collection" {
			found[e.Name] = e.Attrs
		}
	}
	if found["rag.docs"]["metric"] != "cosine" || found["rag.docs"]["dimensions"] != "3" || found["rag.chunks"]["metric"] != "l2" || len(found) != 2 {
		t.Fatalf("discovered: %v", found)
	}

	dpl, _ := providertest.Cycle(t, p, conn, "postgres.drop_vector_collection", map[string]any{"database": "postgres", "schema": "rag", "name": "docs"}, provider.Verified)
	if est := dpl.Facts["estimated_rows_lost"]; est == nil {
		t.Fatalf("drop plan facts: %v", dpl.Facts)
	}
	mustExec(`DROP SCHEMA rag CASCADE`)
}
