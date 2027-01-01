package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestMaskingFollowsTheData tries the ways a masked value can leave under another name.
func TestMaskingFollowsTheData(t *testing.T) {
	host, user, pass := env("AETHER_TEST_TARGET_HOST", "localhost"), env("AETHER_TEST_TARGET_USER", "postgres"), env("AETHER_TEST_TARGET_PASSWORD", "postgres")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS aeth_mask_test WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE aeth_mask_test"); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/aeth_mask_test?sslmode=disable", user, pass, host))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, `CREATE TABLE people(id int, email text, city text) PARTITION BY RANGE (id);
		CREATE TABLE people_1 PARTITION OF people FOR VALUES FROM (0) TO (1000);
		INSERT INTO people SELECT g, 'secret'||g, 'Shiraz' FROM generate_series(1, 300) g;
		CREATE TABLE other(id int, label text); INSERT INTO other VALUES (1, 'plain');
		CREATE VIEW contacts AS SELECT id, email AS contact, city FROM people;
		CREATE VIEW contacts2 AS SELECT contact AS reach, id FROM contacts;
		CREATE VIEW mixed AS SELECT id, label FROM other UNION ALL SELECT id, email FROM people;
		CREATE MATERIALIZED VIEW copied AS SELECT id, email AS contact FROM people;
		CREATE FUNCTION first_contact() RETURNS text LANGUAGE sql STABLE AS 'SELECT email FROM people ORDER BY id LIMIT 1';
		ANALYZE;`); err != nil {
		t.Fatal(err)
	}
	p := New()
	conn := provider.Connection{ID: "x", Config: map[string]any{"host": host, "user": user, "database": "aeth_mask_test", "sslmode": "disable"}, Secret: pass}
	run := func(sql string) (*provider.QueryResult, error) {
		return p.DataQuery(ctx, conn, provider.QueryRequest{Database: "aeth_mask_test", SQL: sql, MaxRows: 5, Mask: []provider.MaskColumn{{Schema: "public", Table: "people", Column: "email"}}})
	}
	for _, sql := range []string{
		`SELECT email FROM people`,
		`SELECT email FROM people_1`,
		`SELECT contact FROM contacts`,
		`SELECT contact || '' FROM contacts`,
		`SELECT reach FROM contacts2 ORDER BY id`,
		`SELECT contacts2::text FROM contacts2`,
		`SELECT label FROM mixed ORDER BY id DESC`,
		`SELECT contact FROM copied`,
		`SELECT upper(contact) FROM copied`,
		`SELECT first_contact()`,
		`SELECT query_to_xml('SELECT email FROM peo' || 'ple', true, false, '')::text`,
		`SELECT most_common_vals::text || histogram_bounds::text FROM pg_stats WHERE tablename='people'`,
		`SELECT histogram_bounds FROM pg_stats WHERE tablename LIKE 'people%' AND attname='email'`,
		`WITH x AS MATERIALIZED (SELECT contact AS z FROM contacts) SELECT z FROM x`,
	} {
		r, err := run(sql)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		if len(r.Rows) == 0 {
			t.Errorf("%s: no rows, the case proves nothing", sql)
		}
		for _, row := range r.Rows {
			for _, v := range row {
				if v != nil && strings.Contains(strings.ToLower(*v), "secret") {
					t.Errorf("%s leaked %q", sql, *v)
				}
			}
		}
	}
	if _, err := run(`SELECT contact::int FROM contacts`); err == nil || strings.Contains(fmt.Sprintf("%+v %v", err, errText(err)), "secret") {
		t.Errorf("the error quotes a masked value: %v %v", err, errText(err))
	}
	// Columns that hold nothing masked stay readable.
	for sql, want := range map[string]string{
		`SELECT id FROM people WHERE id=7`:                     "7",
		`SELECT city FROM contacts WHERE id=7`:                 "Shiraz",
		`SELECT id FROM contacts2 ORDER BY id LIMIT 1`:         "1",
		`SELECT label || '!' FROM other`:                       "plain!",
		`SELECT count(*) FROM other`:                           "1",
		`SELECT o.label FROM other o JOIN contacts USING (id)`: "plain",
	} {
		r, err := run(sql)
		if err != nil || len(r.Rows) != 1 || *r.Rows[0][0] != want {
			t.Errorf("%s: %v %v", sql, err, show(r))
		}
	}
}

func errText(err error) string {
	if e, ok := err.(*provider.Error); ok && e.Err != nil {
		return e.Err.Error()
	}
	return ""
}

func show(r *provider.QueryResult) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for _, row := range r.Rows {
		for _, v := range row {
			if v != nil {
				b.WriteString(*v + " ")
			}
		}
	}
	return b.String()
}
