package dataexp

import (
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		sql, kind   string
		destructive bool
		err         string
	}{
		{"SELECT * FROM shop.customers", "read", false, ""},
		{"  select 1;  ", "read", false, ""},
		{"WITH x AS (SELECT 1) SELECT * FROM x", "read", false, ""},
		{"SELECT 'drop table x; delete from y' AS s", "read", false, ""},
		{"SELECT $$; DROP TABLE x$$", "read", false, ""},
		{"SELECT 1 -- ; drop table x\n", "read", false, ""},
		{"SELECT /* ; delete */ 2", "read", false, ""},
		{`SELECT "delete" FROM t`, "read", false, ""},
		{"EXPLAIN SELECT 1", "read", false, ""},
		{"EXPLAIN DELETE FROM t", "read", false, ""},
		{"EXPLAIN ANALYZE DELETE FROM t", "write", true, ""},
		{"EXPLAIN (ANALYZE, BUFFERS) UPDATE t SET a=1 WHERE id=2", "write", false, ""},
		{"SHOW server_version", "read", false, ""},
		{"VALUES (1),(2)", "read", false, ""},
		{"INSERT INTO t VALUES (1)", "write", false, ""},
		{"UPDATE t SET a=1 WHERE id=2", "write", false, ""},
		{"UPDATE t SET a=1", "write", true, ""},
		{"DELETE FROM t", "write", true, ""},
		{"delete from t where id=1", "write", false, ""},
		{"WITH d AS (DELETE FROM t RETURNING *) SELECT count(*) FROM d", "write", true, ""},
		{"WITH d AS (DELETE FROM t WHERE id=1 RETURNING *) SELECT * FROM d", "write", false, ""},
		{"SELECT * INTO copy FROM t", "ddl", false, ""},
		{"CREATE INDEX ON t(a)", "ddl", false, ""},
		{"DROP TABLE t", "ddl", true, ""},
		{"TRUNCATE t", "ddl", true, ""},
		{"ALTER TABLE t DROP COLUMN a", "ddl", true, ""},
		{"ALTER TABLE t ADD COLUMN a int", "ddl", false, ""},
		{"SELECT pg_terminate_backend(123)", "write", false, ""},
		{"SELECT 1; SELECT 2", "", false, "only one statement"},
		{"SELECT 1; COMMIT; DROP TABLE t", "", false, "only one statement"},
		{"BEGIN", "", false, "transaction control"},
		{"COMMIT", "", false, "transaction control"},
		{"SET statement_timeout = 0", "", false, "session settings"},
		{"COPY t TO PROGRAM 'x'", "", false, "COPY"},
		{"", "", false, "empty"},
		{"-- only a comment", "", false, "empty"},
		{"SELECT 'unterminated", "", false, "unterminated"},
		{"FOO BAR", "", false, "unsupported"},
	}
	for _, c := range cases {
		v, err := Classify(c.sql)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: want error %q, got %v", c.sql, c.err, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.sql, err)
			continue
		}
		if v.Kind != c.kind || v.Destructive != c.destructive {
			t.Errorf("%q: got kind=%s destructive=%v (%v), want %s %v", c.sql, v.Kind, v.Destructive, v.Warnings, c.kind, c.destructive)
		}
	}
}

func TestReferences(t *testing.T) {
	v, err := Classify(`SELECT email || '' FROM shop."Customers" c`)
	if err != nil {
		t.Fatal(err)
	}
	if !v.References("customers") || !v.References("shop") || v.References("orders") {
		t.Fatalf("references: %v", v.words)
	}
}

func TestAutoClass(t *testing.T) {
	for col, want := range map[string]string{"email": "email", "contact_email": "email", "phone_number": "phone", "ssn": "government_id",
		"password_hash": "credential", "first_name": "person_name", "name": "", "id": "", "created_at": "", "zip": "address", "ip_address": "network",
		"date_of_birth": "date_of_birth", "card_number": "financial", "emailed": ""} {
		if got := AutoClass(col); got != want {
			t.Errorf("%s: got %q want %q", col, got, want)
		}
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "-5": "-5", "-x": "'-x", "@a": "'@a", "abc": "abc", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
