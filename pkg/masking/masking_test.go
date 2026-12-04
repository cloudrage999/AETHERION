package masking

import (
	"strings"
	"testing"
)

func q(s string) string { return `"` + s + `"` }

var cols = []Column{
	{Name: "id", DataType: "bigint"},
	{Name: "email", DataType: "text"},
	{Name: "full_name", DataType: "character varying", Nullable: true},
	{Name: "phone", DataType: "text", Nullable: true},
	{Name: "total", DataType: "numeric", Nullable: true},
}

func TestParseRules(t *testing.T) {
	r, err := ParseRules([]string{"id:keep", " email : email "})
	if err != nil || r["email"] != Email || r["id"] != Keep {
		t.Fatalf("parse: %v %v", r, err)
	}
	for _, bad := range [][]string{{"id"}, {"ID:keep"}, {"id:scramble"}, {"id:keep", "id:null"}} {
		if _, err := ParseRules(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}

func TestBuildDenyByDefault(t *testing.T) {
	_, err := Build(cols, map[string]string{"id": Keep}, "s", q)
	if err == nil || !strings.Contains(err.Error(), "email has no masking rule") {
		t.Fatalf("unmasked columns must be refused: %v", err)
	}
	_, err = Build(cols, map[string]string{"id": Keep, "email": Keep, "full_name": Null, "phone": Partial, "total": Zero}, "s", q)
	if err == nil || !strings.Contains(err.Error(), "looks like personal data") {
		t.Fatalf("keeping PII without override must be refused: %v", err)
	}
	_, err = Build(cols, map[string]string{"id": Hash, "email": Email, "full_name": FakeName, "phone": Null, "total": Zero, "ghost": Keep}, "s", q)
	if err == nil || !strings.Contains(err.Error(), "id (bigint): rule hash needs a text column") || !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("type and unknown-column checks: %v", err)
	}
	if _, err := Build(cols, map[string]string{"id": Keep, "email": Null}, "s", q); err == nil || !strings.Contains(err.Error(), "NOT NULL") {
		t.Fatalf("null on NOT NULL column must be refused: %v", err)
	}
	if _, err := Build(cols, map[string]string{"id": Keep}, "x';drop", q); err == nil {
		t.Fatal("unsafe salt must be refused")
	}
}

func TestBuildExpressions(t *testing.T) {
	p, err := Build(cols, map[string]string{"id": Keep, "email": Email, "full_name": FakeName, "phone": Partial, "total": Zero}, "env1", q)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Columns, ",") != "id,email,full_name,phone,total" || len(p.Masked) != 4 || len(p.Kept) != 1 {
		t.Fatalf("plan: %+v", p)
	}
	if p.Exprs[0] != `"id"` || !strings.Contains(p.Exprs[1], "@example.invalid") || !strings.Contains(p.Exprs[1], "'env1'") || !strings.Contains(p.Exprs[3], "right(\"phone\", 4)") {
		t.Fatalf("exprs: %v", p.Exprs)
	}
	p, err = Build(cols[:2], map[string]string{"id": Keep, "email": KeepPII}, "", q)
	if err != nil || len(p.Warnings) != 1 {
		t.Fatalf("keep! must be allowed with a warning: %v %v", p, err)
	}
}

func TestLooksPersonal(t *testing.T) {
	for _, n := range []string{"email", "customer_email", "first_name", "phone", "ip_address", "card_number"} {
		if !LooksPersonal(n) {
			t.Errorf("%s should look personal", n)
		}
	}
	for _, n := range []string{"id", "total", "created_at", "status", "renamed"} {
		if LooksPersonal(n) {
			t.Errorf("%s should not look personal", n)
		}
	}
}
