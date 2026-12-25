package intent

import (
	"strings"
	"testing"
)

func TestPatterns(t *testing.T) {
	cl := "Create a staging environment named shop-staging from blueprint guarded-app version 1.0.0 for 2 days, bind platform to sim, input replicas=3 with a budget of 250 EUR enforced"
	m := envRe.FindStringSubmatch(cl)
	if m == nil || m[1] != "staging" || m[2] != "shop-staging" || m[3] != "guarded-app" || m[4] != "1.0.0" {
		t.Fatalf("environment: %q", m)
	}
	if b := budgetRe.FindStringSubmatch(cl); b == nil || b[1] != "250" || b[2] != "EUR" || b[3] == "" {
		t.Fatalf("budget: %q", b)
	}
	if tt := ttlRe.FindStringSubmatch(cl); tt == nil || tt[1] != "2" {
		t.Fatalf("ttl: %q", tt)
	}
	if bs := bindRe.FindAllStringSubmatch(cl, -1); len(bs) != 1 || bs[0][1] != "platform" || bs[0][2] != "sim" {
		t.Fatalf("bind: %q", bs)
	}
	parts := splitRe.Split("create a schema app in database main on pg. Then run postgres.create_index on pg with database=main schema=app table=t columns=a name=t_a; do a dance", -1)
	if len(parts) != 3 || !strings.HasPrefix(thenRe.ReplaceAllString(parts[1], ""), "run postgres.create_index") {
		t.Fatalf("split: %q", parts)
	}
	op := opRe.FindStringSubmatch(thenRe.ReplaceAllString(parts[1], ""))
	if op == nil || op[1] != "postgres.create_index" || op[2] != "pg" || len(kvRe.FindAllStringSubmatch(op[3], -1)) != 5 {
		t.Fatalf("op: %q", op)
	}
	if s := schemaRe.FindStringSubmatch(parts[0]); s == nil || s[1] != "app" || s[2] != "main" || s[3] != "pg" {
		t.Fatalf("schema: %q", s)
	}
	if scalar("3") != 3.0 || scalar("true") != true || scalar(`"a b"`) != "a b" {
		t.Fatal("scalar")
	}
}
