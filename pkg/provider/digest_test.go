package provider

import "testing"

func TestPlanDigest(t *testing.T) {
	a := Plan{Exact: true, TargetRef: "t", Statements: []string{"s1", "s2"}, Changes: []PlannedChange{{Action: "update", ProviderRef: "a", Detail: "1 -> 2"}, {Action: "create", ProviderRef: "b"}}}
	b := a
	b.Statements = []string{"s2", "s1"}
	b.Changes = []PlannedChange{a.Changes[1], a.Changes[0]}
	b.Warnings, b.Facts = []string{"w"}, map[string]any{"x": 1}
	if a.Digest() != b.Digest() {
		t.Fatal("order, warnings and facts must not change the digest")
	}
	if a.Statements[0] != "s1" || b.Changes[0].ProviderRef != "b" {
		t.Fatal("Digest must not reorder the plan")
	}
	for name, mut := range map[string]func(*Plan){
		"detail": func(p *Plan) {
			p.Changes = []PlannedChange{{Action: "update", ProviderRef: "a", Detail: "9 -> 2"}, a.Changes[1]}
		},
		"statement": func(p *Plan) { p.Statements = []string{"s1"} },
		"target":    func(p *Plan) { p.TargetRef = "u" },
		"noop":      func(p *Plan) { p.Noop = true },
		"exact":     func(p *Plan) { p.Exact = false },
	} {
		c := a
		mut(&c)
		if c.Digest() == a.Digest() {
			t.Errorf("a different %s must change the digest", name)
		}
	}
}
