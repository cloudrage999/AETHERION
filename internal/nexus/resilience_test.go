package nexus

import (
	"reflect"
	"testing"
)

func TestCascadeAndDiff(t *testing.T) {
	r := &WhatIfResult{
		Failed: []AffectedEntity{{Name: "db"}},
		Affected: []AffectedEntity{
			{Name: "api", Depth: 1, Effect: "down"},
			{Name: "web", Depth: 2, Effect: "down"},
			{Name: "cache", Depth: 1, Effect: "at_risk"},
		},
	}
	got := Cascade(r)
	want := []Wave{
		{Step: 0, Down: []string{"db"}, Degraded: []string{}},
		{Step: 1, Down: []string{"api"}, Degraded: []string{"cache"}},
		{Step: 2, Down: []string{"web"}, Degraded: []string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cascade:\n got %+v\nwant %+v", got, want)
	}

	next := &WhatIfResult{Affected: []AffectedEntity{
		{Name: "api", Effect: "down"},
		{Name: "cache", Effect: "down"},
		{Name: "search", Effect: "degraded"},
	}}
	d := diffResults(r, next)
	wantD := []string{"cache: at_risk -> down", "search is now affected (degraded)", "web is no longer affected"}
	if !reflect.DeepEqual(d, wantD) {
		t.Fatalf("diff: %v", d)
	}
	if diffResults(r, r) != nil {
		t.Fatal("identical runs must not differ")
	}
}
