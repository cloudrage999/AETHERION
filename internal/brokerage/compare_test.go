package brokerage

import (
	"strings"
	"testing"
	"time"
)

func f(v float64) *float64 { return &v }

func TestMonthlyCost(t *testing.T) {
	if got := MonthlyCost(Offering{Unit: "hour", Price: 2}, 3, 0); got != 4380 {
		t.Fatalf("hourly default 730h: %v", got)
	}
	if got := MonthlyCost(Offering{Unit: "hour", Price: 2}, 1, 100); got != 200 {
		t.Fatalf("hourly 100h: %v", got)
	}
	if got := MonthlyCost(Offering{Unit: "month", Price: 50}, 2, 0); got != 100 {
		t.Fatalf("monthly: %v", got)
	}
}

func TestCompare(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	offs := []Offering{
		{Status: "active", ID: "a", Name: "A", Unit: "month", Price: 100, Currency: "EUR", Residency: []string{"eu"}, SLAPercent: f(99.9), BenchmarkScore: f(50),
			OpenStandards: true, ExportFormats: []string{"csv"}, PriceSource: "contract", PriceAsOf: now},
		{Status: "active", ID: "b", Name: "B", Unit: "month", Price: 200, Currency: "EUR", Residency: []string{"eu"}, SLAPercent: f(99.99), BenchmarkScore: f(100),
			PriceSource: "manual", PriceAsOf: now.AddDate(0, 0, -90)},
		{Status: "active", ID: "c", Name: "C", Unit: "month", Price: 10, Currency: "EUR", Residency: []string{"us"}, PriceAsOf: now},
		{Status: "active", ID: "d", Name: "D", Unit: "month", Price: 10, Currency: "USD", Residency: []string{"eu"}, PriceAsOf: now},
	}
	c := Compare(offs, Requirements{Residency: "eu", Currency: "EUR"}, now, 30)
	rows := map[string]Row{}
	for _, r := range c.Rows {
		rows[r.Offering.ID] = r
	}
	if rows["c"].Eligible || rows["d"].Eligible {
		t.Fatalf("C (residency) and D (currency, never converted) must be ineligible: %+v %+v", rows["c"].Violations, rows["d"].Violations)
	}
	if !rows["a"].Eligible || !rows["b"].Eligible {
		t.Fatal("A and B are eligible")
	}
	if !strings.Contains(strings.Join(rows["b"].Warnings, " "), "days old") {
		t.Fatalf("stale price warning: %v", rows["b"].Warnings)
	}
	for _, r := range c.Rows {
		if r.Scores.Price > 100 || r.Scores.Price < 0 {
			t.Fatalf("price score out of range: %v", r.Scores)
		}
	}
	if rows["a"].Scores.Price != 100 || rows["b"].Scores.Price != 50 {
		t.Fatalf("price scores relative to cheapest eligible: %v %v", rows["a"].Scores, rows["b"].Scores)
	}
	if c.Recommended == nil || *c.Recommended != "a" {
		t.Fatalf("default weights favor A: %v", c.Recommended)
	}
	perf := Compare(offs, Requirements{Residency: "eu", Currency: "EUR", Weights: Weights{Performance: 1}}, now, 30)
	if *perf.Recommended != "b" {
		t.Fatalf("performance weighting favors B: %v", *perf.Recommended)
	}
}
