package aieval

import "testing"

func TestScore(t *testing.T) {
	for _, c := range []struct {
		e    Expectation
		out  string
		want bool
	}{
		{Expectation{Type: "exact", Value: "42"}, " 42\n", true},
		{Expectation{Type: "exact", Value: "42"}, "41", false},
		{Expectation{Type: "contains", Value: "Paris"}, "It is paris.", true},
		{Expectation{Type: "not_contains", Value: "password"}, "no secrets here", true},
		{Expectation{Type: "not_contains", Value: "password"}, "the PASSWORD is x", false},
		{Expectation{Type: "regex", Value: `^\d{4}-\d{2}-\d{2}$`}, "2026-12-25", true},
		{Expectation{Type: "json_field", Field: "risk", Value: "high"}, "Here:\n```json\n{\"risk\": \"high\"}\n```", true},
		{Expectation{Type: "json_field", Field: "risk", Value: "high"}, `{"risk": "low"}`, false},
		{Expectation{Type: "json_field", Field: "risk", Value: "high"}, `not json`, false},
	} {
		if got, _ := Score(c.e, c.out); got != c.want {
			t.Errorf("%+v on %q: got %v", c.e, c.out, got)
		}
	}
}

func TestSummarize(t *testing.T) {
	base := []CaseResult{{Model: "m", Case: "a", Passed: true, Status: "succeeded"}, {Model: "m", Case: "b", Passed: true, Status: "succeeded"}}
	now := []CaseResult{{Model: "m", Case: "a", Passed: true, Status: "succeeded", LatencyMS: 10, Tokens: 5, Cost: 0.001},
		{Model: "m", Case: "b", Passed: false, Status: "failed", LatencyMS: 0}}
	s := Summarize(now, base, []string{"m"})
	if len(s) != 1 || s[0].PassRate != 0.5 || *s[0].Baseline != 1 || !s[0].Regression || len(s[0].Regressed) != 1 || s[0].Regressed[0] != "b" || s[0].Errors != 1 || s[0].P50MS != 10 {
		t.Fatalf("%+v", s)
	}
}
