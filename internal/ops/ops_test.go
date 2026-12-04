package ops

import (
	"testing"
	"time"
)

func TestRotationAndOverrides(t *testing.T) {
	anchor := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	sc := &Schedule{ID: "s", Name: "primary", RotationHours: 24, HandoffAt: anchor, Participants: []string{"a", "b", "c"}}
	cases := []struct {
		at   time.Time
		want string
	}{
		{anchor, "a"}, {anchor.Add(23 * time.Hour), "a"}, {anchor.Add(24 * time.Hour), "b"}, {anchor.Add(72 * time.Hour), "a"},
		{anchor.Add(-time.Hour), "c"}, {anchor.Add(-25 * time.Hour), "b"},
	}
	for _, c := range cases {
		if got := whoAt(sc, c.at).UserID; got != c.want {
			t.Errorf("at %v: got %s want %s", c.at, got, c.want)
		}
	}
	sc.Overrides = []Override{{UserID: "z", StartsAt: anchor.Add(2 * time.Hour), EndsAt: anchor.Add(4 * time.Hour)}}
	oc := whoAt(sc, anchor.Add(time.Hour))
	if oc.UserID != "a" || !oc.Until.Equal(anchor.Add(2*time.Hour)) {
		t.Fatalf("before override: %+v", oc)
	}
	oc = whoAt(sc, anchor.Add(3*time.Hour))
	if oc.UserID != "z" || oc.Source != "override" || !oc.Until.Equal(anchor.Add(4*time.Hour)) {
		t.Fatalf("during override: %+v", oc)
	}
}

func TestMergeSpans(t *testing.T) {
	b := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := mergeSpans([]span{{b.Add(time.Hour), b.Add(3 * time.Hour)}, {b, b.Add(2 * time.Hour)}, {b.Add(5 * time.Hour), b.Add(6 * time.Hour)}})
	if len(m) != 2 || !m[0].b.Equal(b.Add(3*time.Hour)) {
		t.Fatalf("merge: %+v", m)
	}
}

func TestFingerprintAndMatching(t *testing.T) {
	a := Fingerprint("prom", "High latency", map[string]string{"b": "2", "a": "1"})
	b := Fingerprint("prom", "High latency", map[string]string{"a": "1", "b": "2"})
	if a != b || len(a) != 32 {
		t.Fatalf("fingerprint not stable: %s %s", a, b)
	}
	in := &AlertInput{Source: "prom", Severity: "high", Labels: map[string]string{"team": "db"}}
	if !(RuleMatch{MinSeverity: "warning", Labels: map[string]string{"team": "db"}}).matches(in, "") {
		t.Fatal("should match")
	}
	if (RuleMatch{MinSeverity: "critical"}).matches(in, "") || (RuleMatch{Source: "other"}).matches(in, "") || (RuleMatch{Service: "api"}).matches(in, "db") {
		t.Fatal("should not match")
	}
}

func TestFromAlertmanager(t *testing.T) {
	var p AlertmanagerPayload
	p.Alerts = append(p.Alerts, struct {
		Status      string            `json:"status"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
		Fingerprint string            `json:"fingerprint"`
	}{Status: "firing", Labels: map[string]string{"alertname": "PgDown", "severity": "page"}, Fingerprint: "abc"})
	out, err := FromAlertmanager(p)
	if err != nil || len(out) != 1 || out[0].Severity != "critical" || out[0].Title != "PgDown" || out[0].Fingerprint != "alertmanager:abc" {
		t.Fatalf("convert: %+v %v", out, err)
	}
	if _, err := FromAlertmanager(AlertmanagerPayload{}); err == nil {
		t.Fatal("empty payload must fail")
	}
}
