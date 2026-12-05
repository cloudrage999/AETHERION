package memory

import "testing"

func TestDiff(t *testing.T) {
	a := map[string]any{"attrs": map[string]any{"image": "a:1", "tags": map[string]any{}}, "observed_state": map[string]any{"replicas": 1.0}, "name": "x"}
	b := map[string]any{"attrs": map[string]any{"image": "a:2", "tags": map[string]any{}}, "observed_state": map[string]any{"replicas": 1.0, "ready": true}, "name": "x"}
	d := Diff(a, b)
	if len(d) != 2 || d[0].Path != "attrs.image" || d[0].Before != "a:1" || d[0].After != "a:2" || d[1].Path != "observed_state.ready" || d[1].Before != nil {
		t.Fatalf("diff: %+v", d)
	}
	if len(Diff(a, a)) != 0 {
		t.Fatal("identical documents differ")
	}
}

func TestProductVersion(t *testing.T) {
	cases := []struct{ typ, v, prod, ver string }{
		{"postgres.server", "PostgreSQL 13.14 on x86_64-pc-linux-gnu", "postgresql", "13"},
		{"postgres.server", "16.4", "postgresql", "16"},
		{"postgres.server", "9.6.24", "postgresql", "9.6"},
		{"k8s.cluster", "1.31", "kubernetes", "1.31"},
		{"k8s.cluster", "v1.29.3+k3s1", "kubernetes", "1.29"},
		{"redis.server", "7.2", "", ""},
	}
	for _, c := range cases {
		p, v := productVersion(c.typ, map[string]any{"version": c.v})
		if p != c.prod || v != c.ver {
			t.Errorf("%s %q: got %s %s", c.typ, c.v, p, v)
		}
	}
}
