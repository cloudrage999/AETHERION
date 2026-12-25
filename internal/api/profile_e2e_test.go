package api_test

import (
	"os"
	"strings"
	"testing"
)

// TestCPUProfiles uploads a real `perf script` profile and a later folded-stack profile of the
// same name and reads the hottest functions, the stacks for a flame graph and the shift
// against the baseline (CAP-INT-076).
func TestCPUProfiles(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	repo := "https://github.com/acme/engine"
	sha1, sha2 := strings.Repeat("c3", 20), strings.Repeat("d4", 20)
	raw, err := os.ReadFile("../../pkg/profile/testdata/fib.perf-script.txt")
	if err != nil {
		t.Fatal(err)
	}
	up := func(sha, format string, body []byte, want int) map[string]any {
		return e.raw("POST", o+"/quality/profiles?repo="+repo+"&commit="+sha+"&name=solver&format="+format, tok, body, nil, want)
	}
	up(sha1, "", []byte("not a profile"), 400)
	up(sha1, "pprof", raw, 400)
	p1 := m(up(sha1, "", raw, 201)["profile"])
	top := p1["top_functions"].([]any)
	if p1["event"] != "task-clock" || m(top[0])["name"] != "spin" || p1["baseline_id"] != nil || p1["evidence_id"] == nil {
		t.Fatalf("first: %v", p1)
	}
	// A later commit where fib dominates: the shift is reported against the first profile.
	p2 := m(up(sha2, "folded", []byte("solver;main;fib 900\nsolver;main;spin 100\n"), 201)["profile"])
	ch := p2["changes"].([]any)
	if p2["baseline_id"] != p1["id"] || len(ch) < 2 || m(ch[0])["name"] != "fib" || m(ch[0])["delta_points"].(float64) < 50 {
		t.Fatalf("second: %v", p2)
	}
	full := e.do("GET", o+"/quality/profiles/"+p1["id"].(string), tok, nil, 200)
	if st := full["stacks"].([]any); len(st) == 0 || !strings.HasSuffix(m(st[0])["stack"].(string), ";main;spin") {
		t.Fatalf("stacks: %v", full["stacks"])
	}
	if items := e.do("GET", o+"/quality/profiles?repo="+repo, tok, nil, 200)["items"].([]any); len(items) != 2 || m(items[0])["stacks"] != nil {
		t.Fatalf("list: %v", items)
	}
}
