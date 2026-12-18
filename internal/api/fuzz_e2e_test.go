package api_test

// End-to-end test of fuzzing results (CAP-CQS-015): real Go native fuzzing finds a bug, its
// output is uploaded to code quality as a fuzzing scan, the quality gate blocks the commit, and
// a clean fuzzing run of the fixed code passes it.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFuzzing(t *testing.T) {
	ver, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		t.Skip("SKIPPED: go toolchain not available")
	}
	v := strings.Split(strings.TrimPrefix(strings.TrimSpace(string(ver)), "go"), ".")
	dir := t.TempDir()
	parse := "package fz\n\nfunc Header(b []byte) []byte {\n\tif len(b) < 2 || b[0] != 'H' {\n\t\treturn nil\n\t}\n\tout := make([]byte, int(b[1]))\n\tfor i := range out {\n\t\tout[i] = b[2+i]\n\t}\n\treturn out\n}\n"
	for n, c := range map[string]string{"go.mod": "module example.test/fz\n\ngo " + v[0] + "." + v[1] + "\n", "parse.go": parse,
		"parse_test.go": "package fz\n\nimport \"testing\"\n\nfunc FuzzHeader(f *testing.F) {\n\tf.Add([]byte(\"H\\x01a\"))\n\tf.Fuzz(func(t *testing.T, b []byte) { Header(b) })\n}\n"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644)
	}
	fuzz := func(d string) []byte {
		cmd := exec.Command("go", "test", "-fuzz=FuzzHeader", "-fuzztime="+d, ".")
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOTOOLCHAIN=local")
		out, _ := cmd.CombinedOutput()
		return out
	}

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	repo := "https://github.com/acme/parser"
	sha1, sha2 := strings.Repeat("f1", 20), strings.Repeat("f2", 20)
	q := func(sha string) string { return o + "/quality/scans?repo=" + repo + "&commit=" + sha + "&format=fuzz" }

	e.do("PUT", o+"/quality/gate", tok, map[string]any{"block_severity": "high", "block_categories": []string{"fuzzing"}, "required_categories": []string{"fuzzing"}}, 200)
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha1, tok, nil, 200); ev["passed"] != false || !strings.Contains(toJSON(ev), "no scan for: fuzzing") {
		t.Fatalf("a commit without fuzzing must fail: %s", toJSON(ev))
	}
	out := fuzz("60s")
	sc := m(e.raw("POST", q(sha1), tok, out, nil, 201)["scan"])
	if sc["tool"] != "go-fuzz" || sc["category"] != "fuzzing" || sc["findings"].(float64) != 1 {
		t.Fatalf("scan: %v\n%s", sc, out)
	}
	fs := e.do("GET", o+"/quality/findings?repo="+repo+"&commit="+sha1, tok, nil, 200)["items"].([]any)
	if len(fs) != 1 || !strings.Contains(toJSON(fs[0]), "index out of range") || !strings.Contains(toJSON(fs[0]), "testdata/fuzz/FuzzHeader/") {
		t.Fatalf("findings: %s", toJSON(fs))
	}
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha1, tok, nil, 200); ev["passed"] != false || !strings.Contains(toJSON(ev), "1 open finding(s) at or above high") {
		t.Fatalf("a fuzzing crash must fail the gate: %s", toJSON(ev))
	}
	e.raw("POST", q(sha1), tok, []byte("PASS\nok  example.test/fz 0.1s\n"), nil, 400)

	// Fixed code, clean fuzzing run.
	_ = os.WriteFile(filepath.Join(dir, "parse.go"), []byte(strings.Replace(parse, "b[0] != 'H' {", "b[0] != 'H' || len(b)-2 < int(b[1]) {", 1)), 0o644)
	_ = os.RemoveAll(filepath.Join(dir, "testdata"))
	clean := m(e.raw("POST", q(sha2), tok, fuzz("3s"), nil, 201)["scan"])
	if clean["findings"].(float64) != 0 || clean["category"] != "fuzzing" {
		t.Fatalf("clean scan: %v", clean)
	}
	if ev := e.do("GET", o+"/quality/evaluate?repo="+repo+"&commit="+sha2, tok, nil, 200); ev["passed"] != true {
		t.Fatalf("a clean fuzzing run must pass: %s", toJSON(ev))
	}
}
