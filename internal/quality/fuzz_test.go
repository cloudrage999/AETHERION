package quality

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fuzzGoModule writes a small module with a length-prefix bug and its fuzz target.
func fuzzGoModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ver, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		t.Skip("SKIPPED: go toolchain not available")
	}
	v := strings.TrimPrefix(strings.TrimSpace(string(ver)), "go")
	if p := strings.Split(v, "."); len(p) >= 2 {
		v = p[0] + "." + p[1]
	}
	files := map[string]string{
		"go.mod": "module example.test/fz\n\ngo " + v + "\n",
		"parse.go": `package fz

// Header reads a length-prefixed header; it trusts the length byte.
func Header(b []byte) []byte {
	if len(b) < 2 || b[0] != 'H' {
		return nil
	}
	out := make([]byte, int(b[1]))
	for i := range out {
		out[i] = b[2+i]
	}
	return out
}
`,
		"parse_test.go": `package fz

import "testing"

func FuzzHeader(f *testing.F) {
	f.Add([]byte("H\x01a"))
	f.Fuzz(func(t *testing.T, b []byte) { Header(b) })
}
`}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// RunGoFuzz runs real Go native fuzzing and returns its output.
func runGoFuzz(t *testing.T, dir string) []byte {
	t.Helper()
	cmd := exec.Command("go", "test", "-fuzz=FuzzHeader", "-fuzztime=60s", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod")
	out, _ := cmd.CombinedOutput()
	return out
}

// TestLiveFuzzers runs real Go fuzzing and a real libFuzzer binary, and parses their output.
func TestLiveFuzzers(t *testing.T) {
	dir := fuzzGoModule(t)
	out := runGoFuzz(t, dir)
	p, err := Parse("fuzz", "", "", out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if p.Format != "go-fuzz" || len(p.Findings) != 1 {
		t.Fatalf("go fuzz: %+v\n%s", p, out)
	}
	f := p.Findings[0]
	var props map[string]any
	_ = json.Unmarshal(f.Properties, &props)
	if f.RuleID != "go-fuzz/panic" || f.Severity != "high" || f.Category != "fuzzing" || !strings.HasSuffix(f.File, "parse.go") || f.Line != 10 ||
		!strings.Contains(f.Message, "index out of range") || !strings.Contains(f.Message, "fz.Header") || !strings.HasPrefix(props["reproducer"].(string), "testdata/fuzz/FuzzHeader/") {
		t.Fatalf("go fuzz finding: %+v %v\n%s", f, props, out)
	}
	if _, err := os.Stat(filepath.Join(dir, props["reproducer"].(string))); err != nil {
		t.Fatalf("reproducer not written: %v", err)
	}
	// The same bug found again from another input keeps its fingerprint.
	_ = os.RemoveAll(filepath.Join(dir, "testdata"))
	again, _ := Parse("go-fuzz", "", "", runGoFuzz(t, dir))
	if len(again.Findings) != 1 || again.Findings[0].Fingerprint != f.Fingerprint {
		t.Fatalf("fingerprint not stable: %+v vs %s", again.Findings, f.Fingerprint)
	}
	// After the fix the run is clean.
	fixed := strings.Replace(mustRead(t, filepath.Join(dir, "parse.go")), "if len(b) < 2 || b[0] != 'H' {", "if len(b) < 2 || b[0] != 'H' || len(b)-2 < int(b[1]) {", 1)
	_ = os.WriteFile(filepath.Join(dir, "parse.go"), []byte(fixed), 0o644)
	_ = os.RemoveAll(filepath.Join(dir, "testdata"))
	cmd := exec.Command("go", "test", "-fuzz=FuzzHeader", "-fuzztime=3s", ".")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOTOOLCHAIN=local")
	clean, _ := cmd.CombinedOutput()
	if c, err := Parse("fuzz", "", "", clean); err != nil || len(c.Findings) != 0 || c.Format != "go-fuzz" {
		t.Fatalf("clean run: %+v %v\n%s", c, err, clean)
	}
	if _, err := Parse("libfuzzer", "", "", out); err == nil {
		t.Fatal("go output accepted as libfuzzer")
	}
	if _, err := Parse("fuzz", "", "", []byte("PASS\nok  example 0.1s\n")); err == nil {
		t.Fatal("plain test output accepted as fuzzing output")
	}

	// libFuzzer with AddressSanitizer.
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("SKIPPED (libFuzzer part): clang not installed")
	}
	cdir := t.TempDir()
	src := `#include <stdint.h>
#include <stddef.h>
#include <string.h>
static int header(const uint8_t *b, size_t len) {
  if (len < 2 || b[0] != 'H') return 0;
  uint8_t out[16];
  memcpy(out, b + 2, b[1]);
  return out[0];
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { header(data, size); return 0; }
`
	_ = os.WriteFile(filepath.Join(cdir, "header.c"), []byte(src), 0o644)
	build := exec.Command("clang", "-g", "-O0", "-fsanitize=fuzzer,address", "header.c", "-o", "header_fuzz")
	build.Dir = cdir
	if b, err := build.CombinedOutput(); err != nil {
		t.Skipf("SKIPPED (libFuzzer part): clang cannot build fuzzers here (libclang-rt missing?): %s", b)
	}
	run := exec.Command("./header_fuzz", "-max_total_time=120", "-seed=1")
	run.Dir = cdir
	lout, _ := run.CombinedOutput()
	lp, err := Parse("fuzz", "", "", lout)
	if err != nil || lp.Format != "libfuzzer" || len(lp.Findings) != 1 {
		t.Fatalf("libfuzzer: %+v %v\n%s", lp, err, lout)
	}
	lf := lp.Findings[0]
	_ = json.Unmarshal(lf.Properties, &props)
	if !strings.HasPrefix(lf.RuleID, "libfuzzer/addresssanitizer/") || !strings.HasSuffix(lf.File, "header.c") || lf.Line != 7 || !strings.Contains(lf.Message, "in header") ||
		!strings.Contains(props["reproducer"].(string), "crash-") || lf.Category != "fuzzing" {
		t.Fatalf("libfuzzer finding: %+v %v", lf, props)
	}
	// The crashing input is not kept in the stored report.
	red := string(RedactFuzzInput(lout))
	if !strings.Contains(string(lout), "Base64: ") || strings.Contains(red, "0x48,") || !strings.Contains(red, "Base64: [redacted]") || !strings.Contains(red, "Test unit written to") {
		t.Fatalf("redaction:\n%s", red)
	}
	t.Logf("go fuzz: %s; libFuzzer: %s", f.Message, lf.Message)
}

func mustRead(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
