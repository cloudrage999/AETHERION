package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// buildLabeler compiles the example extension to WASI.
func buildLabeler(t *testing.T, ldflags string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "labeler.wasm")
	cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", out, "github.com/aetherion/aetherion/examples/extensions/labeler")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRun(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a wasm module")
	}
	ctx := context.Background()
	mod := buildLabeler(t, "")
	d := Digest(mod)
	rt := New()
	defer rt.Close(ctx)
	lim := Limits{MemoryMB: 64, Timeout: 5 * time.Second, OutputMax: 64 << 10}

	res, err := rt.Run(ctx, d, mod, []byte(`{"trigger":"manual","extension":{"name":"acme/labeler","version":"1.0.0"},"config":{"prefix":"x-"},"payload":{"b":1,"a":2}}`), lim)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("run: %v %+v", err, res)
	}
	var out struct {
		Labels []string `json:"labels"`
	}
	if err := json.Unmarshal(res.Stdout, &out); err != nil || strings.Join(out.Labels, ",") != "x-key:a,x-key:b" {
		t.Fatalf("output %s", res.Stdout)
	}
	if !strings.Contains(string(res.Stderr), "labeled 2") {
		t.Fatalf("stderr %q", res.Stderr)
	}
	// Second run hits the compiled-module cache and is much faster.
	res2, err := rt.Run(ctx, d, mod, []byte(`{"payload":{}}`), lim)
	if err != nil || res2.ExitCode != 0 {
		t.Fatalf("cached run: %v", err)
	}

	// A wrong digest refuses to run.
	if _, err := rt.Run(ctx, strings.Repeat("0", 64), mod, nil, lim); !errors.Is(err, ErrDigest) {
		t.Fatalf("digest: %v", err)
	}
	// Errors exit 1 and keep stderr.
	res, err = rt.Run(ctx, d, mod, []byte(`{"payload":[1]}`), lim)
	if err != nil || res.ExitCode != 1 || !strings.Contains(string(res.Stderr), "must be a JSON object") {
		t.Fatalf("failure: %v %+v", err, res)
	}
	// Infinite loops stop at the time limit.
	start := time.Now()
	_, err = rt.Run(ctx, d, mod, []byte(`{"payload":{"spin":true}}`), Limits{MemoryMB: 64, Timeout: 500 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout: %v after %s", err, time.Since(start))
	}
	// Memory beyond the limit traps (Go reports out of memory and exits non-zero).
	res, err = rt.Run(ctx, d, mod, []byte(`{"payload":{"allocate_mb":200}}`), Limits{MemoryMB: 64, Timeout: 5 * time.Second})
	if err == nil && res.ExitCode == 0 {
		t.Fatalf("allocation beyond the memory limit succeeded")
	}
	// ...while the same allocation fits a larger limit.
	res, err = rt.Run(ctx, d, mod, []byte(`{"payload":{"allocate_mb":20}}`), Limits{MemoryMB: 128, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("allocation within limit: %v %+v stderr=%s", err, res, res.Stderr)
	}
	// Output beyond the cap fails.
	if _, err := rt.Run(ctx, d, mod, []byte(`{"payload":{"a":1}}`), Limits{MemoryMB: 64, OutputMax: 10}); !errors.Is(err, ErrOutput) {
		t.Fatalf("output cap: %v", err)
	}
	// Not WASM.
	if _, err := rt.Run(ctx, d, []byte("#!/bin/sh\necho hi"), nil, lim); !errors.Is(err, ErrNotWASM) {
		t.Fatalf("not wasm: %v", err)
	}
	// A broken build exits 1.
	bad := buildLabeler(t, "-X main.broken=yes")
	res, err = rt.Run(ctx, Digest(bad), bad, []byte(`{"payload":{}}`), lim)
	if err != nil || res.ExitCode != 1 {
		t.Fatalf("broken: %v %+v", err, res)
	}
}

// TestNoHostAccess runs a module that tries to open a file and read the environment.
func TestNoHostAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a wasm module")
	}
	dir := t.TempDir()
	src := `package main
import ("fmt";"os";"net")
func main() {
	_, ferr := os.ReadFile("/etc/passwd")
	_, derr := os.ReadDir("/")
	_, nerr := net.Dial("tcp", "127.0.0.1:5432")
	fmt.Printf("{\"file\":%q,\"dir\":%q,\"net\":%q,\"env\":%d}\n", errs(ferr), errs(derr), errs(nerr), len(os.Environ()))
}
func errs(e error) string { if e == nil { return "" }; return "denied" }
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module probe\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", "probe.wasm", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "GOFLAGS=-mod=mod")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	mod, _ := os.ReadFile(filepath.Join(dir, "probe.wasm"))
	rt := New()
	defer rt.Close(context.Background())
	res, err := rt.Run(context.Background(), Digest(mod), mod, nil, Limits{MemoryMB: 64, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got != `{"file":"denied","dir":"denied","net":"denied","env":0}` {
		t.Fatalf("host access: %s", got)
	}
}
