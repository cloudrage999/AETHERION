// Command archlint enforces AETHERION's module boundaries (ADR-0002) and that every loop
// over query rows checks for an error at its end (rows.go).
//
// It runs `go list -json ./...` and checks direct imports and, for the
// execution-plane binary, transitive dependencies. It exits non-zero on any
// violation so CI fails fast.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

const mod = "github.com/aetherion/aetherion/"

type pkg struct {
	ImportPath string
	Imports    []string
	Deps       []string
}

// rule forbids packages matching From from importing packages matching To.
type rule struct {
	From, To   []string
	Transitive bool
	Why        string
}

var rules = []rule{
	{From: []string{"pkg/"}, To: []string{"internal/", "providers/", "cmd/"}, Why: "pkg/ is the public SDK and must stand alone"},
	{From: []string{"providers/"}, To: []string{"internal/", "cmd/"}, Why: "providers depend only on the public provider contract in pkg/provider"},
	{From: []string{"internal/platform/"}, To: []string{
		"internal/api", "internal/app", "internal/audit", "internal/authz", "internal/change", "internal/discovery",
		"internal/events", "internal/evidence", "internal/identity", "internal/inventory", "internal/jobs", "internal/nexus",
		"internal/secrets", "internal/tenancy", "internal/workflow", "internal/worker", "internal/providers", "internal/catalog", "internal/blueprint", "internal/environment", "internal/resource", "internal/reconcile", "internal/notify", "internal/access", "internal/finops", "internal/backup", "internal/migration", "internal/ops", "internal/compliance", "internal/dr", "internal/supplychain", "internal/delivery", "internal/quality", "internal/remote", "internal/federation", "internal/oracle", "internal/memory", "internal/devportal", "internal/dataexp", "internal/pm", "internal/extensions", "internal/ai", "internal/brokerage", "internal/transfer", "internal/policy",
	}, Why: "platform packages are infrastructure and must not know about domain modules"},
	{From: []string{"internal/worker", "cmd/aeth-worker"}, To: []string{
		"internal/platform/db", "internal/workflow", "internal/api", "internal/app", "internal/secrets", "internal/identity",
		"internal/audit", "internal/evidence", "internal/inventory", "internal/change", "internal/discovery", "internal/tenancy", "internal/blueprint", "internal/environment", "internal/resource", "internal/reconcile", "internal/notify", "internal/access", "internal/finops", "internal/backup", "internal/migration", "internal/ops", "internal/compliance", "internal/dr", "internal/supplychain", "internal/delivery", "internal/quality", "internal/remote", "internal/federation", "internal/oracle", "internal/memory", "internal/devportal", "internal/dataexp", "internal/pm", "internal/extensions", "internal/ai", "internal/brokerage", "internal/transfer", "internal/policy",
	}, Transitive: true, Why: "the execution plane has no database access and no control-plane state (ADR-0002, threat model T3)"},
	{From: []string{"internal/"}, To: []string{"internal/api", "internal/app"}, Why: "domain modules must not depend on the delivery layer"},
	{From: []string{"cmd/aeth"}, To: []string{"internal/"}, Why: "the CLI is a pure API client"},
	{From: []string{"internal/blueprint"}, To: []string{"internal/change", "internal/environment", "internal/discovery"}, Why: "blueprints are packages; installing them is the environment module's job"},
	{From: []string{"internal/resource"}, To: []string{"internal/environment", "internal/change", "internal/blueprint"}, Why: "resources are records and grants; environments consult them, not the other way round"},
	{From: []string{"internal/nexus", "internal/authz", "internal/audit", "internal/catalog"}, To: []string{"internal/change", "internal/discovery"}, Why: "core analysis and trust modules must not depend on orchestration modules"},
}

// exceptions are explicit, reviewed allowances: from -> to.
var exceptions = map[string]bool{
	"internal/app -> internal/api": true, // composition root wires the HTTP server
}

// match reports whether p equals a pattern or lies beneath it. Patterns that
// end in "/" match only sub-packages of that directory.
func match(p string, patterns []string) bool {
	for _, pat := range patterns {
		if strings.HasSuffix(pat, "/") {
			if strings.HasPrefix(p, pat) {
				return true
			}
			continue
		}
		if p == pat || strings.HasPrefix(p, pat+"/") {
			return true
		}
	}
	return false
}

func main() {
	cmd := exec.Command("go", "list", "-json", "./...")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "archlint: go list:", err)
		os.Exit(2)
	}
	dec := json.NewDecoder(&out)
	var pkgs []pkg
	for {
		var p pkg
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			fmt.Fprintln(os.Stderr, "archlint: decode:", err)
			os.Exit(2)
		}
		pkgs = append(pkgs, p)
	}
	violations, err := uncheckedRows("cmd", "internal", "pkg", "providers")
	if err != nil {
		fmt.Fprintln(os.Stderr, "archlint: source check:", err)
		os.Exit(2)
	}
	for _, p := range pkgs {
		from := strings.TrimPrefix(p.ImportPath, mod)
		for _, r := range rules {
			if !match(from, r.From) {
				continue
			}
			deps := p.Imports
			if r.Transitive {
				deps = p.Deps
			}
			for _, d := range deps {
				if !strings.HasPrefix(d, mod) {
					continue
				}
				to := strings.TrimPrefix(d, mod)
				if to == from || exceptions[from+" -> "+to] {
					continue
				}
				if match(to, r.To) {
					kind := "imports"
					if r.Transitive {
						kind = "depends on"
					}
					violations = append(violations, fmt.Sprintf("%s %s %s: %s", from, kind, to, r.Why))
				}
			}
		}
	}
	sort.Strings(violations)
	if len(violations) > 0 {
		fmt.Fprintf(os.Stderr, "archlint: %d violation(s):\n", len(violations))
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, "  -", v)
		}
		os.Exit(1)
	}
	fmt.Printf("archlint: %d packages, %d rules, no violations\n", len(pkgs), len(rules))
}
