package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/supplychain"
)

// TestSBOM builds the SBOM of this tree and checks that AETHERION's own SBOM parser (the one
// that ingests customer SBOMs) reads it: Go modules compiled into the binaries, the web
// console's runtime packages (not its dev tooling) and hashes from go.sum and the lockfile.
func TestSBOM(t *testing.T) {
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	g, err := goModules([]string{"./cmd/..."})
	if err != nil {
		t.Fatal(err)
	}
	n, err := npmPackages("web/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Build("v0.0.0-test", append(g, n...), time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	p, err := supplychain.ParseSBOM(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != "cyclonedx" && p.Format != "CycloneDX" {
		t.Fatalf("format %q", p.Format)
	}
	has := func(prefix string) bool {
		for _, c := range p.Components {
			if strings.HasPrefix(c.PURL, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"pkg:golang/github.com/cloudflare/circl@", "pkg:golang/github.com/jackc/pgx/v5@", "pkg:golang/stdlib@", "pkg:npm/react@", "pkg:npm/three@"} {
		if !has(want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, dev := range []string{"pkg:npm/vite@", "pkg:npm/typescript@", "pkg:npm/%40playwright/test@"} {
		if has(dev) {
			t.Errorf("dev package %s in the SBOM", dev)
		}
	}
	if !strings.Contains(string(raw), `"alg": "SHA-256"`) || !strings.Contains(string(raw), `"alg": "SHA-512"`) {
		t.Error("hashes missing")
	}
	again, _ := Build("v0.0.0-test", append(g, n...), time.Unix(0, 0))
	if string(again) != string(raw) {
		t.Error("not deterministic")
	}
}
