package catalog

import (
	"strings"
	"testing"
)

const sample = `schema_version: 1
domains:
  - code: KRN
    name: Kernel
    source: test
    capabilities:
      - id: CAP-KRN-001
        title: One
        mode: native
        phase: 1
        status: planned
        security: low
        airgap: full
`

func TestRepositoryCatalogIsValid(t *testing.T) {
	c, err := Load("../../catalog/capabilities.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(nil); err != nil {
		t.Fatal(err)
	}
	if c.Stats().Total < 500 {
		t.Fatalf("catalog unexpectedly small: %d", c.Stats().Total)
	}
}

func TestValidateRejectsStartedWithoutEvidence(t *testing.T) {
	c, err := Parse([]byte(strings.Replace(sample, "status: planned", "status: ga", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(nil); err == nil || !strings.Contains(err.Error(), "requires evidence") {
		t.Fatalf("expected evidence error, got %v", err)
	}
}

func TestValidateRejectsDuplicateAndMalformed(t *testing.T) {
	bad := sample + `      - id: CAP-KRN-001
        title: Dup
        mode: native
        phase: 1
        status: planned
        security: low
        airgap: full
      - id: CAP-XX-1
        title: Bad
        mode: magic
        phase: 99
        status: planned
        security: low
        airgap: full
`
	c, err := Parse([]byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	err = c.Validate(nil)
	for _, want := range []string{"duplicate id", "malformed id", "invalid mode", "out of range"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected %q in %v", want, err)
		}
	}
}

func TestRemovedDetectsDeletion(t *testing.T) {
	base, _ := Parse([]byte(sample))
	now, _ := Parse([]byte("schema_version: 1\ndomains: []\n"))
	if gone := now.Removed(base); len(gone) != 1 || gone[0] != "CAP-KRN-001" {
		t.Fatalf("got %v", gone)
	}
}

func TestMaturity(t *testing.T) {
	c := &Catalog{Domains: []Domain{
		{Code: "AAA", Name: "A", Capabilities: []Capability{{Status: "ga", Evidence: []string{"x"}}, {Status: "prototype"}, {Status: "planned"}, {Status: "not_applicable"}}},
		{Code: "BBB", Name: "B", Capabilities: []Capability{{Status: "planned"}}},
	}}
	ds, all := c.Maturity()
	if ds[0].Counted != 3 || ds[0].Score != 44 || ds[0].EvidencePct != 50 || ds[0].Level != "developing" {
		t.Fatalf("domain A: %+v", ds[0])
	}
	if ds[1].Score != 0 || ds[1].Level != "planned" {
		t.Fatalf("domain B: %+v", ds[1])
	}
	if all.Counted != 4 || all.Score != 33 || all.ByStatus["not_applicable"] != 1 {
		t.Fatalf("all: %+v", all)
	}
}

func TestStatusCannotExceedItsTests(t *testing.T) {
	c := &Catalog{Domains: []Domain{{Capabilities: []Capability{
		{ID: "native-ok", Mode: "native", Status: "ga"},
		{ID: "native-simulated", Mode: "native", Status: "beta"},
		{ID: "connected-platform", Mode: "connected", Status: "beta"},
		{ID: "connected-real", Mode: "connected", Status: "beta"},
		{ID: "missing", Mode: "native", Status: "beta"},
		{ID: "prototype", Mode: "connected", Status: "prototype"},
	}}}}
	errs := c.Overclaims(map[string]Verification{
		"native-ok": {Level: VerifiedPlatform}, "native-simulated": {Level: VerifiedSimulated},
		"connected-platform": {Level: VerifiedPlatform}, "connected-real": {Level: VerifiedReal, Systems: []string{"Kafka"}},
	})
	var got []string
	for _, e := range errs {
		got = append(got, strings.SplitN(e.Error(), ":", 2)[0])
	}
	if strings.Join(got, " ") != "native-simulated connected-platform missing" {
		t.Fatalf("overclaims: %v", errs)
	}
}

// The level is computed: writing it in the catalog by hand is refused.
func TestVerificationCannotBeTyped(t *testing.T) {
	if _, err := Parse([]byte(sample + "        verification: real\n")); err == nil {
		t.Fatal("a typed verification level was accepted")
	}
}
