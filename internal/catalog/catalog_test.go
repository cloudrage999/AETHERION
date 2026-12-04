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
