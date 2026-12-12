package provider

import (
	"strings"
	"testing"
)

func TestCompatible(t *testing.T) {
	major, _, _ := strings.Cut(ContractVersion, ".")
	for v, ok := range map[string]bool{ContractVersion: true, major + ".0": true, major + ".99": false, "0.9": false, "9.0": false, "x": false} {
		if err := Compatible(v); (err == nil) != ok {
			t.Errorf("Compatible(%q) = %v, want ok=%v", v, err, ok)
		}
	}
}

func TestDeprecationWarnings(t *testing.T) {
	c := Capabilities{Name: "old"}
	op := OperationSpec{Name: "old.thing"}
	if w := DeprecationWarnings(c, op); len(w) != 0 {
		t.Fatal(w)
	}
	op.Deprecated = &Deprecation{Since: "1.2.0", RemovedIn: "2.0.0", Replacement: "old.better", Note: "it ignores timeouts"}
	c.Deprecated = &Deprecation{Since: "1.3.0", Note: "superseded"}
	w := DeprecationWarnings(c, op)
	if len(w) != 2 || !strings.Contains(w[1], "removed in 2.0.0; use old.better instead: it ignores timeouts") || !strings.Contains(w[0], "provider old") {
		t.Fatal(w)
	}
}
