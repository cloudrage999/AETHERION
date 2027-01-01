package audit

import (
	"testing"

	"github.com/aetherion/aetherion/pkg/auditexport"
)

// The offline export verifier must hash exactly like the audit log.
func TestExportHashCompatibility(t *testing.T) {
	p := map[string]any{"b": []any{1, "x"}, "a": map[string]any{"n": 1.5}}
	b, _ := canonicalPayload(p)
	if sum(b) != auditexport.PayloadHash(p) {
		t.Fatal("payload hash differs")
	}
}
