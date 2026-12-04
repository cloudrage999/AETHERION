package audit

import (
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/auditexport"
)

// The offline export verifier must hash exactly like the audit log.
func TestExportHashCompatibility(t *testing.T) {
	ts := time.Date(2026, 3, 1, 12, 0, 0, 123456000, time.UTC)
	if EntryHash(GenesisHash, 7, ts, "user:a", "user", "x.y", "t:1", "success", "abc") !=
		auditexport.EntryHash(GenesisHash, 7, ts, "user:a", "user", "x.y", "t:1", "success", "abc") {
		t.Fatal("entry hash differs")
	}
	p := map[string]any{"b": []any{1, "x"}, "a": map[string]any{"n": 1.5}}
	b, _ := canonicalPayload(p)
	if sum(b) != auditexport.PayloadHash(p) {
		t.Fatal("payload hash differs")
	}
}
