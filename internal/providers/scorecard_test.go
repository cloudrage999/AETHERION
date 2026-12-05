package providers

import (
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestScoreDefaultProviders(t *testing.T) {
	r := Default()
	for _, c := range r.All() {
		sc := Score(c, nil)
		if sc.Score == 0 || len(sc.Checks) < 8 {
			t.Errorf("%s: %+v", c.Name, sc)
		}
	}
	bad := provider.Capabilities{Name: "x", Discover: provider.Unsupported, Operations: []provider.OperationSpec{{Name: "drop", Destructive: true, BaseRisk: "low", Support: provider.SupportedWithLimits}}, CatalogIDs: []string{"CAP-NOP-001"}}
	sc := Score(bad, map[string]bool{"CAP-INV-001": true})
	failed := map[string]bool{}
	for _, ch := range sc.Checks {
		if !ch.Passed {
			failed[ch.Name] = true
		}
	}
	for _, n := range []string{"contract_version", "tested_versions", "discovery", "rollback_declared", "destructive_risk", "limits_documented", "catalog_ids", "backup_declared"} {
		if !failed[n] {
			t.Errorf("%s should fail: %+v", n, sc.Checks)
		}
	}
	if sc.Score >= 20 {
		t.Errorf("score %d", sc.Score)
	}
}
