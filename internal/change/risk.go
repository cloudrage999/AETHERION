package change

import (
	"fmt"

	"github.com/aetherion/aetherion/pkg/provider"
)

// RiskRulesVersion identifies the transparent risk rules (bump on change).
const RiskRulesVersion = "aether.risk.v1"

var levels = []string{"low", "medium", "high", "critical"}

func levelIndex(l string) int {
	for i, x := range levels {
		if x == l {
			return i
		}
	}
	return 1
}

// RiskFactor explains one contribution to the risk level.
type RiskFactor struct {
	Factor string `json:"factor"`
	Effect int    `json:"effect"`
	Detail string `json:"detail"`
}

// Risk is a transparent, rule-based risk assessment (never an opaque model).
type Risk struct {
	Level        string       `json:"level"`
	Factors      []RiskFactor `json:"factors"`
	RulesVersion string       `json:"rules_version"`
	OutputLevel  string       `json:"output_level"`
}

// Assess computes risk from the operation declaration, plan, environment and impact size.
func Assess(op provider.OperationSpec, plan *provider.Plan, environment string, impactCount int, impactKnown bool) Risk {
	r := Risk{RulesVersion: RiskRulesVersion, OutputLevel: "deterministic"}
	idx := levelIndex(op.BaseRisk)
	r.Factors = append(r.Factors, RiskFactor{"base_operation_risk", 0, fmt.Sprintf("%s declares base risk %s", op.Name, op.BaseRisk)})
	if plan != nil && plan.Noop {
		r.Level = "low"
		r.Factors = append(r.Factors, RiskFactor{"noop_plan", -idx, "plan makes no change; only verification runs"})
		return r
	}
	bump := func(f string, n int, d string) { idx += n; r.Factors = append(r.Factors, RiskFactor{f, n, d}) }
	if environment == "production" {
		bump("production_environment", 1, "target environment is production")
	}
	if impactCount > 10 {
		bump("wide_blast_radius", 1, fmt.Sprintf("%d resources in the blast radius (>10)", impactCount))
	}
	if !impactKnown {
		bump("unknown_impact", 1, "target is not yet in the resource graph; run discovery to know the blast radius")
	}
	if plan != nil {
		if n, ok := plan.Facts["contained_objects"].(float64); ok && n > 0 && op.Destructive {
			bump("destroys_contained_objects", 1, fmt.Sprintf("plan deletes %d contained objects", int(n)))
		}
		if !plan.Exact {
			bump("approximate_plan", 1, "provider plan is approximate")
		}
	}
	if idx < 0 {
		idx = 0
	}
	if idx >= len(levels) {
		idx = len(levels) - 1
	}
	r.Level = levels[idx]
	return r
}
