package providers

import (
	"fmt"
	"slices"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Check is one conformance check of a provider's declaration.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Scorecard grades how completely and honestly a provider declares what it does.
type Scorecard struct {
	Provider  string  `json:"provider"`
	Simulated bool    `json:"simulated"`
	Score     int     `json:"score"` // 0-100, share of checks passed
	Checks    []Check `json:"checks"`
}

// Score checks a provider declaration against the contract's expectations. knownIDs is the set
// of capability ids in the catalog (nil skips that check).
func Score(c provider.Capabilities, knownIDs map[string]bool) Scorecard {
	sc := Scorecard{Provider: c.Name, Simulated: c.Simulated, Checks: []Check{}}
	add := func(name string, ok bool, detail string) {
		sc.Checks = append(sc.Checks, Check{Name: name, Passed: ok, Detail: detail})
	}
	add("contract_version", c.ContractVersion != "", "declares the provider contract version it implements")
	add("tested_versions", c.Simulated || len(c.TestedVersions) > 0, fmt.Sprintf("lists the system versions it was tested against (%d)", len(c.TestedVersions)))
	add("discovery", c.Discover != provider.Unsupported && c.Discover != "", "supports discovery: "+string(c.Discover))
	var noRollback, lowRiskDestructive, limitsUndocumented []string
	for _, o := range c.Operations {
		if o.Rollback == "" {
			noRollback = append(noRollback, o.Name)
		}
		if o.Destructive && (o.BaseRisk == "low" || o.BaseRisk == "") {
			lowRiskDestructive = append(lowRiskDestructive, o.Name)
		}
		if o.Support == provider.SupportedWithLimits && len(o.Limitations) == 0 {
			limitsUndocumented = append(limitsUndocumented, o.Name)
		}
	}
	add("rollback_declared", len(noRollback) == 0, detailList("every operation says whether and how it can be undone", noRollback))
	add("destructive_risk", len(lowRiskDestructive) == 0, detailList("destructive operations carry at least medium base risk", lowRiskDestructive))
	add("limits_documented", len(limitsUndocumented) == 0, detailList("operations supported with limits document the limits", limitsUndocumented))
	if knownIDs != nil {
		var unknown []string
		for _, id := range c.CatalogIDs {
			if !knownIDs[id] {
				unknown = append(unknown, id)
			}
		}
		add("catalog_ids", len(c.CatalogIDs) > 0 && len(unknown) == 0, detailList(fmt.Sprintf("maps to %d catalog capabilities that exist", len(c.CatalogIDs)), unknown))
	}
	add("backup_declared", c.Backup != nil, "declares backup support, even if unsupported")
	add("config_documented", !slices.ContainsFunc(c.Config, func(p provider.ParamSpec) bool { return p.Description == "" && p.Default == nil && p.Required }), "required configuration fields are described")
	passed := 0
	for _, ch := range sc.Checks {
		if ch.Passed {
			passed++
		}
	}
	sc.Score = passed * 100 / len(sc.Checks)
	return sc
}

func detailList(base string, bad []string) string {
	if len(bad) == 0 {
		return base
	}
	return fmt.Sprintf("%s; failing: %v", base, bad)
}
