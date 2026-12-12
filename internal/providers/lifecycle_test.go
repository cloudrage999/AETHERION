package providers

import (
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/simulated"
)

type versioned struct {
	*simulated.Provider
	name, contract string
}

func (v versioned) Describe() provider.Capabilities {
	c := v.Provider.Describe()
	c.Name, c.ContractVersion = v.name, v.contract
	return c
}

// TestRegistryContract checks the registry refuses providers built for an incompatible
// contract and duplicate names (CAP-PRV-010), and that every first-party provider loads.
func TestRegistryContract(t *testing.T) {
	r := Default()
	if len(r.All()) < 30 {
		t.Fatalf("first-party providers: %d", len(r.All()))
	}
	major, _, _ := strings.Cut(provider.ContractVersion, ".")
	if err := r.Add(versioned{simulated.New(), "future", major + ".99"}); err == nil {
		t.Fatal("a newer minor contract must be refused")
	}
	if err := r.Add(versioned{simulated.New(), "other", "9.0"}); err == nil {
		t.Fatal("another major contract must be refused")
	}
	if err := r.Add(versioned{simulated.New(), "simulated", provider.ContractVersion}); err == nil {
		t.Fatal("a duplicate name must be refused")
	}
	if err := r.Add(versioned{simulated.New(), "older-minor", major + ".0"}); err != nil {
		t.Fatal(err)
	}
}
