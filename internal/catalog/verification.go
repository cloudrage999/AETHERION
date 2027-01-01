package catalog

import (
	"encoding/json"
	"fmt"
)

// Verification levels, weakest first: the strongest thing any of a capability's evidence tests
// exercises. They are computed from the tests' source (internal/catalog/assess), never typed.
const (
	VerifiedNone      = "none"      // no runnable test among the evidence
	VerifiedUnit      = "unit"      // logic alone, in process
	VerifiedSimulated = "simulated" // the running platform, but the system it manages is a stand-in
	VerifiedPlatform  = "platform"  // the running platform on a real PostgreSQL; no outside system involved
	VerifiedReal      = "real"      // a real instance of an outside system
)

// VerificationLevels lists the levels, weakest first.
var VerificationLevels = []string{VerifiedNone, VerifiedUnit, VerifiedSimulated, VerifiedPlatform, VerifiedReal}

// Verification is what the evidence tests of one capability exercise.
type Verification struct {
	Level string `json:"level"`
	// Systems are the real outside systems the tests run against.
	Systems []string `json:"systems,omitempty"`
}

// External reports whether the capability works with a system outside AETHERION, so that a test
// of the platform alone does not show that it works.
func (c Capability) External() bool {
	return c.Mode == "connected" || c.Mode == "managed" || len(c.Providers) > 0
}

// Ceiling is the highest status the verification allows. The status itself stays a human claim
// (docs/adr ADR-0013); the ceiling only stops it from saying more than the tests do.
func (c Capability) Ceiling(v Verification) string {
	switch {
	case v.Level == VerifiedReal, v.Level == VerifiedPlatform && !c.External():
		return "ga"
	default:
		return "prototype"
	}
}

// Overclaims returns one error per capability whose status is above its ceiling.
func (c *Catalog) Overclaims(v map[string]Verification) []error {
	var errs []error
	for _, cp := range c.All() {
		if max := cp.Ceiling(v[cp.ID]); weight[cp.Status] > weight[max] {
			errs = append(errs, fmt.Errorf("%s: status %s, but its tests reach only %q; the highest status they allow is %s", cp.ID, cp.Status, v[cp.ID].Level, max))
		}
	}
	return errs
}

// AttachVerification reads the generated catalog/verification.json and sets every capability's
// verification from it. A capability missing from the file is shown as not verified.
func (c *Catalog) AttachVerification(b []byte) error {
	m := map[string]Verification{}
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("parse verification: %w", err)
	}
	c.SetVerification(m)
	return nil
}

// SetVerification sets every started capability's verification.
func (c *Catalog) SetVerification(m map[string]Verification) {
	for i := range c.Domains {
		for j := range c.Domains[i].Capabilities {
			cp := &c.Domains[i].Capabilities[j]
			if weight[cp.Status] == 0 {
				continue
			}
			v, ok := m[cp.ID]
			if !ok {
				v = Verification{Level: VerifiedNone}
			}
			cp.Verification = &v
		}
	}
}
