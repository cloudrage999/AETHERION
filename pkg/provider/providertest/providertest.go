// Package providertest helps test providers against real targets: it runs the plan, apply
// and verify cycle of one change and checks the outcome, and checks Describe for basic
// honesty (every operation documented, risk and rollback stated).
package providertest

import (
	"context"
	"os"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Env returns the variable or skips the test, naming how to start the target.
func Env(t *testing.T, name, how string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skipf("%s not set (%s)", name, how)
	}
	return v
}

// Cycle plans, applies and verifies one change and requires the verification outcome.
func Cycle(t *testing.T, p provider.Provider, conn provider.Connection, op string, params map[string]any, want string) (*provider.Plan, *provider.VerifyResult) {
	t.Helper()
	ctx := context.Background()
	r := provider.ChangeRequest{Operation: op, Params: params}
	pl, err := p.Plan(ctx, conn, r)
	if err != nil {
		t.Fatalf("%s plan: %v", op, err)
	}
	if _, err := p.Apply(ctx, conn, r); err != nil {
		t.Fatalf("%s apply: %v", op, err)
	}
	vr, err := p.Verify(ctx, conn, r)
	if err != nil {
		t.Fatalf("%s verify: %v", op, err)
	}
	if vr.Outcome != want {
		t.Fatalf("%s: verification %s, want %s: %+v", op, vr.Outcome, want, vr.Checks)
	}
	return pl, vr
}

// Plan plans one change and fails the test on error.
func Plan(t *testing.T, p provider.Provider, conn provider.Connection, op string, params map[string]any) *provider.Plan {
	t.Helper()
	pl, err := p.Plan(context.Background(), conn, provider.ChangeRequest{Operation: op, Params: params})
	if err != nil {
		t.Fatalf("%s plan: %v", op, err)
	}
	return pl
}

// Refused requires the plan to fail.
func Refused(t *testing.T, p provider.Provider, conn provider.Connection, op string, params map[string]any) error {
	t.Helper()
	_, err := p.Plan(context.Background(), conn, provider.ChangeRequest{Operation: op, Params: params})
	if err == nil {
		t.Fatalf("%s %v must be refused", op, params)
	}
	return err
}

// Discover runs discovery and counts entities by type.
func Discover(t *testing.T, p provider.Provider, conn provider.Connection) (*provider.Observation, map[string]int) {
	t.Helper()
	obs, err := p.Discover(context.Background(), conn)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	n := map[string]int{}
	for _, e := range obs.Entities {
		n[e.Type]++
	}
	return obs, n
}

// Describe checks the declaration is complete.
func Describe(t *testing.T, p provider.Provider) {
	t.Helper()
	c := p.Describe()
	if c.Name == "" || c.ContractVersion != provider.ContractVersion || len(c.TestedVersions) == 0 || len(c.Limitations) == 0 {
		t.Fatalf("incomplete declaration: %+v", c)
	}
	for _, o := range c.Operations {
		if o.Description == "" || o.BaseRisk == "" || o.Rollback == "" {
			t.Fatalf("operation %s lacks description, risk or rollback", o.Name)
		}
	}
}
