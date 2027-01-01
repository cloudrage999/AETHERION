// Package providertest is the provider conformance kit (CAP-PRV-006). It helps test providers
// against real targets: it runs the plan, apply and verify cycle of one change and checks the
// outcome, checks Describe for honesty (every operation documented, risk and rollback
// stated), and records a conformance report for every helper call (see conformance.go).
package providertest

import (
	"context"
	"os"
	"strings"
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
	stablePlan(t, p, conn, op, params, pl)
	if _, err := p.Apply(ctx, conn, r); err != nil {
		t.Fatalf("%s apply: %v", op, err)
	}
	vr, err := p.Verify(ctx, conn, r)
	if err != nil {
		t.Fatalf("%s verify: %v", op, err)
	}
	recordCycle(t, p, conn, op, params, want, vr.Outcome, vr.Checks)
	if vr.Outcome != want {
		t.Fatalf("%s: verification %s, want %s: %+v", op, vr.Outcome, want, vr.Checks)
	}
	return pl, vr
}

// stablePlan requires that planning again gives the same plan. Approvals are held to the plan's
// digest, so a time, a random name or a live counter in it would make every approval go stale.
func stablePlan(t *testing.T, p provider.Provider, conn provider.Connection, op string, params map[string]any, pl *provider.Plan) {
	t.Helper()
	again, err := p.Plan(context.Background(), conn, provider.ChangeRequest{Operation: op, Params: params})
	if err != nil {
		t.Fatalf("%s second plan: %v", op, err)
	}
	if again.Digest() != pl.Digest() {
		t.Fatalf("%s: two plans of the same state differ: %+v and %+v", op, pl, again)
	}
}

// Plan plans one change and fails the test on error.
func Plan(t *testing.T, p provider.Provider, conn provider.Connection, op string, params map[string]any) *provider.Plan {
	t.Helper()
	pl, err := p.Plan(context.Background(), conn, provider.ChangeRequest{Operation: op, Params: params})
	if err != nil {
		t.Fatalf("%s plan: %v", op, err)
	}
	stablePlan(t, p, conn, op, params, pl)
	return pl
}

// Refused requires the plan to fail.
func Refused(t *testing.T, p provider.Provider, conn provider.Connection, op string, params map[string]any) error {
	t.Helper()
	_, err := p.Plan(context.Background(), conn, provider.ChangeRequest{Operation: op, Params: params})
	if err == nil {
		record(t, p, Result{Check: CheckRefusal, Operation: op, Passed: false, Detail: "accepted"})
		t.Fatalf("%s %v must be refused", op, params)
	}
	recordRefusal(t, p, op, err)
	return err
}

// Discover runs discovery and counts entities by type.
func Discover(t *testing.T, p provider.Provider, conn provider.Connection) (*provider.Observation, map[string]int) {
	t.Helper()
	obs, err := p.Discover(context.Background(), conn)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	recordDiscovery(t, p, obs)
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
	problems := declarationProblems(c)
	record(t, p, Result{Check: CheckDeclaration, Passed: len(problems) == 0, Detail: strings.Join(problems, "; ")})
	if len(problems) > 0 {
		t.Fatalf("incomplete declaration of %s: %s", c.Name, strings.Join(problems, "; "))
	}
}
