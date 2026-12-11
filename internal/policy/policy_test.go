package policy

import (
	"context"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/internal/authz"
)

const sample = `package aetherion.change

deny contains msg if {
	input.change.environment == "production"
	input.change.destructive
	not input.change.plan_exact
	msg := "no destructive production change on an approximate plan"
}

require_approval contains {"msg": "data changes in staging need an admin", "roles": ["admin"], "min_approvals": 2} if {
	input.change.environment == "staging"
	startswith(input.change.operation, "postgres.")
}

info contains "reviewed by the platform team" if input.builtin.effect == "allow"
`

func TestCompileAndEval(t *testing.T) {
	ctx := context.Background()
	c, err := Compile(ctx, "sample", sample)
	if err != nil {
		t.Fatal(err)
	}
	o, err := c.Eval(ctx, authz.ChangeInput{Environment: "production", Destructive: true}, authz.EffectRequireApproval)
	if err != nil || o.Effect != authz.EffectDeny || len(o.Deny) != 1 {
		t.Fatalf("deny: %+v %v", o, err)
	}
	o, err = c.Eval(ctx, authz.ChangeInput{Environment: "staging", Operation: "postgres.create_schema", PlanExact: true}, authz.EffectAllow)
	if err != nil || o.Effect != authz.EffectRequireApproval || o.Approval[0].MinApprovals != 2 || o.Approval[0].Roles[0] != "admin" || len(o.Info) != 1 {
		t.Fatalf("approval: %+v %v", o, err)
	}
	o, _ = c.Eval(ctx, authz.ChangeInput{Environment: "development", PlanExact: true}, authz.EffectAllow)
	if o.Effect != authz.EffectAllow {
		t.Fatalf("allow: %+v", o)
	}
}

func TestCompileRefuses(t *testing.T) {
	ctx := context.Background()
	for name, mod := range map[string]string{
		"wrong package": "package other\nallow := true",
		"network":       "package aetherion.change\ndeny contains x if { x := http.send({\"method\": \"get\", \"url\": \"http://example.com\"}).body }",
		"clock":         "package aetherion.change\ndeny contains \"late\" if time.now_ns() > 0",
		"randomness":    "package aetherion.change\ndeny contains \"r\" if rand.intn(\"x\", 2) == 1",
		"data import":   "package aetherion.change\nimport data.secrets\ndeny contains \"x\" if secrets.x",
		"syntax":        "package aetherion.change\ndeny contains",
		"empty":         "",
	} {
		if _, err := Compile(ctx, "t", mod); err == nil {
			t.Errorf("%s: compiled, want refusal", name)
		}
	}
}

func TestBadOutputHoldsChange(t *testing.T) {
	ctx := context.Background()
	c, err := Compile(ctx, "t", "package aetherion.change\nrequire_approval contains {\"msg\": \"x\", \"roles\": [\"root\"]} if true")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Eval(ctx, authz.ChangeInput{}, authz.EffectAllow); err == nil || !strings.Contains(err.Error(), "unknown role") {
		t.Fatalf("unknown role accepted: %v", err)
	}
	d := hold(authz.ChangeDecision{Effect: authz.EffectAllow}, "rego:t@v1", "failed")
	if d.Effect != authz.EffectRequireApproval || d.RequiredRoles[0] != "admin" {
		t.Fatalf("hold: %+v", d)
	}
}

func TestEscalateNeverLoosens(t *testing.T) {
	d := authz.ChangeDecision{Effect: authz.EffectDeny}
	if escalate(d, []string{"admin"}, 1).Effect != authz.EffectDeny {
		t.Fatal("deny was loosened")
	}
	d = authz.ChangeDecision{Effect: authz.EffectRequireApproval, RequiredRoles: []string{"admin", "owner"}, MinApprovals: 2}
	d = escalate(d, []string{"approver", "admin"}, 1)
	if len(d.RequiredRoles) != 1 || d.RequiredRoles[0] != "admin" || d.MinApprovals != 2 {
		t.Fatalf("escalate widened roles or lowered count: %+v", d)
	}
	d = escalate(authz.ChangeDecision{Effect: authz.EffectRequireApproval, RequiredRoles: []string{"admin", "owner"}}, []string{"approver"}, 1)
	if len(d.RequiredRoles) != 1 || d.RequiredRoles[0] != "owner" {
		t.Fatalf("disjoint roles must fall back to owner: %+v", d)
	}
}

func TestTestsGateSave(t *testing.T) {
	in := Input{Name: "prod-guard", Module: sample, Tests: []TestCase{{Name: "prod", Input: authz.ChangeInput{Environment: "production", Destructive: true}, Expect: "allow"}}}
	_, res, err := validate(context.Background(), &in)
	if _, ok := err.(*TestFailure); !ok || res[0].Got != "deny" {
		t.Fatalf("failing test must block save: %v %+v", err, res)
	}
	in.Tests = nil
	if _, _, err := validate(context.Background(), &in); err == nil {
		t.Fatal("policy without tests accepted")
	}
}
