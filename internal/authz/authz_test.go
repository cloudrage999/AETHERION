package authz

import "testing"

func TestDenyByDefault(t *testing.T) {
	if Check(Subject{Role: ""}, OrgRead).Allowed {
		t.Fatal("non-member must be denied")
	}
	if Check(Subject{Role: "viewer"}, ChangeCreate).Allowed {
		t.Fatal("viewer must not create changes")
	}
	if Check(Subject{Role: "viewer"}, AuditRead).Allowed {
		t.Fatal("viewer must not read audit")
	}
	if !Check(Subject{Role: "auditor"}, AuditRead).Allowed {
		t.Fatal("auditor reads audit")
	}
}

func TestTokenScopesRestrictRole(t *testing.T) {
	s := Subject{Role: "owner", Scopes: []string{"read"}}
	if !Check(s, InventoryRead).Allowed {
		t.Fatal("read scope allows reads")
	}
	if Check(s, ChangeCreate).Allowed {
		t.Fatal("read scope must not allow writes even for owner")
	}
	if !Check(Subject{Role: "owner", Scopes: []string{"change:*"}}, ChangeApprove).Allowed {
		t.Fatal("resource wildcard")
	}
}

func TestEveryRoleIsSubsetOfAll(t *testing.T) {
	all := map[string]bool{}
	for _, p := range AllPermissions {
		all[p] = true
	}
	for r, ps := range Roles {
		for _, p := range ps {
			if !all[p] {
				t.Fatalf("role %s has unknown permission %s", r, p)
			}
		}
	}
}

func TestValidScopes(t *testing.T) {
	for _, ok := range [][]string{{"*"}, {"read"}, {"change:*", "inventory:read"}} {
		if !ValidScopes(ok) {
			t.Errorf("expected valid: %v", ok)
		}
	}
	for _, bad := range [][]string{{}, {"root"}, {"bogus:*"}, {"change:explode"}} {
		if ValidScopes(bad) {
			t.Errorf("expected invalid: %v", bad)
		}
	}
}

func TestPolicyMatrix(t *testing.T) {
	e := BuiltinEngine{}
	cases := []struct {
		name string
		in   ChangeInput
		want string
	}{
		{"low risk dev auto", ChangeInput{OperationSupported: true, RiskLevel: "low", Environment: "development", PlanExact: true}, EffectAllow},
		{"production needs approval", ChangeInput{OperationSupported: true, RiskLevel: "low", Environment: "production", PlanExact: true}, EffectRequireApproval},
		{"unsupported denied", ChangeInput{OperationSupported: false, RiskLevel: "low", PlanExact: true}, EffectDeny},
		{"destructive prod unknown impact denied", ChangeInput{OperationSupported: true, Destructive: true, Environment: "production", ImpactUnknown: true, PlanExact: true}, EffectDeny},
		{"destructive needs approval", ChangeInput{OperationSupported: true, Destructive: true, RiskLevel: "medium", Environment: "staging", PlanExact: true}, EffectRequireApproval},
		{"approximate plan needs approval", ChangeInput{OperationSupported: true, RiskLevel: "low", PlanExact: false}, EffectRequireApproval},
		{"restricted destructive denied", ChangeInput{OperationSupported: true, Destructive: true, RestrictedTargets: 1, PlanExact: true}, EffectDeny},
	}
	for _, c := range cases {
		d := e.EvaluateChange(c.in)
		if d.Effect != c.want {
			t.Errorf("%s: got %s want %s (%+v)", c.name, d.Effect, c.want, d.Reasons)
		}
		if len(d.Reasons) == 0 || d.PolicyVersion == "" {
			t.Errorf("%s: decision must carry reasons and version", c.name)
		}
	}
	crit := e.EvaluateChange(ChangeInput{OperationSupported: true, RiskLevel: "critical", PlanExact: true})
	if len(crit.RequiredRoles) != 2 {
		t.Errorf("critical risk must require senior roles, got %v", crit.RequiredRoles)
	}
}

func TestSeparationOfDuties(t *testing.T) {
	d := ChangeDecision{Effect: EffectRequireApproval, RequiredRoles: []string{"approver", "admin", "owner"}}
	if ok, _ := CanApprove(d, "owner", "u1", "u1"); ok {
		t.Fatal("requester must not approve own change, even as owner")
	}
	if ok, _ := CanApprove(d, "approver", "u2", "u1"); !ok {
		t.Fatal("approver should approve")
	}
	if ok, _ := CanApprove(d, "developer", "u2", "u1"); ok {
		t.Fatal("developer cannot approve")
	}
}

func TestEnvironmentOwnedTeardownRule(t *testing.T) {
	base := ChangeInput{Operation: "postgres.drop_schema", OperationSupported: true, Destructive: true, RiskLevel: "high",
		Environment: "sandbox", PlanExact: true, EnvironmentOwnedTeardown: true}
	if d := (BuiltinEngine{}).EvaluateChange(base); d.Effect != EffectAllow {
		t.Fatalf("owned teardown in a sandbox with no dependents should be allowed: %+v", d)
	}
	for name, mod := range map[string]func(*ChangeInput){
		"production":     func(c *ChangeInput) { c.Environment = "production" },
		"dr":             func(c *ChangeInput) { c.Environment = "dr" },
		"dependents":     func(c *ChangeInput) { c.ImpactCount = 2 },
		"unknown impact": func(c *ChangeInput) { c.ImpactUnknown = true },
		"approximate":    func(c *ChangeInput) { c.PlanExact = false },
		"not env-owned":  func(c *ChangeInput) { c.EnvironmentOwnedTeardown = false },
		"critical risk":  func(c *ChangeInput) { c.RiskLevel = "critical" },
	} {
		in := base
		mod(&in)
		if d := (BuiltinEngine{}).EvaluateChange(in); d.Effect == EffectAllow {
			t.Errorf("%s: must not auto-approve: %+v", name, d)
		}
	}
	in := base
	in.RestrictedTargets = 1
	if d := (BuiltinEngine{}).EvaluateChange(in); d.Effect != EffectDeny {
		t.Errorf("restricted targets still deny destructive changes: %+v", d)
	}
}

func TestScopesCover(t *testing.T) {
	cases := []struct {
		parent, req []string
		ok          bool
	}{
		{[]string{"*"}, []string{"change:create", "read"}, true},
		{[]string{"read"}, []string{"inventory:read"}, true},
		{[]string{"read"}, []string{"read"}, true},
		{[]string{"inventory:read"}, []string{"read"}, false},
		{[]string{"change:*"}, []string{"change:create"}, true},
		{[]string{"change:create"}, []string{"change:*"}, false},
		{[]string{"change:create"}, []string{"change:approve"}, false},
		{[]string{"read"}, []string{"*"}, false},
	}
	for _, c := range cases {
		if got := ScopesCover(c.parent, c.req); got != c.ok {
			t.Errorf("%v covers %v = %v, want %v", c.parent, c.req, got, c.ok)
		}
	}
}
