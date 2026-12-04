package authz

import "fmt"

// PolicyVersion identifies the active built-in rule set. Bump on any rule change.
const PolicyVersion = "aether.change.v2"

// Effects of a change policy decision.
const (
	EffectAllow           = "allow"
	EffectRequireApproval = "require_approval"
	EffectDeny            = "deny"
)

// ChangeInput is the policy input for a change request.
type ChangeInput struct {
	Operation          string `json:"operation"`
	OperationSupported bool   `json:"operation_supported"`
	Destructive        bool   `json:"destructive"`
	RiskLevel          string `json:"risk_level"` // low | medium | high | critical
	Environment        string `json:"environment"`
	PlanExact          bool   `json:"plan_exact"`
	ImpactCount        int    `json:"impact_count"`
	ImpactUnknown      bool   `json:"impact_unknown"`
	Simulated          bool   `json:"simulated"`
	RestrictedTargets  int    `json:"restricted_targets"`
	// EnvironmentOwnedTeardown is set when an environment tears down a resource that it created
	// and whose creation was independently verified.
	EnvironmentOwnedTeardown bool `json:"environment_owned_teardown"`
}

// Reason explains one rule's contribution.
type Reason struct {
	Rule    string `json:"rule"`
	Effect  string `json:"effect"`
	Message string `json:"message"`
}

// ChangeDecision is the policy result recorded on every change.
type ChangeDecision struct {
	Effect        string   `json:"effect"`
	RequiredRoles []string `json:"required_roles,omitempty"`
	MinApprovals  int      `json:"min_approvals"`
	Reasons       []Reason `json:"reasons"`
	PolicyVersion string   `json:"policy_version"`
	Engine        string   `json:"engine"`
}

// PolicyEngine evaluates change policy. A Rego/OPA engine can implement the same interface.
type PolicyEngine interface {
	EvaluateChange(in ChangeInput) ChangeDecision
}

// BuiltinEngine is the native, versioned, fully explained rule set.
type BuiltinEngine struct{}

var approverRoles = []string{"approver", "admin", "owner"}
var seniorRoles = []string{"admin", "owner"}

// EvaluateChange applies rules in order; deny wins, then require_approval, else allow.
func (BuiltinEngine) EvaluateChange(in ChangeInput) ChangeDecision {
	d := ChangeDecision{Effect: EffectAllow, PolicyVersion: PolicyVersion, Engine: "builtin"}
	add := func(rule, effect, msg string) { d.Reasons = append(d.Reasons, Reason{rule, effect, msg}) }
	escalate := func(roles []string, n int) {
		if d.Effect == EffectDeny {
			return
		}
		d.Effect = EffectRequireApproval
		if len(d.RequiredRoles) == 0 || len(roles) < len(d.RequiredRoles) {
			d.RequiredRoles = roles
		}
		if n > d.MinApprovals {
			d.MinApprovals = n
		}
	}

	if !in.OperationSupported {
		d.Effect = EffectDeny
		add("R001-unsupported-operation", EffectDeny, fmt.Sprintf("provider does not declare support for %q", in.Operation))
	}
	if in.Destructive && in.Environment == "production" && in.ImpactUnknown {
		d.Effect = EffectDeny
		add("R002-destructive-prod-unknown-impact", EffectDeny, "destructive change in production with unknown impact; discover dependencies first")
	}
	if in.RestrictedTargets > 0 && in.Destructive {
		d.Effect = EffectDeny
		add("R003-restricted-data", EffectDeny, "destructive change touches resources classified restricted")
	}
	if in.Environment == "production" {
		escalate(approverRoles, 1)
		add("R010-production-approval", EffectRequireApproval, "production changes require approval")
	}
	// R016: an ephemeral environment may remove what it created itself, without a human, when
	// nothing else has come to depend on it. Production and DR always keep the human in the loop.
	ownedTeardown := in.EnvironmentOwnedTeardown && in.Environment != "production" && in.Environment != "dr" &&
		!in.ImpactUnknown && in.ImpactCount == 0 && in.RestrictedTargets == 0 && in.PlanExact
	if ownedTeardown {
		add("R016-environment-owned-teardown", EffectAllow, "teardown of a resource this environment created and verified; nothing in the graph depends on it")
	} else if in.EnvironmentOwnedTeardown {
		add("R016-environment-owned-teardown", "info", "environment teardown needs review: production/DR, unknown or non-empty impact, or approximate plan")
	}
	switch in.RiskLevel {
	case "high":
		if !ownedTeardown {
			escalate(approverRoles, 1)
			add("R011-high-risk-approval", EffectRequireApproval, "high-risk changes require approval")
		}
	case "critical":
		escalate(seniorRoles, 1)
		add("R012-critical-risk-senior-approval", EffectRequireApproval, "critical-risk changes require admin or owner approval")
	}
	if in.Destructive && !ownedTeardown {
		escalate(approverRoles, 1)
		add("R013-destructive-approval", EffectRequireApproval, "destructive operations always require approval")
	}
	if !in.PlanExact {
		escalate(approverRoles, 1)
		add("R014-approximate-plan", EffectRequireApproval, "plan is approximate; a human must review it")
	}
	if in.Simulated {
		add("R020-simulated-target", "info", "target provider is SIMULATED; no real system will change")
	}
	if d.Effect == EffectAllow {
		add("R099-default-allow-low-risk", EffectAllow, "low-risk, exact plan, non-production: auto-approved by policy")
	}
	if d.Effect != EffectRequireApproval {
		d.RequiredRoles, d.MinApprovals = nil, 0
	}
	return d
}

// CanApprove applies separation of duties and role requirements for an approver.
func CanApprove(d ChangeDecision, approverRole string, approverID, requesterID string) (bool, string) {
	if approverID == requesterID {
		return false, "separation_of_duties: requester cannot approve their own change"
	}
	for _, r := range d.RequiredRoles {
		if r == approverRole {
			return true, "role " + approverRole + " satisfies required approver roles"
		}
	}
	return false, "role " + approverRole + " is not among required approver roles"
}
