package ai

import (
	"slices"
	"testing"

	"github.com/aetherion/aetherion/internal/authz"
)

// TestAgentTemplates checks every lifecycle template is coherent: its scopes are valid, its role
// grants them, it carries no approval permission, and narrowing works while widening is refused.
func TestAgentTemplates(t *testing.T) {
	if len(AgentTemplates) != 10 {
		t.Fatalf("expected 10 lifecycle templates, got %d", len(AgentTemplates))
	}
	for _, tp := range AgentTemplates {
		if !authz.ValidScopes(tp.Scopes) {
			t.Errorf("%s: invalid scopes %v", tp.Name, tp.Scopes)
		}
		for _, sc := range tp.Scopes {
			if sc != "read" && !authz.Check(authz.Subject{Role: tp.Role}, sc).Allowed {
				t.Errorf("%s: role %s does not grant %s", tp.Name, tp.Role, sc)
			}
			if slices.Contains(approvalPerms, sc) {
				t.Errorf("%s: carries approval permission %s", tp.Name, sc)
			}
		}
		if tp.MaxMode == "autonomous" {
			t.Errorf("%s: templates stop at supervised", tp.Name)
		}
	}
	in := AgentInput{Template: "review"}
	if err := applyTemplate(&in); err != nil || in.Role != "viewer" || in.Mode != "assisted" || in.MaxRisk != "read" || !slices.Equal(in.Scopes, []string{"read"}) {
		t.Fatalf("review defaults: %+v %v", in, err)
	}
	for _, wide := range []AgentInput{
		{Template: "review", Mode: "supervised"},
		{Template: "review", Scopes: []string{"read", "change:create"}},
		{Template: "testing", MaxRisk: "destructive"},
		{Template: "deployment", Role: "operator"},
		{Template: "nope"},
	} {
		if err := applyTemplate(&wide); err == nil {
			t.Errorf("widening accepted: %+v", wide)
		}
	}
	narrow := AgentInput{Template: "deployment", Mode: "assisted", Scopes: []string{"read"}, Role: "viewer"}
	if err := applyTemplate(&narrow); err != nil {
		t.Fatalf("narrowing refused: %v", err)
	}
}
