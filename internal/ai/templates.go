package ai

import (
	"slices"
	"strings"

	"github.com/aetherion/aetherion/internal/authz"
)

// Lifecycle agent templates (CAP-AIF-013). Each template is the narrowest identity an agent for
// one stage of the delivery lifecycle needs: its role, the exact API permissions its tokens
// carry, the most autonomous mode and the highest tool risk it may be given. An agent created
// from a template can be narrowed, never widened. No template carries an approval permission,
// so whatever an agent proposes, a person approves.
type AgentTemplate struct {
	Name     string   `json:"name"`
	Stage    string   `json:"stage"`
	Purpose  string   `json:"purpose"`
	Role     string   `json:"role"`
	Scopes   []string `json:"scopes"`
	MaxMode  string   `json:"max_mode"`
	MaxRisk  string   `json:"max_risk"`
	Produces string   `json:"produces"`
	Humans   string   `json:"humans_decide"`
}

// AgentTemplates are the lifecycle templates, in delivery order.
var AgentTemplates = []AgentTemplate{
	{Name: "project-creation", Stage: "Project creation", Purpose: "Turn an idea into a project: work items, blueprint drafts and the developer-portal entry.",
		Role: "developer", Scopes: []string{"read", "work:write", "blueprint:write", "devportal:write"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "work items, draft blueprints, catalog entries", Humans: "publishing blueprints, creating environments"},
	{Name: "architecture", Stage: "Architecture", Purpose: "Draft architecture notes and decisions from the project's knowledge and inventory.",
		Role: "developer", Scopes: []string{"read", "memory:write", "devportal:write"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "architecture notes and decision records", Humans: "accepting decisions"},
	{Name: "coding", Stage: "Coding", Purpose: "Work on code in a developer workspace and keep work items current.",
		Role: "developer", Scopes: []string{"read", "devportal:write", "work:write"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "changes in a workspace, work-item updates", Humans: "merging, releasing"},
	{Name: "review", Stage: "Review", Purpose: "Read changes, findings and evidence and explain risks; it cannot change anything.",
		Role: "viewer", Scopes: []string{"read"}, MaxMode: "assisted", MaxRisk: "read",
		Produces: "review comments as recommendations", Humans: "every decision"},
	{Name: "testing", Stage: "Testing", Purpose: "Run test, quality and toolchain builds and report the results.",
		Role: "developer", Scopes: []string{"read", "quality:write"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "test and quality runs", Humans: "waivers and quality-gate exceptions"},
	{Name: "build", Stage: "Build", Purpose: "Build artifacts in the isolated build service and record supply-chain evidence.",
		Role: "developer", Scopes: []string{"read", "quality:write", "supplychain:write"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "builds, SBOMs and attestations", Humans: "signing policy and exceptions"},
	{Name: "infra-planning", Stage: "Infrastructure planning", Purpose: "Read the inventory and simulate policy for proposed infrastructure; it plans, never applies.",
		Role: "viewer", Scopes: []string{"read", "policy:simulate"}, MaxMode: "assisted", MaxRisk: "read",
		Produces: "plans and policy simulations", Humans: "creating and approving changes"},
	{Name: "deployment", Stage: "Deployment", Purpose: "Propose deployments and changes; each one waits for the approvals policy requires.",
		Role: "developer", Scopes: []string{"read", "delivery:write", "change:create"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "deployment and change requests", Humans: "approving deployments and changes"},
	{Name: "release", Stage: "Release", Purpose: "Prepare releases: notes, versions and supply-chain evidence.",
		Role: "developer", Scopes: []string{"read", "delivery:write", "supplychain:write"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "release records and notes", Humans: "approving and promoting releases"},
	{Name: "operations", Stage: "Operations", Purpose: "Respond to incidents and alerts and propose remediation changes.",
		Role: "developer", Scopes: []string{"read", "ops:respond", "change:create"}, MaxMode: "supervised", MaxRisk: "write",
		Produces: "incident updates and remediation proposals", Humans: "approving remediation changes"},
}

var modeIx = map[string]int{"assisted": 0, "supervised": 1, "autonomous": 2}

// Template returns a lifecycle template by name.
func Template(name string) *AgentTemplate {
	for i := range AgentTemplates {
		if AgentTemplates[i].Name == name {
			return &AgentTemplates[i]
		}
	}
	return nil
}

// applyTemplate fills an agent request from its template and refuses anything wider.
func applyTemplate(in *AgentInput) error {
	if in.Template == "" {
		return nil
	}
	t := Template(in.Template)
	if t == nil {
		names := []string{}
		for _, x := range AgentTemplates {
			names = append(names, x.Name)
		}
		return bad("template must be one of %s", strings.Join(names, ", "))
	}
	if in.Purpose == "" {
		in.Purpose = t.Purpose
	}
	if in.Role == "" {
		in.Role = t.Role
	}
	if in.Role != t.Role && !(in.Role == "viewer") {
		return bad("the %s template runs as %s (or viewer), not %s", t.Name, t.Role, in.Role)
	}
	if in.Mode == "" {
		in.Mode = t.MaxMode
	}
	if ix, ok := modeIx[in.Mode]; ok && ix > modeIx[t.MaxMode] {
		return bad("the %s template allows at most %s mode", t.Name, t.MaxMode)
	}
	if in.MaxRisk == "" {
		in.MaxRisk = t.MaxRisk
	}
	if ix, ok := riskIx[in.MaxRisk]; ok && ix > riskIx[t.MaxRisk] {
		return bad("the %s template allows tools up to %s risk", t.Name, t.MaxRisk)
	}
	if len(in.Scopes) == 0 {
		in.Scopes = slices.Clone(t.Scopes)
	}
	for _, sc := range in.Scopes {
		if !slices.Contains(t.Scopes, sc) {
			return bad("scope %s is outside the %s template (%s)", sc, t.Name, strings.Join(t.Scopes, ", "))
		}
	}
	return nil
}

// approvalPerms are never granted to agents made from templates.
var approvalPerms = []string{authz.ChangeApprove, authz.DeliveryApprove, authz.MigrationApprove, authz.ResourceApprove, authz.RemoteApprove,
	authz.DataApprove, authz.AIApprove, authz.BrokerApprove, authz.BackupRestore}
