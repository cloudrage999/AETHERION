// Package forgejo is the first-party provider for Forgejo's REST API (CAP-INT-026), which Gitea
// shares: organizations, repositories and branch protection, with discovery of the forge,
// organizations, repositories and their protected branches. Git data itself (refs, mirrors and
// migrations) is the git provider's job. The server's flavor is detected: Forgejo answers
// /api/forgejo/v1/version, Gitea does not.
package forgejo

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "forgejo"

// Provider implements provider.Provider for Forgejo and Gitea.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

const api = "/api/v1"

var (
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./*-]{0,254}$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if cn.Secret == "" {
		return nil, provider.WithCode(provider.Permanent("the secret must be an access token", nil), provider.CodeAuth)
	}
	c.Header = map[string]string{"Authorization": "token " + cn.Secret}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	repo := []provider.ParamSpec{{Name: "owner", Type: "string", Required: true, Description: "Organization"}, {Name: "name", Type: "string", Required: true}}
	prot := append(append([]provider.ParamSpec{}, repo...), provider.ParamSpec{Name: "branch", Type: "string", Required: true, Description: "Branch name or glob pattern"},
		provider.ParamSpec{Name: "required_approvals", Type: "int", Default: 1}, provider.ParamSpec{Name: "require_signed_commits", Type: "bool", Default: false},
		provider.ParamSpec{Name: "block_on_rejected_reviews", Type: "bool", Default: true}, provider.ParamSpec{Name: "dismiss_stale_approvals", Type: "bool", Default: true},
		provider.ParamSpec{Name: "allow_push", Type: "bool", Default: false, Description: "Allow direct pushes (otherwise changes go through pull requests)"},
		provider.ParamSpec{Name: "status_checks", Type: "string_list", Description: "Status check contexts that must pass"})
	return provider.Capabilities{
		Name: Name, DisplayName: "Forgejo (and Gitea)", Category: "source-control", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Gitea 1.22 (same REST API, live)", "Forgejo 11 in CI, not yet observed"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "allow_http", Type: "bool", Default: false},
			{Name: "orgs", Type: "string_list", Description: "Limit discovery and changes to these organizations"}},
		SecretHint: "An access token with read and write scopes for organizations and repositories, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "forgejo.create_org", Title: "Create organization", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates an organization with the given visibility.", Rollback: "delete the empty organization in Forgejo",
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}, {Name: "visibility", Type: "string", Default: "private", Enum: []string{"private", "limited", "public"}}}},
			{Name: "forgejo.create_repo", Title: "Create repository", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a repository in an organization, private by default, with an initial commit on the default branch.",
				Rollback:    "forgejo.archive_repo", Params: append(append([]provider.ParamSpec{}, repo...),
					provider.ParamSpec{Name: "private", Type: "bool", Default: true}, provider.ParamSpec{Name: "description", Type: "string"},
					provider.ParamSpec{Name: "default_branch", Type: "string", Default: "main"})},
			{Name: "forgejo.archive_repo", Title: "Archive or unarchive repository", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Archiving makes a repository read-only; nothing is deleted.", Rollback: "forgejo.archive_repo with archived false",
				Undo:   provider.UndoBy("forgejo.archive_repo", "owner", "name", "archived=$fact:previous_archived"),
				Params: append(append([]provider.ParamSpec{}, repo...), provider.ParamSpec{Name: "archived", Type: "bool", Required: true})},
			{Name: "forgejo.set_branch_protection", Title: "Protect a branch", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Creates or updates a branch protection rule: approvals, signed commits, status checks, push policy. The plan records the previous rule.",
				Rollback:    "forgejo.set_branch_protection with the previous rule, or forgejo.remove_branch_protection",
				Undo:        []provider.Undo{{Operation: "forgejo.set_branch_protection", Params: map[string]any{"owner": "$param:owner", "name": "$param:name", "branch": "$param:branch", "required_approvals": "$fact:previous_rule.required_approvals", "require_signed_commits": "$fact:previous_rule.require_signed_commits", "block_on_rejected_reviews": "$fact:previous_rule.block_on_rejected_reviews", "dismiss_stale_approvals": "$fact:previous_rule.dismiss_stale_approvals", "allow_push": "$fact:previous_rule.enable_push", "status_checks": "$?fact:previous_rule.status_check_contexts"}, When: map[string]any{"$fact:previous_rule.enable_approvals_whitelist": false}}, {Operation: "forgejo.remove_branch_protection", Params: map[string]any{"owner": "$param:owner", "name": "$param:name", "branch": "$param:branch"}, When: map[string]any{"$fact:previous_rule": nil}}}, Params: prot},
			{Name: "forgejo.remove_branch_protection", Title: "Remove branch protection", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Removes a protection rule, allowing direct pushes and force pushes again.", Rollback: "forgejo.set_branch_protection with the rule recorded in the plan",
				Undo:   []provider.Undo{{Operation: "forgejo.set_branch_protection", Params: map[string]any{"owner": "$param:owner", "name": "$param:name", "branch": "$param:branch", "required_approvals": "$fact:previous_rule.required_approvals", "require_signed_commits": "$fact:previous_rule.require_signed_commits", "block_on_rejected_reviews": "$fact:previous_rule.block_on_rejected_reviews", "dismiss_stale_approvals": "$fact:previous_rule.dismiss_stale_approvals", "allow_push": "$fact:previous_rule.enable_push", "status_checks": "$?fact:previous_rule.status_check_contexts"}, When: map[string]any{"$fact:previous_rule.enable_approvals_whitelist": false}}},
				Params: append(append([]provider.ParamSpec{}, repo...), provider.ParamSpec{Name: "branch", Type: "string", Required: true})},
		},
		Limitations: []string{"Repositories are never deleted, only archived. Users, teams, webhooks, deploy keys and Actions are discovered or left alone.",
			"Discovery reads up to 50 organizations, 100 repositories per organization and their protection rules.",
			"Tested live against Gitea 1.22, whose REST API Forgejo shares; a real Forgejo run is in CI and has not been observed passing."},
		CatalogIDs: []string{"CAP-INT-026"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m, Secret: "x"})
	return err
}

// flavor reads the server's version and whether it is Forgejo.
func flavor(ctx context.Context, c *restclient.Client) (version, kind string, err error) {
	var v struct {
		Version string `json:"version"`
	}
	if code, err := c.Do(ctx, "GET", "/api/forgejo/v1/version", nil, &v); err == nil && code == 200 && v.Version != "" {
		return v.Version, "forgejo", nil
	}
	code, err := c.Do(ctx, "GET", api+"/version", nil, &v)
	if err != nil {
		return "", "", err
	}
	if code != 200 {
		return "", "", provider.Permanent(fmt.Sprintf("no Forgejo or Gitea API at this URL (%d)", code), nil)
	}
	return v.Version, "gitea", nil
}

// Health checks the API and that the token signs in.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	if _, _, err := flavor(ctx, c); err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", api+"/user", nil, nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return provider.WithCode(provider.Permanent(fmt.Sprintf("the token was refused (%d)", code), nil), provider.CodeAuth)
	}
	return nil
}

type org struct {
	Name       string `json:"username"`
	Visibility string `json:"visibility"`
}

type repo struct {
	Name          string    `json:"name"`
	FullName      string    `json:"full_name"`
	Private       bool      `json:"private"`
	Archived      bool      `json:"archived"`
	Mirror        bool      `json:"mirror"`
	Empty         bool      `json:"empty"`
	DefaultBranch string    `json:"default_branch"`
	Size          int64     `json:"size"`
	Updated       time.Time `json:"updated_at"`
	Description   string    `json:"description"`
}

type protection struct {
	Rule                  string   `json:"rule_name"`
	Branch                string   `json:"branch_name"`
	EnablePush            bool     `json:"enable_push"`
	RequiredApprovals     int      `json:"required_approvals"`
	RequireSigned         bool     `json:"require_signed_commits"`
	BlockOnRejected       bool     `json:"block_on_rejected_reviews"`
	DismissStale          bool     `json:"dismiss_stale_approvals"`
	EnableStatusCheck     bool     `json:"enable_status_check"`
	StatusCheckContexts   []string `json:"status_check_contexts"`
	EnableApprovalsWhitel bool     `json:"enable_approvals_whitelist"`
}

func (pr protection) name() string {
	if pr.Rule != "" {
		return pr.Rule
	}
	return pr.Branch
}

func allowedOrg(cn provider.Connection, o string) bool {
	l := provider.StringListParam(cn.Config, "orgs")
	if len(l) == 0 {
		return true
	}
	for _, x := range l {
		if strings.EqualFold(x, o) {
			return true
		}
	}
	return false
}

func getOrg(ctx context.Context, c *restclient.Client, name string) (*org, error) {
	var o org
	code, err := c.Do(ctx, "GET", api+"/orgs/"+url.PathEscape(name), nil, &o)
	if err != nil || code == 404 {
		return nil, err
	}
	return &o, nil
}

func getRepo(ctx context.Context, c *restclient.Client, owner, name string) (*repo, error) {
	var r repo
	code, err := c.Do(ctx, "GET", api+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(name), nil, &r)
	if err != nil || code == 404 {
		return nil, err
	}
	return &r, nil
}

func protections(ctx context.Context, c *restclient.Client, owner, name string) ([]protection, error) {
	var out []protection
	code, err := c.Do(ctx, "GET", api+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(name)+"/branch_protections", nil, &out)
	if err != nil || code == 404 {
		return nil, err
	}
	return out, nil
}

// Discover reads the forge, organizations, repositories and branch protection.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	ver, kind, err := flavor(ctx, c)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "forgejo://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "forgejo.server", Name: u.Host, ProviderRef: root, Attrs: map[string]any{"version": ver, "flavor": kind}})
	var orgs []org
	if _, err := c.Do(ctx, "GET", api+"/orgs?limit=50", nil, &orgs); err != nil {
		return nil, err
	}
	nrepo, nprot := 0, 0
	if len(orgs) >= 50 {
		o.NotRead("organizations discovered for the first 50 only", provider.Scope{Under: root + "/"})
	}
	for _, og := range orgs {
		if !allowedOrg(cn, og.Name) {
			continue
		}
		oref := root + "/" + og.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "forgejo.org", Name: og.Name, ProviderRef: oref, Attrs: map[string]any{"visibility": og.Visibility}})
		rel(root, oref)
		var repos []repo
		if _, err := c.Do(ctx, "GET", api+"/orgs/"+url.PathEscape(og.Name)+"/repos?limit=100", nil, &repos); err != nil {
			return nil, err
		}
		if len(repos) >= 50 { // the server may cap a page at 50
			o.NotRead("repositories of "+og.Name+" may be cut off at one page", provider.Scope{Under: oref + "/"})
		}
		for _, r := range repos {
			nrepo++
			rref := oref + "/" + r.Name
			prs, err := protections(ctx, c, og.Name, r.Name)
			if err != nil {
				return nil, err
			}
			names := []string{}
			for _, pr := range prs {
				names = append(names, pr.name())
			}
			nprot += len(prs)
			defProtected := false
			for _, pr := range prs {
				if pr.name() == r.DefaultBranch {
					defProtected = true
				}
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "forgejo.repository", Name: r.FullName, ProviderRef: rref,
				Attrs: map[string]any{"private": r.Private, "archived": r.Archived, "mirror": r.Mirror, "empty": r.Empty, "default_branch": r.DefaultBranch,
					"size_kb": r.Size, "protected_branches": names, "default_branch_protected": defProtected}})
			rel(oref, rref)
		}
	}
	o.Coverage = map[string]any{"orgs": len(orgs), "repositories": nrepo, "protection_rules": nprot, "limits": "50 orgs, 100 repositories per org"}
	return o, nil
}
